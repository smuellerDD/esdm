/*
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
 *
 * License: see LICENSE file in root directory
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ALL OF
 * WHICH ARE HEREBY DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF NOT ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <semaphore.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/shm.h>
#include <unistd.h>

#include "esdm.h"
#include "esdm_config.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_mgr.h"
#include "esdm_interface_dev_common.h"
#include "esdm_rpc_server.h"
#include "esdm_rpc_service.h"
#include "esdm_shm_status.h"
#include "helper.h"
#include "linux_support.h"
#include "esdm_logger.h"
#include "mutex_w.h"
#include "ret_checkers.h"
#include "visibility.h"

/*
 * Atomic pointer: the setters below run on RPC/monitor threads and in the
 * suspend signal handler while esdm_shm_status_reinit()/_exit() (library API)
 * may detach concurrently. Each accessor loads the pointer exactly once; the
 * detach path publishes NULL before shmdt() so late readers see NULL rather
 * than a pointer into an unmapped segment. (A reader that loaded the pointer
 * just before the exchange can still touch the mapping during the detach
 * window - full quiescence is not provided, this narrows the race to that
 * in-flight dereference.)
 */
static struct esdm_shm_status *_Atomic esdm_shm_status = NULL;
static int esdm_shmid = -1;

/*
 * A semaphore readers wait on. Its posts are combined: a caller finding
 * another one posting (req) leaves its notification to that one, which looks
 * again after its post. Posts thus never race, and as nothing blocks, the
 * suspend signal handler takes part too.
 */
struct esdm_shm_sem {
	sem_t *sem;
	atomic_uint req;
};

static struct esdm_shm_sem esdm_semid_random = { SEM_FAILED, 0 };
static struct esdm_shm_sem esdm_semid_urandom = { SEM_FAILED, 0 };

/* Level-triggered semaphore when the ESDM needs entropy */
static struct esdm_shm_sem esdm_semid_need_entropy_level = { SEM_FAILED, 0 };

/*
 * Serializes esdm_shm_status_set_need_entropy(): concurrent callers would
 * store an older evaluation last, leaving a stale flag until the next call.
 */
static DEFINE_MUTEX_W_UNLOCKED(esdm_shm_need_lock);

/*
 * in_signal_handler is set to prevent calling non-async-signal-safe
 * functions (like esdm_logger) from signal handler context.
 */
static volatile sig_atomic_t in_signal_handler = 0;

static void _esdm_shm_status_up(struct esdm_shm_sem *s)
{
	sem_t *sem = s->sem;
	unsigned int req;
	int semval;

	if (sem == SEM_FAILED)
		return;

	/* Another caller posts: it looks again after its post */
	if (atomic_fetch_add(&s->req, 1))
		return;

	do {
		req = atomic_load(&s->req);
		semval = 0;

		/*
		 * The purpose of the semaphore is to notify clients. If one
		 * notification is sent out, a client must answer. We do not
		 * increment the semaphore again if the client did not
		 * "consume" the notification. The reason is that "consuming" a
		 * notification implies that the event is not present any more
		 * for others. Hence the semaphore shall only toggle between 0
		 * and 1.
		 */
		sem_getvalue(sem, &semval);
		if (semval <= 0 && sem_post(sem)) {
			/*
			 * esdm_logger is not async-signal-safe, skip in signal
			 * context
			 */
			if (!in_signal_handler)
				esdm_logger(LOGGER_ERR, LOGGER_C_ANY,
					    "Cannot unlock semaphore\n");
		}
	} while (!atomic_compare_exchange_strong(&s->req, &req, 0));
}

static void esdm_shm_status_up(void)
{
	_esdm_shm_status_up(&esdm_semid_random);
	_esdm_shm_status_up(&esdm_semid_urandom);
}

/*
 * NOTE:
 * This function wakes up all potential waiters on any semaphore. When adding
 * a new semaphore or any other synchronization mechanism where the remote
 * end will sleep on, add a wakeup call here to ensure the remote end is not
 * blocking a sleep or a shutdown!
 */
static void esdm_shm_wake_all(void)
{
	esdm_shm_status_up();
	_esdm_shm_status_up(&esdm_semid_need_entropy_level);
}

void esdm_shm_status_set_operational(bool enabled)
{
	struct esdm_shm_status *status = esdm_shm_status;

	if (!status)
		return;

	if (atomic_load(&status->operational) != enabled) {
		atomic_store(&status->operational, enabled);
		esdm_shm_status_up();
	}
}

void esdm_shm_status_set_need_entropy(void)
{
	struct esdm_shm_status *status = esdm_shm_status;
	bool new, curr;

	if (!status)
		return;

	mutex_w_lock(&esdm_shm_need_lock);

	curr = atomic_load(&status->need_entropy);

	new = esdm_need_entropy();

	if (curr != new) {
		atomic_store(&status->need_entropy, new);
		esdm_shm_status_up();
	}

	/*
	 * Implement a kind of level-triggered semaphore - i.e. it fires
	 * as long as entropy is required.
	 */
	if (new)
		_esdm_shm_status_up(&esdm_semid_need_entropy_level);

	mutex_w_unlock(&esdm_shm_need_lock);
}

static void esdm_shm_status_set_suspend(void)
{
	struct esdm_shm_status *status = esdm_shm_status;

	if (!status)
		return;

	/* A new generation: every reader acts on it once, see the segment */
	atomic_fetch_add(&status->suspend_gen, 1);

	/* Wake up all waiters */
	esdm_shm_wake_all();
}

/*
 * The suspend notification from a thread, as the kernel module esdm_es reports
 * a suspend or a shutdown - the signal handler below is the one for
 * esdm-server-signal-helper.
 */
void esdm_shm_status_suspend(void)
{
	esdm_shm_status_set_suspend();
}

static void esdm_shm_status_server_exit(void)
{
	/* The exit notification is the same as the suspend notification */
	esdm_shm_status_set_suspend();
}

static void esdm_shm_status_signal_suspend(int sig)
{
	(void)sig;
	/*
	 * Do not call esdm_logger() here - it is not async-signal-safe
	 * and can deadlock if the signal arrives while a lock is held.
	 */
	in_signal_handler = 1;
	esdm_shm_status_set_suspend();
	in_signal_handler = 0;
}

static void esdm_shm_status_install_signal_suspend(void)
{
	struct sigaction sa;

	esdm_logger(LOGGER_DEBUG, LOGGER_C_SERVER,
		    "Install suspend signal handler\n");

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = esdm_shm_status_signal_suspend;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;

	if (sigaction(SIGUSR1, &sa, NULL) < 0)
		esdm_logger(LOGGER_ERR, LOGGER_C_SERVER,
			    "Cannot install suspend signal handler: %s\n",
			    strerror(errno));
}

static void _esdm_shm_status_delete_sem(struct esdm_shm_sem *s)
{
	if (s->sem != SEM_FAILED) {
		sem_t *tmp = s->sem;

		s->sem = SEM_FAILED;
		sem_close(tmp);
	}
}

static void esdm_shm_status_delete_sem(void)
{
	_esdm_shm_status_delete_sem(&esdm_semid_random);
	_esdm_shm_status_delete_sem(&esdm_semid_urandom);
	_esdm_shm_status_delete_sem(&esdm_semid_need_entropy_level);
}

static void esdm_shm_status_unlink_sem(const char *semname)
{
	if (sem_unlink(semname)) {
		if (errno != ENOENT) {
			esdm_logger(LOGGER_VERBOSE, LOGGER_C_ANY,
				    "Cannot unlink semaphore %s: %s\n", semname,
				    strerror(errno));
		}
	} else {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
			    "ESDM semaphore %s deleted\n", semname);
	}
}

DSO_PUBLIC
void esdm_shm_status_cleanup_ipc(void)
{
	key_t key = esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS);
	int shmid = shmget(key, sizeof(struct esdm_shm_status),
			   S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);

	if (shmid >= 0) {
		struct shmid_ds buf;

		/*
		 * Skip the removal while other processes are still attached:
		 * the CUSE daemons and aux clients only attach at startup, so
		 * removing the segment under them and recreating it later
		 * strands them on the orphaned mapping forever. The caller of
		 * this cleanup is never attached itself at this point (the
		 * server detaches first, the PID namespace supervisor never
		 * attaches), so a non-zero count is always someone else.
		 */
		if (shmctl(shmid, IPC_STAT, &buf) == 0 && buf.shm_nattch > 0) {
			esdm_logger(
				LOGGER_VERBOSE, LOGGER_C_ANY,
				"ESDM shared memory segment still attached by %lu process(es) - skipping IPC cleanup\n",
				(unsigned long)buf.shm_nattch);
			return;
		}

		if (shmctl(shmid, IPC_RMID, NULL) < 0) {
			esdm_logger(
				LOGGER_VERBOSE, LOGGER_C_ANY,
				"ESDM shared memory segment cannot be deleted: %s\n",
				strerror(errno));
		} else {
			esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
				    "ESDM shared memory segment deleted\n");
		}
	}

	esdm_shm_status_unlink_sem(ESDM_SEM_RANDOM_NAME);
	esdm_shm_status_unlink_sem(ESDM_SEM_URANDOM_NAME);
	esdm_shm_status_unlink_sem(ESDM_SEM_NEED_ENTROPY_LEVEL);
}

static int esdm_shm_status_create_sem(const char *semname,
				      struct esdm_shm_sem *s)
{
	bool existed = false;
	sem_t *tmp;
	int ret;

	/*
	 * The name is well known, so any other local user could have created
	 * the semaphore before, with a mode that lets it post and take the
	 * notifications. As for the segment - esdm_shm_status_create_shm() -
	 * the one of a previous instance or of a consumer that started first,
	 * owned by root or by the user of this process, is kept and one of
	 * another user or with a wider mode is removed and created anew. That
	 * takes the privileges this path has before the server drops them.
	 */
	ret = linux_sem_create(semname, true, &tmp, &existed);
	if (ret) {
		esdm_logger(
			LOGGER_ERR, LOGGER_C_ANY,
			"ESDM change indicator semaphore %s creation failed: %s\n",
			semname, strerror(-ret));
		return ret;
	}

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
		    "ESDM change indicator semaphore %s initialized\n",
		    semname);
	s->sem = tmp;

	/* Re-synchronize, unless a notification is still pending */
	if (existed)
		_esdm_shm_status_up(s);

	return 0;
}

static void esdm_shm_status_delete_shm(void)
{
	struct esdm_shm_status *status = atomic_exchange(&esdm_shm_status, NULL);

	if (status)
		shmdt(status);

	esdm_shmid = -1;
}

static int esdm_shm_status_create_shm(void)
{
	int errsv;
	void *tmp;
	key_t key = esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS);

	esdm_shmid = shmget(key, sizeof(struct esdm_shm_status),
			    S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	errsv = errno;

	/*
	 * The status segment uses a well-known ftok() key, so any other local
	 * user could have pre-created it and would then own it and control the
	 * flags the CUSE /dev/random poll path trusts. This create path runs
	 * before the server drops privileges, so compare against our own euid
	 * (root in the stock deployment, the service uid when the server is
	 * started unprivileged) rather than a hardcoded 0: a segment created by
	 * a previous instance of this server has our uid and is kept, while a
	 * segment planted by a different uid is evicted and recreated.
	 */
	if (esdm_shmid >= 0) {
		struct shmid_ds buf;

		if (shmctl(esdm_shmid, IPC_STAT, &buf) < 0 ||
		    buf.shm_perm.cuid != geteuid()) {
			esdm_logger(
				LOGGER_WARN, LOGGER_C_SERVER,
				"ESDM status shared memory segment owned by a different uid - removing and recreating\n");
			shmctl(esdm_shmid, IPC_RMID, NULL);
			esdm_shmid = -1;
			errsv = ENOENT;
		}
	}

	/* If we received EINVAL, the memory is too small, force a deletion. */
	if (esdm_shmid < 0 && errsv == EINVAL) {
		/* Try to get it with smallest size possible. */
		esdm_shmid =
			shmget(key, 1, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
		if (esdm_shmid >= 0) {
			if (shmctl(esdm_shmid, IPC_RMID, NULL) < 0) {
				esdm_logger(
					LOGGER_ERR, LOGGER_C_SERVER,
					"ESDM shared memory segment cannot be deleted: %s\n",
					strerror(errno));
			} else {
				esdm_logger(
					LOGGER_DEBUG, LOGGER_C_SERVER,
					"ESDM shared memory segment deleted\n");

				/* Create SHM with the next code block. */
				esdm_shmid = -1;
			}
		}
	}

	/* Create the SHM segment. */
	if (esdm_shmid < 0) {
		esdm_shmid = shmget(key, sizeof(struct esdm_shm_status),
				    IPC_CREAT | S_IRUSR | S_IWUSR | S_IRGRP |
					    S_IROTH);
		if (esdm_shmid < 0) {
			errsv = errno;
			esdm_logger(
				LOGGER_ERR, LOGGER_C_ANY,
				"ESDM shared memory segment creation failed: %s\n",
				strerror(errsv));
			return -errsv;
		}
	}

	tmp = shmat(esdm_shmid, NULL, 0);
	if (tmp == (void *)-1) {
		errsv = errno;
		esdm_logger(
			LOGGER_ERR, LOGGER_C_ANY,
			"Attaching to ESDM shared memory segment failed: %s\n",
			strerror(errsv));
		esdm_shm_status_delete_shm();
		return -errsv;
	}
	esdm_shm_status = tmp;
	/*
	 * Mark the segment not-yet-ready until esdm_shm_status_init() has
	 * populated info/infolen/unpriv_threads. Readers gate on
	 * version == ESDM_SHM_STATUS_VERSION; publishing the version here, before
	 * those fields are filled (and possibly over a stale segment left by a
	 * previous daemon), would expose torn/stale status to readers.
	 */
	esdm_shm_status->version = 0;
	atomic_thread_fence(memory_order_seq_cst);

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
		    "ESDM shared memory segment initialized\n");

	return 0;
}

int esdm_shm_status_init(void)
{
	struct esdm_drng *drng = esdm_drng_init_instance();
	int ret = esdm_shm_status_create_shm();

	if (ret)
		return ret;

	ret = esdm_shm_status_create_sem(ESDM_SEM_RANDOM_NAME,
					 &esdm_semid_random);
	if (ret) {
		esdm_shm_status_delete_shm();
		return ret;
	}

	ret = esdm_shm_status_create_sem(ESDM_SEM_URANDOM_NAME,
					 &esdm_semid_urandom);
	if (ret) {
		esdm_shm_status_exit();
		return ret;
	}

	ret = esdm_shm_status_create_sem(ESDM_SEM_NEED_ENTROPY_LEVEL,
					 &esdm_semid_need_entropy_level);
	if (ret) {
		esdm_shm_status_exit();
		return ret;
	}

	/*
	 * The report is published as far as it fits into the field, which is
	 * all a reader of the shared memory segment can be given - it is noted
	 * here rather than passed off as the whole report.
	 */
	if (esdm_status(esdm_shm_status->info, sizeof(esdm_shm_status->info)) ==
	    -EMSGSIZE) {
		esdm_logger(
			LOGGER_WARN, LOGGER_C_ANY,
			"Status report truncated to the %zu bytes of the shared memory segment\n",
			sizeof(esdm_shm_status->info));
	}
	esdm_shm_status->infolen = strlen(esdm_shm_status->info);
	esdm_shm_status->unpriv_threads = esdm_config_online_nodes();

	/*
	 * Under the initial DRNG's lock, which the operational state changes
	 * under (esdm_init_ops()): a seeding thread publishing a newer state
	 * between the read and the store would be overwritten for good.
	 */
	mutex_w_lock(&drng->lock);
	esdm_shm_status_set_operational(esdm_state_operational());
	mutex_w_unlock(&drng->lock);
	esdm_shm_status_set_need_entropy();
	/*
	 * The suspend generation of a segment taken over from a predecessor
	 * is kept: its readers compare it with the one they acted on, and a
	 * reset could bring it back to just that value.
	 */
	esdm_shm_status_install_signal_suspend();

	/*
	 * Publish the version last, after a barrier, so a reader that observes
	 * the ready version is guaranteed to also see the populated
	 * info/infolen/unpriv_threads and the state of this server, not that of
	 * a predecessor whose segment it took over.
	 */
	atomic_thread_fence(memory_order_seq_cst);
	esdm_shm_status->version = ESDM_SHM_STATUS_VERSION;
	atomic_thread_fence(memory_order_seq_cst);

	/*
	 * The version is part of what a CUSE daemon acts on, so its change is
	 * announced like every other one: a poll checker that looked while the
	 * version was withdrawn and then found it published would otherwise
	 * wait on its semaphore without having seen this status - the posts
	 * above came before the version.
	 */
	esdm_shm_status_up();

	return 0;
}

static void esdm_shm_status_exit_common(bool cleanup_ipc)
{
	struct esdm_shm_status *status = esdm_shm_status;

	/*
	 * Withdraw the version before the wakeup: readers take a segment
	 * without it as one no server publishes to, and the CUSE daemons then
	 * follow the kernel's device their calls fall back to.
	 */
	if (status) {
		status->version = 0;
		atomic_thread_fence(memory_order_seq_cst);
	}

	/* Notify the client to inform that the server exists */
	esdm_shm_status_server_exit();
	esdm_shm_status_delete_shm();
	esdm_shm_status_delete_sem();

	/*
	 * The removal is configurable: clients (e.g. the CUSE daemons) monitor
	 * the SHM segment and the semaphores, and keeping them allows the
	 * clients to survive a server restart without being restarted too -
	 * see esdm_config_ipc_cleanup_set(). Note that this in-process attempt
	 * fails with EPERM once the caller permanently dropped its privileges;
	 * the esdm-server therefore disables it and delegates the cleanup to
	 * its privileged PID namespace supervisor - see
	 * esdm_rpc_server_cleanup().
	 */
	if (cleanup_ipc && esdm_config_ipc_cleanup())
		esdm_shm_status_cleanup_ipc();
}

void esdm_shm_status_exit(void)
{
	esdm_shm_status_exit_common(true);
}

int esdm_shm_status_reinit(void)
{
	int ret;

	/*
	 * Latent edge: esdm_shm_status_create_shm() compares the existing
	 * segment's owner against the current geteuid(). If a reinit happens
	 * after the server has dropped privileges, geteuid() no longer matches
	 * the euid that created the original segment (e.g. root at first init),
	 * so the still-valid segment is treated as foreign and evicted and
	 * recreated under the reduced uid. This is benign - exit() already
	 * detaches and the recreated segment is immediately republished - but
	 * it does churn the segment and momentarily resets it to version 0.
	 *
	 * Never run the IPC cleanup here: reinit means the process keeps
	 * serving, so destroying the segment/semaphores would recreate them
	 * under the same names while already-attached clients keep their
	 * orphaned mapping and wait on the unlinked semaphores forever.
	 * Detach/reattach only; full cleanup belongs to the final exit.
	 */
	esdm_shm_status_exit_common(false);
	CKINT(esdm_shm_status_init());

out:
	return ret;
}
