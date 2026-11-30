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
#include <limits.h>
#include <linux/random.h>
#include <poll.h>
#include <semaphore.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/shm.h>
#include <time.h>
#include <unistd.h>

#include <stdatomic.h>
#include <stdbool.h>
#include "cuse_device.h"
#include "cuse_helper.h"
#include "esdm_rpc_client.h"
#include "esdm_rpc_service.h"
#include "helper.h"
#include "linux_support.h"
#include "esdm_logger.h"
#include "math_helper.h"
#include "memset_secure.h"
#include "mutex.h"
#include "mutex_w.h"
#include "privileges.h"
#include "queue.h"
#include "ret_checkers.h"
#include "threading_support.h"

/******************************************************************************
 * Bind mount handling code
 ******************************************************************************/

static char *mount_src = NULL;
static char *mount_dst = NULL;

/******************************************************************************
 * Shared memory segment
 ******************************************************************************/

static struct esdm_shm_status *esdm_cuse_shm_status = NULL;
static atomic_llong next_fh = 1;

/*
 * The suspend generation of the status segment this daemon has acted on. The
 * segment's counter is shared with the other CUSE daemon and never cleared by
 * a reader: each daemon wakes its pollers once per generation it has not seen.
 */
static atomic_uint esdm_cuse_suspend_seen = 0;

/*
 * Is there a suspend notification the poll checker has yet to act on? The
 * generation this is answered with is handed out, if asked for.
 */
static bool esdm_cuse_suspend_pending(unsigned int *suspend_gen)
{
	unsigned int gen = atomic_load(&esdm_cuse_shm_status->suspend_gen);

	if (suspend_gen)
		*suspend_gen = gen;
	return gen != atomic_load(&esdm_cuse_suspend_seen);
}

static int esdm_cuse_shm_status_avail(void)
{
	static int initialized = 0;
	int ret = (esdm_cuse_shm_status &&
		   esdm_cuse_shm_status->version == ESDM_SHM_STATUS_VERSION);

	if (ret && !initialized)
		initialized = 1;

	return ret;
}

static void esdm_cuse_shm_status_close_shm(void)
{
	if (esdm_cuse_shm_status) {
		shmdt(esdm_cuse_shm_status);
		esdm_cuse_shm_status = NULL;
	}
}

/* The unit test attaches for writing, as it plays the server as well */
#ifndef ESDM_CUSE_SHM_ATTACH_FLAGS
#define ESDM_CUSE_SHM_ATTACH_FLAGS SHM_RDONLY
#endif

static int esdm_cuse_shm_status_create_shm(void)
{
	int esdm_cuse_shmid = -1;
	int errsv, create_shm;
	void *tmp;

	key_t key = esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS);

	esdm_cuse_shmid = shmget(key, sizeof(struct esdm_shm_status),
				 S_IRUSR | S_IRGRP | S_IROTH);
	create_shm = (errno == ENOENT) ? 1 : 0;

	/*
	 * An existing segment is used as found, never removed: one without
	 * attachment may be the one a starting server is about to attach, and
	 * removing it would leave this client on a segment nobody writes. The
	 * server takes over a stale segment of its own.
	 *
	 * Ownership is not enforced here: a client cannot know the server's
	 * uid (it may run unprivileged), so rejecting on owner would break
	 * legitimate cross-uid deployments and could strand a client whose
	 * segment the server later re-creates. The server evicts any
	 * foreign-owned segment on startup, which is the authoritative defense
	 * against a planted status segment.
	 */

	if (esdm_cuse_shmid < 0) {
		if (create_shm) {
			esdm_cuse_shmid =
				shmget(key, sizeof(struct esdm_shm_status),
				       IPC_CREAT | S_IRUSR | S_IWUSR | S_IRGRP |
					       S_IROTH);
			if (esdm_cuse_shmid < 0) {
				errsv = errno;
				esdm_logger(
					LOGGER_ERR, LOGGER_C_ANY,
					"ESDM shared memory segment creation failed: %s\n",
					strerror(errsv));
				return -errsv;
			}
		}
	}

	/*
	 * Read-only: this side only reads the status. A mapping it cannot
	 * write keeps a defect here from changing what the server and the
	 * other readers see.
	 */
	tmp = shmat(esdm_cuse_shmid, NULL, ESDM_CUSE_SHM_ATTACH_FLAGS);
	if (tmp == (void *)-1) {
		errsv = errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_CUSE,
			    "Attaching to shared memory segment failed: %s\n",
			    strerror(errsv));
		esdm_cuse_shm_status_close_shm();
		return -errsv;
	}
	esdm_cuse_shm_status = tmp;

	/* No poller waits yet: the notifications so far concern none */
	atomic_store(&esdm_cuse_suspend_seen,
		     atomic_load(&esdm_cuse_shm_status->suspend_gen));

	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE,
		    "ESDM shared memory segment successfully attached to\n");

	return 0;
}

/******************************************************************************
 * Semaphore for shared memory segment
 ******************************************************************************/

static atomic_bool esdm_cuse_poll_thread_shutdown = false;
/*
 * Predicate for the init handshake below: without it, the checker's
 * thread_wake_all() can fire before esdm_cuse_init() reaches its wait, losing
 * the wakeup and hanging startup.
 */
static atomic_bool esdm_cuse_poll_checker_ready = false;

/*
 * Active FUSE session, published by main_common() while the session loop runs.
 * The termination signal handler reads it to request a clean loop exit via the
 * async-signal-safe fuse_session_exit(). volatile so the handler sees the
 * current value; pointer-sized loads/stores are atomic on supported platforms.
 */
static struct fuse_session *volatile esdm_cuse_session;
/* A termination signal arrived before the session was published */
static volatile sig_atomic_t esdm_cuse_exit_requested;
static sem_t *esdm_cuse_semid = SEM_FAILED;
static const char *esdm_sem_name = NULL;

static void esdm_cuse_shm_status_down(void)
{
	struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };

	if (esdm_cuse_semid == SEM_FAILED) {
		esdm_logger(LOGGER_ERR, LOGGER_C_CUSE,
			    "Cannot use semaphore\n");
		return;
	}

	/*
	 * No server publishes its status: poll() follows the kernel's device
	 * meanwhile, which posts nothing, so look again every second.
	 */
	if (!esdm_cuse_shm_status_avail()) {
		nanosleep(&ts, NULL);
		return;
	}

	/* The server is terminating, do not block any more */
	if (atomic_load(&esdm_cuse_poll_thread_shutdown))
		return;

	if (sem_wait(esdm_cuse_semid))
		esdm_logger(LOGGER_ERR, LOGGER_C_CUSE,
			    "Cannot use semaphore\n");
}

static void esdm_cuse_shm_status_close_sem(void)
{
	if (esdm_cuse_semid != SEM_FAILED) {
		sem_t *tmp = esdm_cuse_semid;

		esdm_cuse_semid = SEM_FAILED;
		sem_close(tmp);
	}
}

static int esdm_cuse_shm_status_create_sem(void)
{
	int errsv;

	if (!esdm_sem_name)
		return -EFAULT;

	esdm_cuse_semid = sem_open(esdm_sem_name, O_CREAT | O_EXCL, 0644, 0);
	if (esdm_cuse_semid == SEM_FAILED) {
		if (errno == EEXIST) {
			esdm_cuse_semid =
				sem_open(esdm_sem_name, O_CREAT, 0644, 0);
			if (esdm_cuse_semid == SEM_FAILED)
				goto err;
		} else {
			goto err;
		}
	}

	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE,
		    "ESDM change indicator semaphore initialized\n");

	return 0;

err:
	errsv = errno;
	esdm_logger(LOGGER_ERR, LOGGER_C_ANY,
		    "ESDM change indicator semaphore creation failed: %s\n",
		    strerror(errsv));
	return -errsv;
}

/******************************************************************************
 * Signal handler
 ******************************************************************************/

static DECLARE_WAIT_QUEUE(esdm_cuse_poll_checker_wait);

static void esdm_cuse_term(void)
{
	atomic_store(&esdm_cuse_poll_thread_shutdown, true);
	thread_wake_all(&esdm_cuse_poll_checker_wait);
	if (esdm_cuse_semid != SEM_FAILED)
		sem_post(esdm_cuse_semid);

	thread_stop_spawning();

	/*
	 * We forcefully kill the SHM monitor thread as most likely it is
	 * waiting in sem_wait.
	 */
	thread_release(true, true);

	esdm_rpcc_fini_priv_service();
	esdm_rpcc_fini_unpriv_service();

	esdm_cuse_shm_status_close_shm();
	esdm_cuse_shm_status_close_sem();

	/* Return code is irrelevant here */
	esdm_cuse_bind_unmount(&mount_src, &mount_dst);
}

/* terminate the daemon cleanly */
static void esdm_cuse_sig_handler(int sig)
{
	struct fuse_session *se = esdm_cuse_session;

	(void)sig;

	/*
	 * Async-signal-safe only. fuse_session_exit() merely sets the session's
	 * exit flag, which makes fuse_session_loop() return so the real teardown
	 * (esdm_cuse_term) runs in normal context in main_common(). We must NOT
	 * call esdm_cuse_term(), esdm_logger(), free(), thread join/cancel,
	 * shmdt/sem_close, umount, or exit() from here: none are
	 * async-signal-safe and several could self-deadlock against an
	 * interrupted worker (e.g. holding the malloc arena or a mutex).
	 */
	esdm_cuse_exit_requested = 1;
	if (se)
		fuse_session_exit(se);
}

/*
 * Only the asynchronous termination signals of linux_term_signals() get the
 * graceful handler: it makes the FUSE loop return so teardown (incl.
 * bind-unmount) runs in normal context. Synchronous fault signals (SIGSEGV/
 * SIGBUS/SIGILL/SIGFPE/SIGABRT/SIGSYS/SIGTRAP) are deliberately left at their
 * default disposition - a "set flag and return" handler would loop forever on
 * the faulting instruction, and running teardown from a fault context is
 * unsafe; a core dump is more useful there.
 */
static int esdm_cuse_install_sig_handler(void)
{
	int term_signals[LINUX_TERM_SIGNALS_MAX];
	unsigned int i, nr_term_signals = linux_term_signals(term_signals);
	struct sigaction sa;

	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE,
		    "Install termination signal handler\n");

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = esdm_cuse_sig_handler;
	sigemptyset(&sa.sa_mask);
	/*
	 * No SA_RESTART: the FUSE loop's read() must return EINTR so the loop
	 * observes the exit flag set by fuse_session_exit() above. (glibc's
	 * signal() defaults to SA_RESTART, which would suppress that.)
	 * SIGPIPE is intentionally left untouched (control mechanism for
	 * Protobuf-C-RPC).
	 */
	sa.sa_flags = 0;

	for (i = 0; i < nr_term_signals; i++)
		sigaction(term_signals[i], &sa, NULL);

	return 0;
}

/******************************************************************************
 * CUSE helper
 ******************************************************************************/

#if 0
static bool esdm_cuse_fips_enabled(void)
{
	static char fipsflag[1] = { 'A' };
	size_t n = 0;

	if (fipsflag[0] == 'A') {
#ifdef HAVE_SECURE_GETENV
		if (secure_getenv("ESDM_SERVER_FORCE_FIPS")) {
#else
		if (getenv("ESDM_SERVER_FORCE_FIPS")) {
#endif
			fipsflag[0] = 1;
		} else {
			FILE *fipsfile = NULL;

			fipsfile = fopen("/proc/sys/crypto/fips_enabled", "r");
			if (!fipsfile) {
				if (errno == ENOENT) {
					/* FIPS support not enabled in kernel */
					return 0;
				} else {
					esdm_logger(LOGGER_ERR, LOGGER_C_CUSE,
						"FIPS: Cannot open fips_enabled file: %s\n",
						strerror(errno));
					return -EIO;
				}
			}

			n = fread((void *)fipsflag, 1, 1, fipsfile);
			fclose(fipsfile);
			if (n != 1) {
				esdm_logger(LOGGER_ERR, LOGGER_C_CUSE,
				       "FIPS: Cannot read FIPS flag\n");
				return false;
			}
		}
	}

	return (fipsflag[0] == '1');
}
#endif

static const char *esdm_cuse_unprivileged_user = "nobody";

/* Set with --pid_namespace, see esdm_cuse_client_privileged() */
static bool esdm_cuse_pid_namespace = false;

static bool esdm_cuse_client_privileged(fuse_req_t req)
{
	const struct fuse_ctx *ctx = fuse_req_ctx(req);
	bool privileged;
	int ret;

	/*
	 * In a PID namespace of its own the daemon sees callers as PID 0 and
	 * cannot look them up. Fall back to root then, which unlike the
	 * kernel's check admits root without CAP_SYS_ADMIN.
	 */
	if (esdm_cuse_pid_namespace || !ctx->pid) {
		privileged = !ctx->uid;
		goto out;
	}

	/*
	 * Like the kernel, require CAP_SYS_ADMIN of the calling thread, not
	 * root: the daemon acts with its own CAP_SYS_ADMIN, which a root
	 * service without it must not reach. ctx->pid, blocked in the ioctl,
	 * cannot be reused meanwhile; a failed lookup refuses the request.
	 */
	ret = linux_task_has_cap_sys_admin(ctx->pid);
	if (ret < 0)
		esdm_logger(LOGGER_WARN, LOGGER_C_CUSE,
			    "Cannot check the capabilities of caller %d: %s\n",
			    (int)ctx->pid, strerror(-ret));
	privileged = (ret == 1);

out:
	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE, "CUSE caller %sprivileged\n",
		    privileged ? "" : "un");
	return privileged;
}

/*
 * When a privilege level is changed, the write lock must be taken to ensure
 * that no other caller is executing at the same time. If the privilege level
 * remains, a reader lock can be taken allowing concurrent unprivileged
 * operations.
 */
/*
 * Writer-preferring: the unprivileged read/write paths hold the reader lock
 * across a full server RPC, so with the default reader-preferring rwlock a
 * flood of concurrent unprivileged read()/write() calls could starve the
 * writer lock indefinitely and block every privileged ioctl (RNDADDENTROPY,
 * RNDRESEEDCRNG, RNDCLEARPOOL) - an unprivileged denial of service against the
 * admin control path.
 */
static mutex_t esdm_cuse_priv = MUTEX_UNLOCKED_PREFER_WRITER;

/* Only for a caller esdm_cuse_client_privileged() accepted */
static void esdm_cuse_raise_privilege_transient(void)
{
	mutex_lock(&esdm_cuse_priv);
	raise_privilege_transient(0, 0);
}

static void esdm_cuse_drop_privilege_transient(void)
{
	drop_privileges_transient(esdm_cuse_unprivileged_user);
	mutex_unlock(&esdm_cuse_priv);
}

static void esdm_cuse_unpriv_call_start(void)
{
	mutex_reader_lock(&esdm_cuse_priv);
}

static void esdm_cuse_unpriv_call_end(void)
{
	mutex_reader_unlock(&esdm_cuse_priv);
}

/******************************************************************************
 * CUSE callback handler
 ******************************************************************************/
void esdm_cuse_open(fuse_req_t req, struct fuse_file_info *fi)
{
	fi->fh = (uint64_t)(atomic_fetch_add(&next_fh, 1) + 1);
	fuse_reply_open(req, fi);
}

static int esdm_cuse_interrupt(void *data)
{
	fuse_req_t req = (fuse_req_t)data;

	if (!req)
		return 0;
	return !!fuse_req_interrupted(req);
}

/* Wait 1, 2, 4, 8, then 16 ms before asking again, as the RPC client does */
static void esdm_cuse_poll_wait(unsigned int *polls)
{
	struct timespec ts = { .tv_nsec = (1L << *polls) * 1000000L };

	if (*polls < 4)
		(*polls)++;
	nanosleep(&ts, NULL);
}

void esdm_cuse_read_internal(fuse_req_t req, size_t size, off_t off,
			     struct fuse_file_info *fi, get_func_t get,
			     int fallback_fd)
{
	uint8_t tmpbuf_s[64] = { 0 }, *tmpbuf_p = tmpbuf_s, *tmpbuf = NULL;
	size_t read_bytes = 0;
	unsigned int polls = 0;
	ssize_t ret = 0;

	(void)off;

	/*
	 * size is limited by fuse to its maximum request size, mostly
	 * 131072 byte
	 */
	if (size > sizeof(tmpbuf_s)) {
		tmpbuf = calloc(1, size);
		CKNULL(tmpbuf, -ENOMEM);
		tmpbuf_p = tmpbuf;
	}

	fallback_fd = esdm_test_fallback_fd(fallback_fd);

	/*
	 * No getter waits under esdm_cuse_priv: a privileged ioctl waiting for
	 * it would queue every later caller behind that wait (writer
	 * preference). The waiting getters are asked in their non-waiting
	 * form, and the wait happens below with the lock dropped.
	 *
	 * O_SYNC is __O_SYNC | O_DSYNC, a test of O_SYNC alone takes O_DSYNC.
	 */
	if ((fi->flags & O_SYNC) == O_SYNC)
		get = esdm_rpcc_get_random_bytes_pr_noblock_int;
	else if (get == esdm_rpcc_get_random_bytes_full_int)
		get = esdm_rpcc_get_random_bytes_full_noblock_int;

	/*
	 * fuse automatically chunks requests, e.g. for a 1MB read
	 * multiple <= 131072 byte reads are typically performed, try to fill
	 * them up.
	 */
	while (read_bytes < size) {
		size_t todo = min_size(ESDM_RPC_MAX_DATA, size - read_bytes);

		esdm_cuse_unpriv_call_start();
		esdm_invoke(get(tmpbuf_p + read_bytes, todo, req));
		esdm_cuse_unpriv_call_end();

		/*
		 * Nothing at hand: /dev/random before the ESDM is operational,
		 * or every DRNG awaits its reseed - wait for that. /dev/urandom
		 * keeps its getter, whose -EOPNOTSUPP reads the kernel's device
		 * below once the ESDM is not operational any more.
		 */
		if (ret == -EAGAIN) {
			/* As the kernel's device, never wait with O_NONBLOCK */
			if (fi->flags & O_NONBLOCK) {
				if (read_bytes)
					break;
				goto out;
			}
			if (fuse_req_interrupted(req)) {
				ret = -EINTR;
				goto out;
			}
			esdm_cuse_poll_wait(&polls);
			continue;
		}
		polls = 0;

		/*
		 * If call to the ESDM server failed, let us fall back to the
		 * fallback file descriptor. Yet, we do not cover for short
		 * reads as this entire CUSE handling is prone to short reads
		 * as outlined below. Thus, the caller needs to handle this
		 * appropriately.
		 */
		if (ret < 0 && fallback_fd > -1) {
			esdm_logger(
				LOGGER_VERBOSE, LOGGER_C_CUSE,
				"Use fallback to provide data due to RPC error code %zd\n",
				ret);
			ret = read(fallback_fd, tmpbuf_p + read_bytes, todo);
			if (ret < 0)
				ret = -errno;

			/*
			 * A 0-byte read (EOF - e.g. a regular-file fallback in
			 * test setups; a device never EOFs) would loop forever
			 * as read_bytes stops advancing. Fail the request
			 * instead.
			 */
			if (ret == 0)
				ret = -EIO;
		}

		if (ret < 0)
			goto out;
		read_bytes += (size_t)ret;
	}
	/*
	 * Short only with O_NONBLOCK. The reply frees req, also when it fails:
	 * no second one below.
	 */
	fuse_reply_buf(req, (const char *)tmpbuf_p, read_bytes);
	ret = 0;

out:
	if (tmpbuf) {
		memset_secure(tmpbuf, 0, size);
		free(tmpbuf);
	} else {
		memset_secure(tmpbuf_s, 0, sizeof(tmpbuf_s));
	}

	if (ret < 0)
		fuse_reply_err(req, (int)-ret);
}

void esdm_cuse_write_internal(fuse_req_t req, const char *buf, size_t size,
			      off_t off, struct fuse_file_info *fi,
			      int fallback_fd)
{
	size_t written = 0;
	/*
	 * Default to success so a zero-length write (size == 0, loop body never
	 * runs) is reported as a successful 0-byte write rather than EFAULT.
	 */
	ssize_t ret = 0;

	(void)fi;
	(void)off;

	fallback_fd = esdm_test_fallback_fd(fallback_fd);

	while (written < size) {
		size_t todo = min_size(ESDM_RPC_MAX_DATA, size - written);

		esdm_cuse_unpriv_call_start();
		esdm_invoke(esdm_rpcc_write_data_int(
			(const uint8_t *)buf + written, todo, req));
		esdm_cuse_unpriv_call_end();
		if (ret == 0)
			written += todo;
		else
			goto err;
	}

	goto out;

err:
	/*
	 * If call to the ESDM server failed, let us fall back to the
	 * fallback file descriptor. It writes the entire buffer into the
	 * fallback as we do not consider a mix-n-match of data written to
	 * ESDM and data written to the fallback as appropriate.
	 */
	if (ret < 0 && fallback_fd > -1) {
		esdm_logger(
			LOGGER_VERBOSE, LOGGER_C_CUSE,
			"Use fallback to provide data due to RPC error code %zd\n",
			ret);
		written = 0;
		do {
			ret = write(fallback_fd, buf + written, size - written);
			if (ret > 0)
				written += (size_t)ret;
			else if (ret < 0)
				ret = -errno;
		} while (ret > 0 && written < size);

		/*
		 * A short fallback write (e.g. write() returning 0) must not be
		 * reported to the caller as a successful full write.
		 */
		if (ret >= 0 && written < size)
			ret = -EIO;
	}

out:
	if (ret < 0)
		fuse_reply_err(req, (int)-ret);
	else
		fuse_reply_write(req, written);
}

/*
 * Did a request that credits entropy possibly reach the ESDM? The RPC client
 * does not send such a request twice and reports its outcome as unknown with
 * these errors: the request was written and no usable answer came - none in
 * time or after an interruption (-ETIMEDOUT), none before the server closed
 * the connection (-ECONNRESET), one with an invalid header or to another
 * request (-EPROTO, -EOVERFLOW), one that does not decode (-EFAULT). The ESDM
 * may have credited the entropy then, and the kernel must not credit it a
 * second time. Every other error is one of a request that was not sent - no
 * server to connect to - or one the ESDM answered with, having refused it.
 */
static bool esdm_cuse_rpc_outcome_unknown(int ret)
{
	switch (ret) {
	case -ETIMEDOUT:
	case -ECONNRESET:
	case -EPROTO:
	case -EOVERFLOW:
	case -EFAULT:
		return true;
	default:
		return false;
	}
}

void esdm_cuse_ioctl(int backend_fd, fuse_req_t req, unsigned long cmd,
		     void *arg, struct fuse_file_info *fi, unsigned flags,
		     const void *in_buf, size_t in_bufsz, size_t out_bufsz)
{
	const struct rand_pool_info *rpi;
	uint32_t ent_count_bits;
	int ret;

	(void)fi;

	backend_fd = esdm_test_fallback_fd(backend_fd);

	if (flags & FUSE_IOCTL_COMPAT) {
		fuse_reply_err(req, ENOSYS);
		return;
	}

	switch (cmd) {
	case RNDGETENTCNT:
		if (!out_bufsz) {
			struct iovec iov = { arg, sizeof(ent_count_bits) };

			fuse_reply_ioctl_retry(req, NULL, 0, &iov, 1);
		} else {
			esdm_cuse_unpriv_call_start();
			esdm_invoke(esdm_rpcc_rnd_get_ent_cnt_int(
				&ent_count_bits, req));
			esdm_cuse_unpriv_call_end();
			if (ret)
				fuse_reply_err(req, -ret);
			else
				fuse_reply_ioctl(req, 0, &ent_count_bits,
						 sizeof(ent_count_bits));
		}
		break;
	case RNDADDTOENTCNT:
		if (!in_bufsz || in_bufsz < sizeof(ent_count_bits)) {
			struct iovec iov = { arg, sizeof(ent_count_bits) };
			fuse_reply_ioctl_retry(req, &iov, 1, NULL, 0);
		} else {
			ent_count_bits = *(uint32_t *)in_buf;

			/* The argument is an int: as the kernel and esdm_cdev */
			if (ent_count_bits > INT_MAX) {
				fuse_reply_err(req, EINVAL);
				return;
			}

			/*
			 * This operation requires privileges. Thus, raise the
			 * privilege level to the same level as the caller has.
			 */
			if (!esdm_cuse_client_privileged(req)) {
				fuse_reply_err(req, EPERM);
				return;
			}
			esdm_cuse_raise_privilege_transient();
			esdm_invoke(esdm_rpcc_rnd_add_to_ent_cnt_int(
				ent_count_bits, req));
			/*
			 * In case of an error, update the kernel - not when
			 * the request may have reached the ESDM, which may
			 * have credited it: it must not count twice.
			 */
			if (ret && !esdm_cuse_rpc_outcome_unknown(ret) &&
			    backend_fd >= 0) {
				if (ioctl(backend_fd, RNDADDTOENTCNT,
					  &ent_count_bits) == -1)
					ret = -errno;
				else
					ret = 0;
			}
			esdm_cuse_drop_privilege_transient();
			if (ret)
				fuse_reply_err(req, -ret);
			else
				fuse_reply_ioctl(req, 0, NULL, 0);
		}
		break;
	case RNDADDENTROPY:
		rpi = (const struct rand_pool_info *)in_buf;

		if (in_bufsz < sizeof(struct rand_pool_info)) {
			struct iovec iov = { arg,
					     sizeof(struct rand_pool_info) };

			fuse_reply_ioctl_retry(req, &iov, 1, NULL, 0);
		} else if (rpi->buf_size < 0) {
			fuse_reply_err(req, EINVAL);
		} else if ((size_t)rpi->buf_size !=
			   in_bufsz - sizeof(struct rand_pool_info)) {
			struct iovec iov = { arg,
					     sizeof(struct rand_pool_info) +
						     (size_t)rpi->buf_size };

			fuse_reply_ioctl_retry(req, &iov, 1, NULL, 0);
		} else if (rpi->entropy_count < 0 ||
			   (uint64_t)rpi->entropy_count >
				   (uint64_t)rpi->buf_size * 8) {
			/*
			 * Reject a negative entropy_count (which would otherwise
			 * become a huge value once cast to uint32_t) and any
			 * claim of more entropy bits than the supplied buffer
			 * can hold - stricter than the kernel, which takes it.
			 */
			fuse_reply_err(req, EINVAL);
		} else {
			/*
			 * This operation requires privileges. Thus, raise the
			 * privilege level to the same level as the caller has.
			 */
			if (!esdm_cuse_client_privileged(req)) {
				fuse_reply_err(req, EPERM);
				return;
			}
			esdm_cuse_raise_privilege_transient();

			esdm_invoke(esdm_rpcc_rnd_add_entropy_int(
				(const uint8_t *)rpi->buf,
				(size_t)rpi->buf_size,
				(uint32_t)rpi->entropy_count, req));

			/* In case of an error, update the kernel, as above */
			if (ret && !esdm_cuse_rpc_outcome_unknown(ret) &&
			    backend_fd >= 0) {
				if (ioctl(backend_fd, RNDADDENTROPY, rpi) == -1)
					ret = -errno;
				else
					ret = 0;
			}
			esdm_cuse_drop_privilege_transient();
			if (ret)
				fuse_reply_err(req, -ret);
			else
				fuse_reply_ioctl(req, 0, NULL, 0);
		}
		break;
	case RNDZAPENTCNT:
	case RNDCLEARPOOL:
		/*
		 * This operation requires privileges. Thus, raise the
		 * privilege level to the same level as the caller has.
		 */
		if (!esdm_cuse_client_privileged(req)) {
			fuse_reply_err(req, EPERM);
			return;
		}
		esdm_cuse_raise_privilege_transient();
		esdm_invoke(esdm_rpcc_rnd_clear_pool_int(req));
		if (!ret) {
			if (backend_fd >= 0 &&
			    ioctl(backend_fd, RNDCLEARPOOL) == -1)
				ret = -errno;
		}
		esdm_cuse_drop_privilege_transient();
		if (ret)
			fuse_reply_err(req, -ret);
		else
			fuse_reply_ioctl(req, 0, NULL, 0);
		break;
	case RNDRESEEDCRNG:
		/*
		 * This operation requires privileges. Thus, raise the
		 * privilege level to the same level as the caller has.
		 */
		if (!esdm_cuse_client_privileged(req)) {
			fuse_reply_err(req, EPERM);
			return;
		}
		esdm_cuse_raise_privilege_transient();
		esdm_invoke(esdm_rpcc_rnd_reseed_crng_int(req));
		if (!ret) {
			if (backend_fd >= 0 &&
			    ioctl(backend_fd, RNDRESEEDCRNG) == -1)
				ret = -errno;
		}
		esdm_cuse_drop_privilege_transient();
		if (ret)
			fuse_reply_err(req, -ret);
		else
			fuse_reply_ioctl(req, 0, NULL, 0);
		break;

	/* ESDM-specific IOCTL: get ESDM information */
	case 42: {
		size_t infolen;

		if (!esdm_cuse_shm_status) {
			fuse_reply_err(req, EAGAIN);
			break;
		}

		/* Clamp infolen to buffer bounds to prevent overread */
		infolen = esdm_cuse_shm_status->infolen;
		if (infolen > ESDM_SHM_STATUS_INFO_SIZE)
			infolen = ESDM_SHM_STATUS_INFO_SIZE;

		if (out_bufsz < infolen) {
			struct iovec iov = { arg, infolen };

			fuse_reply_ioctl_retry(req, NULL, 0, &iov, 1);
		} else {
			fuse_reply_ioctl(req, 0, esdm_cuse_shm_status->info,
					 infolen);
		}
		break;
	}

	/* ESDM-specific IOCTL: Reseed kernel directly */
	case 43:
		rpi = (const struct rand_pool_info *)in_buf;

		if (in_bufsz < sizeof(struct rand_pool_info)) {
			struct iovec iov = { arg,
					     sizeof(struct rand_pool_info) };

			fuse_reply_ioctl_retry(req, &iov, 1, NULL, 0);
		} else if (rpi->buf_size < 0) {
			fuse_reply_err(req, EINVAL);
		} else if ((size_t)rpi->buf_size !=
			   in_bufsz - sizeof(struct rand_pool_info)) {
			struct iovec iov = { arg,
					     sizeof(struct rand_pool_info) +
						     (size_t)rpi->buf_size };

			fuse_reply_ioctl_retry(req, &iov, 1, NULL, 0);
		} else {
			/*
			 * This operation requires privileges. Thus, raise the
			 * privilege level to the same level as the caller has.
			 */
			if (!esdm_cuse_client_privileged(req)) {
				fuse_reply_err(req, EPERM);
				return;
			}
			esdm_cuse_raise_privilege_transient();
			if (backend_fd >= 0 &&
			    ioctl(backend_fd, RNDADDENTROPY, rpi) == -1)
				ret = -errno;
			else
				ret = 0;
			esdm_cuse_drop_privilege_transient();
			if (ret)
				fuse_reply_err(req, -ret);
			else
				fuse_reply_ioctl(req, 0, NULL, 0);
		}
		break;

	/* ESDM-specific IOCTL: force reseed of kernel CRNG directly */
	case 44:
		/*
		* This operation requires privileges. Thus, raise the
		* privilege level to the same level as the caller has.
		*/
		if (!esdm_cuse_client_privileged(req)) {
			fuse_reply_err(req, EPERM);
			return;
		}
		esdm_cuse_raise_privilege_transient();
		if (backend_fd >= 0 && ioctl(backend_fd, RNDRESEEDCRNG) == -1)
			ret = -errno;
		else
			ret = 0;
		esdm_cuse_drop_privilege_transient();
		if (ret)
			fuse_reply_err(req, -ret);
		else
			fuse_reply_ioctl(req, 0, NULL, 0);
		break;

	default:
		fuse_reply_err(req, EINVAL);
	}
}

/******************************************************************************
 * Poll system call handler
 ******************************************************************************/

/*
 * Registered poll handles are kept in a dynamically grown singly-linked list
 * rather than a fixed global array: a fixed cap was shared across all clients,
 * so a single process could pin every slot and make poll() silently block
 * forever for every other user (a cross-user denial of service). The list is
 * bounded only by the number of file descriptors currently polling, which the
 * OS already limits per process. All access is serialized by esdm_cuse_ph_lock.
 */
struct esdm_cuse_poll {
	uint64_t fh;
	struct fuse_pollhandle *ph;
	uint32_t poll_events;
	struct esdm_cuse_poll *next;
};
static struct esdm_cuse_poll *esdm_cuse_poll_list;
static DEFINE_MUTEX_W_UNLOCKED(esdm_cuse_ph_lock);

/*
 * Unlink and free every registration for fh, returning the events they waited
 * for; caller holds esdm_cuse_ph_lock.
 */
static uint32_t esdm_cuse_poll_remove_fh(uint64_t fh, bool notify)
{
	struct esdm_cuse_poll **pp = &esdm_cuse_poll_list;
	uint32_t events = 0;

	while (*pp) {
		struct esdm_cuse_poll *node = *pp;

		if (node->fh == fh) {
			events |= node->poll_events;
			if (notify)
				fuse_notify_poll(node->ph);
			fuse_pollhandle_destroy(node->ph);
			*pp = node->next;
			free(node);
		} else {
			pp = &node->next;
		}
	}

	return events;
}

/* The kernel device reads and writes fall back to - esdm_cuse_fallback() */
static int esdm_cuse_fallback_fd = -1;
static bool esdm_cuse_nonop_fallback = false;

void esdm_cuse_fallback(int fallback_fd, bool nonop_fallback)
{
	esdm_cuse_fallback_fd = fallback_fd;
	esdm_cuse_nonop_fallback = nonop_fallback;
}

/* What poll() reports for the kernel's device */
static unsigned int esdm_cuse_fallback_pollmask(unsigned int events)
{
	int fd = esdm_test_fallback_fd(esdm_cuse_fallback_fd);
	struct pollfd pfd = { .fd = fd, .events = (short)events };

	/* Without one, reads and writes fail at once: they do not wait */
	if (pfd.fd < 0)
		return events;
	if (poll(&pfd, 1, 0) <= 0)
		return 0;
	return (unsigned int)pfd.revents & events;
}

/* *suspend_gen, if given, receives the suspend generation the mask is of */
static void esdm_cuse_get_pollmask(unsigned int *outmask,
				   unsigned int *suspend_gen)
{
#define ESDM_POLL_READER (POLLIN | POLLRDNORM)
#define ESDM_POLL_WRITER (POLLOUT | POLLWRNORM)

	*outmask = 0;
	if (suspend_gen)
		*suspend_gen = 0;

	/*
	 * Guard against a not-yet-attached status segment, mirroring the other
	 * consumers (e.g. ioctl case 42). Init failure exits the process, so
	 * this is normally unreachable, but keep the access symmetric and safe.
	 */
	if (!esdm_cuse_shm_status)
		return;

	if (!esdm_cuse_shm_status_avail()) {
		/*
		 * No server publishes its status: reads and writes use the
		 * kernel's device, so poll() follows it.
		 */
		*outmask = esdm_cuse_fallback_pollmask(ESDM_POLL_READER |
						       ESDM_POLL_WRITER);
	} else {
		if (atomic_load(&esdm_cuse_shm_status->operational))
			*outmask |= ESDM_POLL_READER;
		else if (esdm_cuse_nonop_fallback)
			*outmask |=
				esdm_cuse_fallback_pollmask(ESDM_POLL_READER);
		if (atomic_load(&esdm_cuse_shm_status->need_entropy))
			*outmask |= ESDM_POLL_WRITER;
	}

	/*
	 * Simply wake the poller no matter what it waits for. The suspend
	 * generation is NOT marked as seen here: doing so as a side effect of
	 * reading the mask would let whichever caller reads it first consume
	 * the event, so pollers already parked in the checker's list would
	 * never be woken. The checker marks it once, after it has evaluated
	 * every registered poll handle against it (see
	 * esdm_cuse_poll_checker()).
	 */
	if (esdm_cuse_suspend_pending(suspend_gen))
		*outmask |= ESDM_POLL_READER | ESDM_POLL_WRITER;

	/* Simply wake the poller no matter what it waits for. */
	if (atomic_load(&esdm_cuse_poll_thread_shutdown))
		*outmask |= ESDM_POLL_READER | ESDM_POLL_WRITER;
}

/* *outmask is already filled with output of esdm_cuse_get_pollmask */
static void esdm_cuse_set_pollmask(unsigned int request_events,
				   unsigned int *outmask)
{
	*outmask &= request_events;
}

/* when extending this function, always check and return error
 * codes first, as they may originate from an interrupted poll/select
 * which causes many bogus events if answered with notify_poll or reply_poll
 */
void esdm_cuse_poll(fuse_req_t req, struct fuse_file_info *fi,
		    struct fuse_pollhandle *ph)
{
	unsigned int sysmask, mask, suspend_gen;
	uint32_t events;
	int err_code;

	if (!fi->poll_events) {
		err_code = EINVAL;
		goto err;
	}

	/*
	 * Check current status and return it if it complies with requested
	 * status.
	 */
	esdm_cuse_get_pollmask(&sysmask, &suspend_gen);
	mask = sysmask;
	esdm_cuse_set_pollmask(fi->poll_events, &mask);
	fuse_reply_poll(req, mask);

	/*
	 * The kernel sends no handle when nobody waited on the file. Such a
	 * poll must not replace the registration of a waiter that registered
	 * meanwhile: a NULL handle wakes nobody.
	 */
	if (!ph)
		return;

	/* cleanup first, as we may have an interrupted poll/select */
	mutex_w_lock(&esdm_cuse_ph_lock);
	{
		/*
		 * Replace any registration of this fh (the kernel has one poll
		 * handle per file, waking all its pollers) but keep its events:
		 * another thread may poll the file for other events.
		 */
		events = fi->poll_events |
			 esdm_cuse_poll_remove_fh(fi->fh, false);
		mask = sysmask;
		esdm_cuse_set_pollmask(events, &mask);

		if (mask) {
			/* Event already available (replied above). */
			fuse_notify_poll(ph);
			fuse_pollhandle_destroy(ph);
		} else {
			struct esdm_cuse_poll *node = calloc(1, sizeof(*node));

			if (!node) {
				/*
				 * Cannot register the handle. Wake the client so
				 * it re-polls rather than blocking forever on an
				 * event it would never be notified of.
				 */
				fuse_notify_poll(ph);
				fuse_pollhandle_destroy(ph);
			} else {
				unsigned int recheck, recheck_gen;

				node->fh = fi->fh;
				node->ph = ph;
				node->poll_events = events;
				node->next = esdm_cuse_poll_list;
				esdm_cuse_poll_list = node;

				/*
				 * Close the register-after-reply window: if the
				 * state became ready between the mask snapshot
				 * above and this registration, deliver it now
				 * instead of waiting for the next state change.
				 * So for a suspend notification newer than the
				 * one the reply was made with: the poll checker
				 * may have acted on it meanwhile, when this
				 * handle was not in its list, and the mask does
				 * not show it any more.
				 */
				esdm_cuse_get_pollmask(&recheck, &recheck_gen);
				esdm_cuse_set_pollmask(events, &recheck);
				if (recheck || recheck_gen != suspend_gen) {
					fuse_notify_poll(node->ph);
					fuse_pollhandle_destroy(node->ph);
					esdm_cuse_poll_list = node->next;
					free(node);
				}
			}
		}
	}
	mutex_w_unlock(&esdm_cuse_ph_lock);

	return;

err:
	fuse_reply_err(req, err_code);
}

/* Poll checker handler executed in separate thread */
static int esdm_cuse_poll_checker(void __unused *unused)
{
	thread_set_name(cuse_poll, 0);

	atomic_store(&esdm_cuse_poll_checker_ready, true);
	thread_wake_all(&esdm_cuse_poll_checker_wait);

	while (!atomic_load(&esdm_cuse_poll_thread_shutdown)) {
		unsigned int sysmask, mask, suspend_gen = 0;
		bool sysmask_set = false;
		struct esdm_cuse_poll **pp;

		mutex_w_lock(&esdm_cuse_ph_lock);

		/*
		 * Capture the suspend generation for this pass so that exactly
		 * it is marked as seen below, after every registered handle
		 * has been evaluated against it.
		 */
		if (esdm_cuse_shm_status)
			suspend_gen = atomic_load(
				&esdm_cuse_shm_status->suspend_gen);

		pp = &esdm_cuse_poll_list;
		while (*pp) {
			struct esdm_cuse_poll *node = *pp;

			/* Get the mask once for this loop */
			if (!sysmask_set) {
				esdm_cuse_get_pollmask(&sysmask, NULL);
				sysmask_set = true;
			}

			mask = sysmask;
			esdm_cuse_set_pollmask(node->poll_events, &mask);

			if (!mask) {
				pp = &node->next;
				continue;
			}

			fuse_notify_poll(node->ph);
			fuse_pollhandle_destroy(node->ph);
			*pp = node->next;
			free(node);
		}

		/*
		 * Mark the generation captured above as seen only now - every
		 * poll handle in the list has just been woken by it. A
		 * notification that arrived since is a newer generation and
		 * posts the status semaphore, so it is not lost; the segment
		 * is not written, as the other CUSE daemon reads the same
		 * counter.
		 */
		if (esdm_cuse_shm_status)
			atomic_store(&esdm_cuse_suspend_seen, suspend_gen);

		mutex_w_unlock(&esdm_cuse_ph_lock);
		esdm_cuse_shm_status_down();
	}

	return 0;
}

void esdm_cuse_release(fuse_req_t req, struct fuse_file_info *fi)
{
	mutex_w_lock(&esdm_cuse_ph_lock);
	esdm_cuse_poll_remove_fh(fi->fh, true);
	mutex_w_unlock(&esdm_cuse_ph_lock);

	fuse_reply_err(req, 0);
}

/******************************************************************************
 * CUSE daemon
 ******************************************************************************/

void esdm_cuse_init_done(void *userdata)
{
	int ret;

	(void)userdata;

	if (mount_src) {
		if (chmod(mount_src, S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP |
					     S_IROTH | S_IWOTH) < 0) {
			esdm_logger(
				LOGGER_ERR, LOGGER_C_CUSE,
				"Changing permissions to world-writeable failed: %s",
				strerror(errno));
		}
	}

	CKINT(esdm_cuse_bind_mount(mount_src, mount_dst));

	CKINT(esdm_cuse_shm_status_create_sem());
	CKINT(esdm_cuse_shm_status_create_shm());

	/*
	 * The transient raise for privileged ioctls exists to avoid serving at
	 * euid 0, so a failed drop ends the daemon.
	 */
	CKINT_LOG(drop_privileges_transient(esdm_cuse_unprivileged_user),
		  "Cannot drop privileges: %d\n", ret);

	CKINT_LOG(thread_start(esdm_cuse_poll_checker, NULL,
			       ESDM_THREAD_CUSE_POLL_GROUP, NULL),
		  "Starting poll-in-reset thread failed: %d\n", ret);

	/* Wait until thread is fully initialized */
	thread_wait_event(&esdm_cuse_poll_checker_wait,
			  atomic_load(&esdm_cuse_poll_checker_ready) ||
				  atomic_load(
					  &esdm_cuse_poll_thread_shutdown));

	return;

out:
	esdm_cuse_term();
	exit(-ret);
}

struct esdm_cuse_param {
	unsigned int major;
	unsigned int minor;
	char *dev_name;
	char *username;
	unsigned int verbosity;
	int is_help;
	int disable_fallback;
	int syslog;
	int pid_namespace;
};

#define ESDM_CUSE_OPT(t, p) { t, offsetof(struct esdm_cuse_param, p), 1 }

static const char *usage =
	"usage: esdm_cuse [options]\n"
	"\n"
	"options:\n"
	"    --help|-h               print this help message\n"
	"    --maj=MAJ|-M MAJ        device major number\n"
	"    --min=MIN|-m MIN        device minor number\n"
	"    --name=NAME|-n NAME     device name (mandatory)\n"
	"    --verbosity=NUM|-v NUM  verbosity level\n"
	"    --username USER|-u USER unprivileged user name (default: \"nobody\")\n"
	"    --pid_namespace         fork the daemon into an isolating PID namespace\n"
	"    -d   -o debug           enable debug output (implies -f)\n"
	"    -f                      foreground operation\n"
	"    -s                      disable multi-threaded operation\n"
	"    -S                      log via syslog\n"
	"\n";

/* The CUSE code seems to have a conversion issue with FUSE_OPT_KEY */
#pragma GCC diagnostic push
#ifdef __clang__
#pragma GCC diagnostic ignored "-Wimplicit-int-conversion"
#endif
static const struct fuse_opt esdm_cuse_opts[] = {
	ESDM_CUSE_OPT("-M %u", major),
	ESDM_CUSE_OPT("--maj=%u", major),
	ESDM_CUSE_OPT("-m %u", minor),
	ESDM_CUSE_OPT("--min=%u", minor),
	ESDM_CUSE_OPT("-n %s", dev_name),
	ESDM_CUSE_OPT("--name=%s", dev_name),
	ESDM_CUSE_OPT("-v %u", verbosity),
	ESDM_CUSE_OPT("--verbosity=%u", verbosity),
	ESDM_CUSE_OPT("-u %s", username),
	ESDM_CUSE_OPT("--username %s", username),
	ESDM_CUSE_OPT("--pid_namespace", pid_namespace),
#ifdef ESDM_TESTMODE
	ESDM_CUSE_OPT("--disable_fallback=%d", disable_fallback),
#endif
	FUSE_OPT_KEY("-h", 0),
	FUSE_OPT_KEY("--help", 0),
	FUSE_OPT_KEY("-S", 1),
	FUSE_OPT_KEY("--syslog", 1),
	FUSE_OPT_END
};
#pragma GCC diagnostic pop

static int esdm_cuse_process_arg(void *data, const char *arg, int key,
				 struct fuse_args *outargs)
{
	struct esdm_cuse_param *param = data;

	(void)outargs;
	(void)arg;

	switch (key) {
	case 0:
		param->is_help = 1;
		fprintf(stderr, "%s", usage);
		return fuse_opt_add_arg(outargs, "-ho");
	case 1:
		param->syslog = 1;
		return 0;
	default:
		return 1;
	}
}

/*
 * How many worker threads libfuse may start to serve the device. A read
 * waiting for the ESDM holds its worker, and every other request, an interrupt
 * or a privileged ioctl included, waits for a free one: the default of libfuse
 * 3.12, 10, let as many blocking readers stall the device. Workers are started
 * on demand, so the limit only bounds what a flood of such readers costs; idle
 * ones beyond ESDM_CUSE_IDLE_THREADS end again.
 */
#define ESDM_CUSE_MAX_THREADS 1024
#define ESDM_CUSE_IDLE_THREADS 10

static int esdm_cuse_session_loop(struct fuse_session *se)
{
#ifdef ESDM_FUSE_LOOP_CONFIG
	struct fuse_loop_config *cfg = fuse_loop_cfg_create();
	int ret;

	if (!cfg)
		return -ENOMEM;

	fuse_loop_cfg_set_max_threads(cfg, ESDM_CUSE_MAX_THREADS);
	fuse_loop_cfg_set_idle_threads(cfg, ESDM_CUSE_IDLE_THREADS);
	ret = fuse_session_loop_mt(se, cfg);
	fuse_loop_cfg_destroy(cfg);

	return ret;
#else
	/* Before 3.12, libfuse starts a worker whenever none is idle */
	return fuse_session_loop_mt(se, 0);
#endif
}

/*
 * The daemon changes its effective user ID at its start and around every
 * privileged ioctl, and each change clears the parent-death signal in all
 * threads: it cannot stay armed. This thread waits for the end of the PID
 * namespace supervisor instead and then sends SIGTERM to the process, which
 * the main thread takes as one the supervisor forwarded.
 */
static void *esdm_cuse_supervisor_watch(void *unused)
{
	(void)unused;

	pthread_setname_np(pthread_self(), "ESDM cuse_supv");
	linux_pidns_watch_supervisor();

	return NULL;
}

int main_common(const char *_devname, const char *target, const char *semname,
		const struct cuse_lowlevel_ops *clop, int argc, char **argv)
{
	struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
	struct esdm_cuse_param param = { 0, 0, NULL, NULL, 1, 0, 0, 0, 0 };
	char dev_name[128] = "DEVNAME=";
	char devname[20];
	const char *dev_info_argv[] = { dev_name };
	struct cuse_info ci;
	int ret = 1;

	if (fuse_opt_parse(&args, &param, esdm_cuse_opts,
			   esdm_cuse_process_arg)) {
		esdm_logger(LOGGER_ERR, LOGGER_C_CUSE,
			    "failed to parse option\n");
		free(param.dev_name);
		goto out;
	}

	esdm_logger_set_verbosity(param.verbosity);

	if (param.syslog) {
		esdm_logger_enable_syslog("esdm-cuse");
	}

	/* See esdm_cuse_client_privileged() */
	esdm_cuse_pid_namespace = !!param.pid_namespace;

	esdm_test_disable_fallback(param.disable_fallback);

	CKINT(esdm_cuse_file_name(devname, sizeof(devname), _devname));

	if (!param.is_help) {
		const char *dev_name_p = param.dev_name;

		/*
		 * The param.username is not freed - we allow this slight
		 * imprecise programming for now as the user name must be
		 * available for the duration of this process. Thus, let the
		 * kernel clean it up during program termination. Yet, we
		 * do not leak memory.
		 */
		if (param.username)
			esdm_cuse_unprivileged_user = param.username;

		if (!param.dev_name)
			dev_name_p = devname;

		strncat(dev_name, dev_name_p,
			sizeof(dev_name) - sizeof("DEVNAME="));

		if (target) {
			char devfile[128] = "/dev/";

			strncat(devfile, dev_name_p,
				sizeof(devfile) - sizeof("/dev/"));
			mount_src = strndup(devfile, sizeof(devfile));
			if (!mount_src)
				return -errno;
			mount_dst = strdup(target);
			if (!mount_dst) {
				int errsv = errno;

				free(mount_src);
				mount_src = NULL;
				return -errsv;
			}
		}

		if (param.dev_name)
			free(param.dev_name);
	}

	/*
	 * Clear supplemental groups once, while still running as (e)uid 0 and
	 * before the CUSE device is reachable by clients. See
	 * drop_supplemental_groups() for why this cannot be done during the
	 * transient privilege drop.
	 */
	if (geteuid() == 0)
		drop_supplemental_groups();

	CKINT_LOG(esdm_rpcc_init_unpriv_service(esdm_cuse_interrupt),
		  "Initialization of dispatcher failed\n");
	CKINT_LOG(esdm_rpcc_init_priv_service(esdm_cuse_interrupt),
		  "Initialization of dispatcher failed\n");

	/*
	 * Before the PID namespace below: its init only receives the signals
	 * it has a handler for.
	 */
	esdm_cuse_install_sig_handler();

	/* Enter PID namespace (opt-in via --pid_namespace) */
	if (param.pid_namespace) {
		int fwd_signals[LINUX_TERM_SIGNALS_MAX];
		unsigned int nr_fwd_signals = linux_term_signals(fwd_signals);

		CKINT(linux_isolate_namespace_prefork(fwd_signals,
						      nr_fwd_signals, NULL));
	}

	/*
	 * Before any thread exists, as unshare() moves the calling thread
	 * only. The mount namespace stays the host's: the bind mount over the
	 * kernel device has to be seen there, and removed from there again.
	 */
	if (linux_isolate_namespace_keep_mounts())
		esdm_logger(LOGGER_WARN, LOGGER_C_CUSE,
			    "Continuing without namespace isolation\n");

	/* One thread group */
	CKINT(thread_init(1));

	/*
	 * Until the first change of the user ID the parent-death signal of the
	 * prefork is armed, so no end of the supervisor goes unnoticed.
	 */
	if (param.pid_namespace)
		CKINT_LOG(thread_start_detached(esdm_cuse_supervisor_watch,
						NULL),
			  "Starting supervisor watch thread failed: %d\n", ret);

	esdm_sem_name = semname;

	memset(&ci, 0, sizeof(ci));
	ci.dev_major = 0;
	ci.dev_minor = 0;
	ci.dev_info_argc = 1;
	ci.dev_info_argv = dev_info_argv;
	ci.flags = CUSE_UNRESTRICTED_IOCTL;

	/*
	 * Open-code cuse_lowlevel_main() so the session handle is reachable by
	 * the signal handler (via esdm_cuse_session), which exits the loop
	 * cleanly instead of running teardown from signal context. On loop
	 * return the ESDM-specific teardown runs below at out: in normal
	 * context.
	 */
	{
		int multithreaded = 0;
		struct fuse_session *se = cuse_lowlevel_setup(
			args.argc, args.argv, &ci, clop, &multithreaded, NULL);

		if (se == NULL) {
			ret = 1;
		} else {
			esdm_cuse_session = se;
			if (esdm_cuse_exit_requested)
				fuse_session_exit(se);

			if (multithreaded)
				ret = esdm_cuse_session_loop(se);
			else
				ret = fuse_session_loop(se);

			esdm_cuse_session = NULL;
			cuse_lowlevel_teardown(se);
			ret = ret ? 1 : 0;
		}
	}

out:
	esdm_cuse_term();
	fuse_opt_free_args(&args);
	return ret;
}
