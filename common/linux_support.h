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

#ifndef LINUX_SUPPORT_H
#define LINUX_SUPPORT_H

#include <semaphore.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Leave the mount, cgroup and network namespaces of the host.
 *
 * unshare(2) moves the calling thread only: call before creating threads.
 */
int linux_isolate_namespace(void);
/**
 * @brief As linux_isolate_namespace, but keeping the host's mount namespace.
 *
 * For a daemon that publishes mounts to the host, as the CUSE frontends do.
 */
int linux_isolate_namespace_keep_mounts(void);
/**
 * @brief Whether a task holds CAP_SYS_ADMIN in our user namespace.
 *
 * @param [in] pid Thread or process ID in the PID namespace of our /proc.
 *
 * @return 1 if it does, 0 if not, < 0 where that cannot be told.
 */
int linux_task_has_cap_sys_admin(pid_t pid);
/* Room for every signal linux_term_signals() returns */
#define LINUX_TERM_SIGNALS_MAX 64

/**
 * @brief The asynchronous signals that terminate a process by default.
 *
 * What a daemon handles to shut down cleanly and its PID namespace supervisor
 * forwards. Not the synchronous faults, which a handler returning would only
 * raise again, nor SIGPIPE, the control mechanism of Protobuf-C-RPC.
 *
 * @param [out] sigs Array of LINUX_TERM_SIGNALS_MAX entries to fill.
 *
 * @return Number of signals written.
 */
unsigned int linux_term_signals(int *sigs);

/**
 * @brief Fork the daemon into an isolating PID namespace.
 *
 * The calling process becomes a pure supervisor that forwards signals and
 * mirrors the daemon's exit status; only the child returns from this call.
 *
 * @param [in] fwd_signals Signals the supervisor forwards to the daemon -
 *	       every signal the daemon handles. The daemon must install its
 *	       handlers for them before this call: the kernel drops a signal
 *	       sent to a PID namespace init from outside that has no handler
 *	       for it. The supervisor forwards the remaining signals a handler
 *	       can catch and a process ends by as well, as it would die from
 *	       one it does not forward and leave the daemon unsupervised. Only
 *	       a signal it cannot catch, as SIGKILL, ends it before the daemon:
 *	       the daemon then receives SIGTERM, the parent-death signal. A
 *	       change of its user or group ID clears that setting: the daemon
 *	       calls linux_pidns_arm_parent_death() after its last one, or
 *	       keeps a thread in linux_pidns_watch_supervisor() if it goes on
 *	       changing them.
 * @param [in] nr_fwd_signals Number of entries in fwd_signals.
 * @param [in] supervisor_exit_cb Optional callback (may be NULL) the
 *	       supervisor invokes - with its retained privileges - after the
 *	       daemon terminated and before it exits itself.
 */
int linux_isolate_namespace_prefork(const int *fwd_signals,
				    unsigned int nr_fwd_signals,
				    void (*supervisor_exit_cb)(void));
/**
 * @brief Have the kernel send SIGTERM when the PID namespace supervisor ends.
 *
 * For the daemon linux_isolate_namespace_prefork() returned in, which armed
 * the signal once; nothing is done in a process without supervisor. To be
 * called again after a change of the user or group ID, which clears the
 * setting in every thread, and by a thread that lives as long as the daemon:
 * the setting ends with the thread that made it. A supervisor that ended
 * before the call is noticed, the daemon then sends the signal to itself. As
 * init of its namespace the daemon receives SIGTERM only with a handler for
 * it installed.
 */
void linux_pidns_arm_parent_death(void);
/**
 * @brief Wait for the PID namespace supervisor to end, then send SIGTERM to
 *	  the calling process.
 *
 * For a thread of a daemon that changes its user or group ID while it serves,
 * in which the parent-death signal does not stay armed. Blocks in poll(2), a
 * cancellation point.
 *
 * @return 0 once the supervisor ended, -ENOENT without a supervisor.
 */
int linux_pidns_watch_supervisor(void);
int linux_personalization_string(char **ptr, size_t *length);

/**
 * @brief Create a POSIX named semaphore of value 0 and mode 0644, or open the
 *	  one of that name if it can be trusted.
 *
 * Any local user can create a semaphore file and, with a wide mode, post it
 * and take what others post. An existing one is therefore used only if its
 * file /dev/shm/sem.<name> (sem_overview(7)), or /dev/shm/<name> for a C
 * library without prefix, is a regular file of root or the caller's effective
 * user with a mode granting nothing beyond 0644.
 * The file is examined without following a link, before and after sem_open(3),
 * and must be the same both times, as a sem_t does not tell its file. Not
 * caught: a file replaced after the first look and again before the second by
 * one of an accepted owner with the same file serial number. The sticky bit of
 * the directory, as tmpfs sets it, is assumed.
 *
 * @param [in] name Name of the semaphore as given to sem_open(3).
 * @param [in] replace Remove a semaphore that cannot be trusted, or an empty
 *	       directory at its name, and create it anew, which only its owner
 *	       and root can. Without: fail.
 * @param [out] sem The semaphore; SEM_FAILED on error.
 * @param [out] existed Whether the semaphore was opened as found (may be
 *	       NULL).
 *
 * @return 0 on success, -EPERM for a semaphore that cannot be trusted and is
 *	   not or cannot be replaced, < 0 on other errors.
 */
int linux_sem_create(const char *name, bool replace, sem_t **sem,
		     bool *existed);

/**
 * @brief Whether a System V shared memory segment can be trusted.
 *
 * Any local user can create a segment under a key that is well known, and
 * with it the content its readers act on. One that exists is therefore used
 * only if root or the caller's effective user created it and it has at least
 * the size the caller accesses.
 *
 * @param [in] id Identifier of the segment, as of shmget(key, 0, 0), which
 *	       requests no access and finds a segment of any size and mode.
 * @param [in] size Size the segment must have at least.
 *
 * @return 0 for a segment to trust, -EPERM for one of another creator or one
 *	   whose mode denies the caller its status, -EINVAL for a smaller one,
 *	   < 0 on other errors.
 */
int linux_shm_check(int id, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* LINUX_SUPPORT_H */
