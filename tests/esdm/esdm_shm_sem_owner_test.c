/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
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

/*
 * The semaphores of the status interface have well-known names, so a local
 * user can create one before the ESDM does - with a mode that lets that user
 * post it and take what the ESDM posts. The ESDM must not use such a
 * semaphore: it removes it and creates its own.
 *
 * Each case creates a semaphore first, keeps it open, initializes the ESDM and
 * then looks at two things: the file of the name, which has to be one of the
 * ESDM with the mode 0644, and the semaphore kept open, which the ESDM must
 * not have posted - the initialization posts the semaphores it uses.
 *
 * - The same user with the mode 0666: runs for every user.
 * - Another user, with the modes 0666 and 0644: needs root and a second user
 *   ID, as a user namespace around the test maps one; skipped otherwise.
 *
 * The semaphores live in the /dev/shm of the test - tests/test_ipc_ns.c.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "esdm.h"
#include "esdm_config.h"
#include "esdm_logger.h"
#include "esdm_rpc_service.h"

/* nobody: any user ID but 0 that a user namespace around the test maps */
#define TEST_OTHER_ID 65534

static int test_stat(const char *name, struct stat *sb)
{
	char path[256];

	snprintf(path, sizeof(path), "/dev/shm/sem.%s", name);
	if (lstat(path, sb) < 0) {
		printf("%s: %s\n", path, strerror(errno));
		return 1;
	}

	return 0;
}

/* The file of the name after esdm_init(): one of the ESDM, mode 0644 */
static int test_file(const char *what, const char *name)
{
	struct stat sb;

	if (test_stat(name, &sb))
		return 1;

	printf("%s: %s has owner %u, mode %04o\n", what, name,
	       (unsigned int)sb.st_uid, (unsigned int)(sb.st_mode & 07777));
	if (sb.st_uid != geteuid() || (sb.st_mode & 07777) != 0644) {
		printf("%s: expected owner %u, mode 0644\n", what,
		       (unsigned int)geteuid());
		return 1;
	}

	return 0;
}

/* The semaphore created before: the ESDM has not posted it */
static int test_not_posted(const char *what, sem_t *sem)
{
	int val = -1;

	if (sem_getvalue(sem, &val) < 0) {
		printf("%s: sem_getvalue: %s\n", what, strerror(errno));
		return 1;
	}

	printf("%s: the semaphore created before has the value %d\n", what,
	       val);
	if (val) {
		printf("%s: the ESDM posted a semaphore it must not use\n",
		       what);
		return 1;
	}

	return 0;
}

static sem_t *test_create(const char *name, mode_t mode)
{
	mode_t old = umask(0);
	sem_t *sem;

	sem_unlink(name);
	sem = sem_open(name, O_CREAT | O_EXCL, mode, 0);
	umask(old);
	if (sem == SEM_FAILED)
		printf("cannot create the semaphore %s: %s\n", name,
		       strerror(errno));

	return sem;
}

/* The same user, a wide mode */
static int test_wide_mode(void)
{
	sem_t *sem = test_create(ESDM_SEM_RANDOM_NAME, 0666);
	int ret;

	if (sem == SEM_FAILED)
		return 1;

	ret = esdm_init();
	if (ret) {
		printf("wide mode: esdm_init() = %d\n", ret);
		sem_close(sem);
		return 1;
	}

	ret = test_file("wide mode", ESDM_SEM_RANDOM_NAME);
	ret |= test_not_posted("wide mode", sem);

	esdm_fini();
	sem_close(sem);

	return ret;
}

/*
 * The child becomes another user, creates the semaphores, reports and waits
 * until the parent initialized the ESDM. Its exit code tells whether a
 * semaphore it holds was posted.
 */
static int test_other_user_child(int ready, int go)
{
	sem_t *wide, *narrow;
	char c = 0;
	int ret;

	if (setgid(TEST_OTHER_ID) || setuid(TEST_OTHER_ID) || !geteuid()) {
		printf("cannot become UID %d: %s\n", TEST_OTHER_ID,
		       strerror(errno));
		return 77;
	}

	wide = test_create(ESDM_SEM_URANDOM_NAME, 0666);
	narrow = test_create(ESDM_SEM_NEED_ENTROPY_LEVEL, 0644);
	if (wide == SEM_FAILED || narrow == SEM_FAILED)
		return 77;

	if (write(ready, &c, 1) != 1 || read(go, &c, 1) != 1)
		return 2;

	ret = test_not_posted("other user, mode 0666", wide);
	ret |= test_not_posted("other user, mode 0644", narrow);

	return ret;
}

static int test_other_user(void)
{
	int ready[2], go[2], status, ret;
	char c = 0;
	pid_t pid;

	if (geteuid()) {
		printf("SKIP other user: needs root\n");
		return 77;
	}

	if (pipe(ready) || pipe(go))
		return 1;

	fflush(stdout);
	pid = fork();
	if (pid < 0)
		return 1;
	if (!pid) {
		close(ready[0]);
		close(go[1]);
		ret = test_other_user_child(ready[1], go[0]);
		fflush(stdout);
		_exit(ret);
	}
	close(ready[1]);
	close(go[0]);

	if (read(ready[0], &c, 1) != 1) {
		/* No second user ID, or no right to create: nothing to test */
		waitpid(pid, &status, 0);
		if (WIFEXITED(status) && WEXITSTATUS(status) == 77) {
			printf("SKIP other user: no semaphore of UID %d\n",
			       TEST_OTHER_ID);
			return 77;
		}
		return 1;
	}

	ret = esdm_init();
	if (ret) {
		printf("other user: esdm_init() = %d\n", ret);
		ret = 1;
	} else {
		ret = test_file("other user, mode 0666", ESDM_SEM_URANDOM_NAME);
		ret |= test_file("other user, mode 0644",
				 ESDM_SEM_NEED_ENTROPY_LEVEL);
		esdm_fini();
	}

	if (write(go[1], &c, 1) != 1)
		ret = 1;
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status))
		ret = 1;

	close(ready[0]);
	close(go[1]);

	return ret;
}

/* One case per process: the ESDM is initialized once in its life */
int main(int argc, char *argv[])
{
	esdm_logger_set_verbosity(LOGGER_WARN);
	esdm_config_max_nodes_set(1);

	if (argc > 1 && !strcmp(argv[1], "other-user"))
		return test_other_user();
	return test_wide_mode();
}
