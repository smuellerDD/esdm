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
 * The same holds for a directory at the name of a semaphore, which the ESDM
 * replaces, and for the status segment, whose key is well known as well:
 *
 * - A segment of another user, with the mode 0600 or 0666 ("other-user",
 *   "other-user-wide"): the ESDM does not write to it, and the segment of the
 *   key is one of the ESDM afterwards. Root initializes without CAP_IPC_OWNER,
 *   as the server of the shipped unit: the mode 0600 then denies it.
 * - A segment the ESDM can neither use nor remove ("unremovable") - one byte
 *   of root, or one of a second user while a third initializes: esdm_init()
 *   fails with -EPERM, and nothing is written to the segment.
 *
 * The semaphores live in the /dev/shm of the test, the segment in its IPC
 * namespace - tests/test_ipc_ns.c.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <semaphore.h>
#include <stdio.h>
#include <string.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "esdm.h"
#include "esdm_config.h"
#include "esdm_logger.h"
#include "esdm_rpc_service.h"

/* nobody: any user ID but 0 that a user namespace around the test maps */
#define TEST_OTHER_ID 65534
/* A third user, neither root nor the one above */
#define TEST_THIRD_ID 65533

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
	if (!S_ISREG(sb.st_mode) || sb.st_uid != geteuid() ||
	    (sb.st_mode & 07777) != 0644) {
		printf("%s: expected a regular file, owner %u, mode 0644\n",
		       what, (unsigned int)geteuid());
		return 1;
	}

	return 0;
}

/* The segment of the key after esdm_init(): one of the ESDM, large enough */
static int test_segment(const char *what)
{
	struct shmid_ds buf;
	int id = shmget(esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS), 0, 0);

	if (id < 0 || shmctl(id, IPC_STAT, &buf) < 0) {
		printf("%s: the status segment: %s\n", what, strerror(errno));
		return 1;
	}

	printf("%s: the status segment has creator %u, %zu bytes\n", what,
	       (unsigned int)buf.shm_perm.cuid, (size_t)buf.shm_segsz);
	if (buf.shm_perm.cuid != geteuid() ||
	    buf.shm_segsz < sizeof(struct esdm_shm_status)) {
		printf("%s: expected creator %u, at least %zu bytes\n", what,
		       (unsigned int)geteuid(),
		       sizeof(struct esdm_shm_status));
		return 1;
	}

	return 0;
}

/* A segment of the calling user under the key of the status, attached */
static void *test_plant(size_t size, int mode, int *id)
{
	void *seg;

	*id = shmget(esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS), size,
		     IPC_CREAT | IPC_EXCL | mode);
	seg = *id < 0 ? (void *)-1 : shmat(*id, NULL, SHM_RDONLY);
	if (seg == (void *)-1) {
		printf("cannot create the status segment: %s\n",
		       strerror(errno));
		return NULL;
	}

	return seg;
}

/* The segment created before: the ESDM has not written to it */
static int test_not_written(const char *what, const void *seg)
{
	static const struct esdm_shm_status zero;

	if (memcmp(seg, &zero, sizeof(zero))) {
		printf("%s: the ESDM wrote to a segment it must not use\n",
		       what);
		return 1;
	}

	printf("%s: the segment created before is unchanged\n", what);

	return 0;
}

/*
 * Root in an IPC namespace of its own, see tests/test_ipc_ns.c: without
 * CAP_SYS_ADMIN, as in a container, root stays in the namespace of the
 * machine, where it can neither remove a segment of another user nor keep its
 * own from other tests.
 */
static int test_needs_root(const char *what)
{
	char self[64], parent[64], path[64];
	ssize_t s, p;

	snprintf(path, sizeof(path), "/proc/%d/ns/ipc", (int)getppid());
	s = readlink("/proc/self/ns/ipc", self, sizeof(self));
	p = readlink(path, parent, sizeof(parent));
	if (!geteuid() && s > 0 && p > 0 &&
	    (s != p || memcmp(self, parent, (size_t)s)))
		return 0;

	printf("SKIP %s: needs root in an IPC namespace of its own\n", what);
	return 77;
}

/* As the server of the shipped unit: root, which the modes still apply to */
static void test_drop_cap_ipc_owner(void)
{
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
	};
	struct __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3];

	if (syscall(SYS_capget, &hdr, data))
		return;

	data[CAP_TO_INDEX(CAP_IPC_OWNER)].effective &=
		~CAP_TO_MASK(CAP_IPC_OWNER);
	data[CAP_TO_INDEX(CAP_IPC_OWNER)].permitted &=
		~CAP_TO_MASK(CAP_IPC_OWNER);
	if (syscall(SYS_capset, &hdr, data))
		printf("CAP_IPC_OWNER kept: %s\n", strerror(errno));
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

/* The same user: a wide mode, and a directory at the name of a semaphore */
static int test_wide_mode(void)
{
	static const char dir[] = "/dev/shm/sem." ESDM_SEM_URANDOM_NAME;
	sem_t *sem = test_create(ESDM_SEM_RANDOM_NAME, 0666);
	int ret;

	if (sem == SEM_FAILED)
		return 1;

	sem_unlink(ESDM_SEM_URANDOM_NAME);
	if (mkdir(dir, 0755) < 0 && errno != EEXIST) {
		printf("cannot create the directory %s: %s\n", dir,
		       strerror(errno));
		sem_close(sem);
		return 1;
	}

	ret = esdm_init();
	if (ret) {
		printf("wide mode: esdm_init() = %d\n", ret);
		rmdir(dir);
		sem_close(sem);
		return 1;
	}

	ret = test_file("wide mode", ESDM_SEM_RANDOM_NAME);
	ret |= test_file("directory", ESDM_SEM_URANDOM_NAME);
	ret |= test_not_posted("wide mode", sem);

	esdm_fini();
	sem_close(sem);

	return ret;
}

/*
 * The child becomes another user, creates the semaphores and the segment,
 * reports and waits until the parent initialized the ESDM. Its exit code tells
 * whether a semaphore it holds was posted or its segment written to.
 */
static int test_other_user_child(int ready, int go, int shm_mode)
{
	sem_t *wide, *narrow;
	void *seg;
	char c = 0;
	int ret, id;

	if (setgid(TEST_OTHER_ID) || setuid(TEST_OTHER_ID) || !geteuid()) {
		printf("cannot become UID %d: %s\n", TEST_OTHER_ID,
		       strerror(errno));
		return 77;
	}

	wide = test_create(ESDM_SEM_URANDOM_NAME, 0666);
	narrow = test_create(ESDM_SEM_NEED_ENTROPY_LEVEL, 0644);
	if (wide == SEM_FAILED || narrow == SEM_FAILED)
		return 77;
	seg = test_plant(sizeof(struct esdm_shm_status), shm_mode, &id);
	if (!seg) {
		printf("other user: no segment: %s\n", strerror(errno));
		return 1;
	}

	if (write(ready, &c, 1) != 1 || read(go, &c, 1) != 1)
		ret = 2;
	else
		ret = test_not_posted("other user, mode 0666", wide) |
		      test_not_posted("other user, mode 0644", narrow) |
		      test_not_written("other user", seg);

	/* Removed by the ESDM already, unless it failed */
	shmctl(id, IPC_RMID, NULL);

	return ret;
}

static int test_other_user(int shm_mode)
{
	int ready[2], go[2], status, ret;
	char c = 0;
	pid_t pid;

	if (test_needs_root("other user"))
		return 77;

	if (pipe(ready) || pipe(go))
		return 1;

	fflush(stdout);
	pid = fork();
	if (pid < 0)
		return 1;
	if (!pid) {
		close(ready[0]);
		close(go[1]);
		ret = test_other_user_child(ready[1], go[0], shm_mode);
		fflush(stdout);
		_exit(ret);
	}
	close(ready[1]);
	close(go[0]);

	test_drop_cap_ipc_owner();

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
		ret |= test_segment("other user");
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

/* Run @fn as the user @id in a child: its result, 77 without that user */
static int test_as_user(unsigned int id, int (*fn)(void))
{
	int status, ret = 77;
	pid_t pid;

	fflush(stdout);
	pid = fork();
	if (pid < 0)
		return 1;
	if (!pid) {
		if (setgid(id) || setuid(id) || geteuid() != id)
			printf("cannot become UID %u: %s\n", id,
			       strerror(errno));
		else
			ret = fn();
		fflush(stdout);
		_exit(ret);
	}

	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
		printf("the child of UID %u ended abnormally\n", id);
		return 1;
	}

	return WEXITSTATUS(status);
}

static int test_plant_wide(void)
{
	int id;

	return test_plant(sizeof(struct esdm_shm_status), 0666, &id) ? 0 : 77;
}

/* The ESDM does not start on a segment it can neither use nor remove */
static int test_init_refused(void)
{
	int ret = esdm_init();

	printf("unremovable: esdm_init() = %d as UID %u\n", ret,
	       (unsigned int)geteuid());

	return ret != -EPERM;
}

/* The segment of the key is still @id, and for @seg, nothing was written */
static int test_untouched(const char *what, int id, const void *seg)
{
	int ret = 0;

	if (shmget(esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS), 0, 0) != id) {
		printf("%s: the segment of the key is another one\n", what);
		ret = 1;
	}
	if (seg)
		ret |= test_not_written(what, seg);
	shmctl(id, IPC_RMID, NULL);

	return ret;
}

/*
 * Root may remove every segment. A user without privileges may not remove one
 * of another: attaching one too small, the initialization would write past it.
 */
static int test_unremovable(void)
{
	void *seg;
	int id, ret;

	if (test_needs_root("unremovable"))
		return 77;

	if (!test_plant(1, 0666, &id))
		return 1;
	ret = test_as_user(TEST_OTHER_ID, test_init_refused);
	if (test_untouched("one byte of root", id, NULL) && ret != 77)
		ret = 1;
	if (ret) {
		if (ret == 77)
			printf("SKIP unremovable: no UID %d\n", TEST_OTHER_ID);
		return ret;
	}

	if (test_as_user(TEST_OTHER_ID, test_plant_wide))
		return 1;
	id = shmget(esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS), 0, 0);
	seg = id < 0 ? (void *)-1 : shmat(id, NULL, SHM_RDONLY);
	if (seg == (void *)-1)
		return 1;
	ret = test_as_user(TEST_THIRD_ID, test_init_refused);
	if (ret == 77) {
		printf("SKIP another user: no UID %d\n", TEST_THIRD_ID);
		ret = 0;
	}
	ret |= test_untouched("another user", id, seg);

	return ret;
}

/* One case per process: the ESDM is initialized once in its life */
int main(int argc, char *argv[])
{
	esdm_logger_set_verbosity(LOGGER_WARN);
	esdm_config_max_nodes_set(1);

	if (argc > 1 && !strcmp(argv[1], "other-user"))
		return test_other_user(0600);
	if (argc > 1 && !strcmp(argv[1], "other-user-wide"))
		return test_other_user(0666);
	if (argc > 1 && !strcmp(argv[1], "unremovable"))
		return test_unremovable();
	return test_wide_mode();
}
