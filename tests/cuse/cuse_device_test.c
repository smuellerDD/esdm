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
 * Tests for the CUSE device handlers.
 *
 * The tests next to this one bring up the real /dev/random and /dev/urandom
 * frontends, which needs root, /dev/fuse and a running ESDM, so they only cover
 * what the handlers do when everything is in place. What is left is the larger
 * part of every handler: the malformed request, the caller that may not make
 * it, and the ESDM that does not answer.
 *
 * The handlers are ordinary functions of a request and its arguments, so the
 * translation unit is compiled into the test and they are called directly. A
 * handler "returns" the reply it sends, so the libfuse reply functions are
 * provided here and record it - which also makes the caller's identity
 * controllable, fuse_req_ctx() being one of them.
 *
 * The ESDM is deliberately absent, so every RPC below fails - the only way to
 * reach the fallback to the kernel device that keeps /dev/random working while
 * the daemon is not running.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/random.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../test_namespace.h"
#include "common_test.h"
#include "conv_be_le.h"
#include "esdm_ppoll.h"
#include "esdm_rpc_protocol.h"

/* The unit under test */
/* The test writes the status segment itself, in place of a server */
#define ESDM_CUSE_SHM_ATTACH_FLAGS 0
#include "cuse_device.c"

/*
 * What the last handler call replied. Exactly one of these is sent per
 * request, which is what the reply stubs below record.
 */
enum reply_kind {
	REPLY_NONE,
	REPLY_ERR,
	REPLY_IOCTL,
	REPLY_IOCTL_RETRY,
	REPLY_BUF,
	REPLY_WRITE,
	REPLY_OPEN,
	REPLY_POLL,
};

static struct {
	enum reply_kind kind;
	int err;
	size_t size;
	unsigned int revents;
	uint8_t buf[4096];
} reply;

/* The caller every handler below sees */
static struct fuse_ctx test_ctx;

static unsigned int notify_calls;
static unsigned int destroy_calls;
static unsigned int raise_calls;
static unsigned int drop_calls;

static void reply_reset(void)
{
	memset(&reply, 0, sizeof(reply));
	notify_calls = 0;
	destroy_calls = 0;
	raise_calls = 0;
	drop_calls = 0;
}

/******************************************************************************
 * The libfuse side, replaced so a handler can be called without a session
 ******************************************************************************/

int fuse_reply_err(fuse_req_t req, int err)
{
	(void)req;
	reply.kind = REPLY_ERR;
	reply.err = err;

	return 0;
}

int fuse_reply_ioctl(fuse_req_t req, int result, const void *buf, size_t size)
{
	(void)req;
	reply.kind = REPLY_IOCTL;
	reply.err = result;
	reply.size = size;
	if (buf && size <= sizeof(reply.buf))
		memcpy(reply.buf, buf, size);

	return 0;
}

int fuse_reply_ioctl_retry(fuse_req_t req, const struct iovec *in_iov,
			   size_t in_count, const struct iovec *out_iov,
			   size_t out_count)
{
	(void)req;
	(void)in_iov;
	(void)out_iov;
	reply.kind = REPLY_IOCTL_RETRY;
	reply.size = in_count + out_count;

	return 0;
}

int fuse_reply_buf(fuse_req_t req, const char *buf, size_t size)
{
	(void)req;
	reply.kind = REPLY_BUF;
	reply.size = size;
	if (buf && size <= sizeof(reply.buf))
		memcpy(reply.buf, buf, size);

	return 0;
}

int fuse_reply_write(fuse_req_t req, size_t count)
{
	(void)req;
	reply.kind = REPLY_WRITE;
	reply.size = count;

	return 0;
}

int fuse_reply_open(fuse_req_t req, const struct fuse_file_info *fi)
{
	(void)req;
	(void)fi;
	reply.kind = REPLY_OPEN;

	return 0;
}

/*
 * Set to have a suspend notification arrive, and the poll checker act on it,
 * right after a poll was answered - before its handle is registered.
 */
static bool suspend_after_reply;

int fuse_reply_poll(fuse_req_t req, unsigned revents)
{
	(void)req;
	reply.kind = REPLY_POLL;
	reply.revents = revents;

	if (suspend_after_reply) {
		/* The server, then a pass of the checker over an empty list */
		atomic_fetch_add(&esdm_cuse_shm_status->suspend_gen, 1);
		atomic_store(&esdm_cuse_suspend_seen,
			     atomic_load(&esdm_cuse_shm_status->suspend_gen));
	}

	return 0;
}

const struct fuse_ctx *fuse_req_ctx(fuse_req_t req)
{
	(void)req;

	return &test_ctx;
}

int fuse_req_interrupted(fuse_req_t req)
{
	(void)req;

	return 0;
}

int fuse_notify_poll(struct fuse_pollhandle *ph)
{
	(void)ph;
	notify_calls++;

	return 0;
}

void fuse_pollhandle_destroy(struct fuse_pollhandle *ph)
{
	(void)ph;
	destroy_calls++;
}

void fuse_session_exit(struct fuse_session *se)
{
	(void)se;
}

/******************************************************************************
 * The privilege helpers, replaced so the handlers can be driven in process
 *
 * The privileged ioctls raise to root around the request and drop to "nobody"
 * afterwards. Doing that here would leave the rest of the test running as
 * nobody, and what is under test is the handler's decision rather than the
 * credential syscalls (frontends/cuse/privileges.c is covered by tests/proc).
 * Counting the calls also makes the pairing checkable: a raise without its drop
 * would leave a real daemon running as root.
 ******************************************************************************/

int raise_privilege_transient(uid_t uid, gid_t gid)
{
	(void)uid;
	(void)gid;
	raise_calls++;

	return 0;
}

int drop_privileges_transient(const char *user)
{
	(void)user;
	drop_calls++;

	return 0;
}

int drop_supplemental_groups(void)
{
	return 0;
}

/******************************************************************************
 * The device helpers of cuse_helper.c
 *
 * Reached only from main_common(), esdm_cuse_init_done() and esdm_cuse_term(),
 * none of which this test drives - it calls the handlers directly. Left
 * undefined they are still references of the translation unit, and whether the
 * link succeeds then comes down to whether the linker manages to drop the
 * functions holding them: with -ffunction-sections and --gc-sections it does,
 * under LTO, where they end up in one merged .text, it does not.
 *
 * Stubbed rather than linked from cuse_helper.c, which mounts and consults the
 * SELinux policy - neither of which belongs in a test that needs neither root
 * nor /dev/fuse.
 ******************************************************************************/

int esdm_cuse_file_name(char *outfile, size_t outfilelen, const char *name)
{
	snprintf(outfile, outfilelen, "tst-%s", name);

	return 0;
}

int esdm_cuse_bind_mount(const char *src, const char *dst)
{
	(void)src;
	(void)dst;

	return 0;
}

int esdm_cuse_bind_unmount(char **src, char **dst)
{
	(void)src;
	(void)dst;

	return 0;
}

/* Any pointer will do - the handlers only hand it back to the stubs above */
#define TEST_REQ ((fuse_req_t)&reply)
#define TEST_PH ((struct fuse_pollhandle *)&notify_calls)

/*
 * The caller of the requests that follow. Without a PID, as from outside the
 * daemon's PID namespace, the uid decides: the cases below do not depend on
 * the test's capabilities; test_privileged_capability() covers those.
 */
static void caller_is_root(bool root)
{
	memset(&test_ctx, 0, sizeof(test_ctx));
	test_ctx.uid = root ? 0 : 1000;
	test_ctx.gid = root ? 0 : 1000;
	test_ctx.pid = 0;
}

static void ioctl_call(unsigned long cmd, const void *in_buf, size_t in_bufsz,
		       size_t out_bufsz, int backend_fd)
{
	struct fuse_file_info fi;

	memset(&fi, 0, sizeof(fi));
	reply_reset();
	esdm_cuse_ioctl(backend_fd, TEST_REQ, cmd, (void *)0x1000, &fi, 0,
			in_buf, in_bufsz, out_bufsz);
}

static void test_open(void)
{
	struct fuse_file_info fi;
	uint64_t first;

	memset(&fi, 0, sizeof(fi));
	reply_reset();
	esdm_cuse_open(TEST_REQ, &fi);
	CHECK_EQ(reply.kind, REPLY_OPEN);
	CHECK(fi.fh != 0, "the opened file got no handle");
	first = fi.fh;

	/*
	 * Every open gets a handle of its own: the poll registrations are keyed
	 * by it, so two descriptors sharing one would be woken for each other.
	 */
	esdm_cuse_open(TEST_REQ, &fi);
	CHECK(fi.fh != first, "two opens got the same file handle");
}

/*
 * A 32 bit ioctl into a 64 bit daemon. The structures do not match, so the
 * request is refused rather than misread.
 */
static void test_ioctl_compat(void)
{
	struct fuse_file_info fi;

	memset(&fi, 0, sizeof(fi));
	reply_reset();
	esdm_cuse_ioctl(-1, TEST_REQ, RNDGETENTCNT, (void *)0x1000, &fi,
			FUSE_IOCTL_COMPAT, NULL, 0, 0);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, ENOSYS);
}

/*
 * Every ioctl that carries data is answered twice: once to tell the kernel how
 * much to transfer, and once with the result. The first answer is what the
 * handler produces when the buffer has not been transferred yet.
 */
static void test_ioctl_retries(void)
{
	struct rand_pool_info rpi;

	/* Reading the entropy count: nothing to transfer out yet */
	ioctl_call(RNDGETENTCNT, NULL, 0, 0, -1);
	CHECK_EQ(reply.kind, REPLY_IOCTL_RETRY);

	/* Adding to it: nothing transferred in yet */
	ioctl_call(RNDADDTOENTCNT, NULL, 0, 0, -1);
	CHECK_EQ(reply.kind, REPLY_IOCTL_RETRY);

	/* Adding entropy: the header has not arrived yet */
	ioctl_call(RNDADDENTROPY, NULL, 0, 0, -1);
	CHECK_EQ(reply.kind, REPLY_IOCTL_RETRY);

	/*
	 * The header has arrived and says how much data follows, so the next
	 * transfer has to be asked for with that size.
	 */
	memset(&rpi, 0, sizeof(rpi));
	rpi.buf_size = 32;
	rpi.entropy_count = 8;
	ioctl_call(RNDADDENTROPY, &rpi, sizeof(rpi), 0, -1);
	CHECK_EQ(reply.kind, REPLY_IOCTL_RETRY);
}

/*
 * What the kernel's own RNDADDENTROPY rejects, this one has to reject as well:
 * a negative buffer size, and a claim of more entropy than the buffer can hold.
 * A caller getting either past this check would move the ESDM's entropy
 * estimate with data that does not carry the entropy.
 */
static void test_ioctl_addentropy_rejected(void)
{
	/*
	 * The kernel structure ends in a flexible array, so the request is
	 * built in a buffer sized for it plus its payload rather than by
	 * embedding it in another structure.
	 */
	uint8_t raw[sizeof(struct rand_pool_info) + 32] = { 0 };
	struct rand_pool_info *rpi = (struct rand_pool_info *)raw;
	const size_t datalen = 32;
	int negative = -1;

	rpi->buf_size = -1;
	rpi->entropy_count = 8;
	ioctl_call(RNDADDENTROPY, raw, sizeof(raw), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EINVAL);

	rpi->buf_size = (int)datalen;
	rpi->entropy_count = -1;
	ioctl_call(RNDADDENTROPY, raw, sizeof(raw), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EINVAL);

	/* More bits than the buffer holds */
	rpi->buf_size = (int)datalen;
	rpi->entropy_count = (int)datalen * 8 + 1;
	ioctl_call(RNDADDENTROPY, raw, sizeof(raw), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EINVAL);

	/* A negative count, refused before any privilege is raised */
	caller_is_root(true);
	ioctl_call(RNDADDTOENTCNT, &negative, sizeof(negative), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EINVAL);
	CHECK_EQ(raise_calls, 0);
	caller_is_root(false);
}

/*
 * RNDADDENTROPY without data succeeds, as with the kernel, for a caller that
 * may issue it. The daemon answers it itself: no privilege is raised, as
 * nothing is sent or credited - not even a count the caller claims.
 */
static void test_ioctl_addentropy_empty(void)
{
	struct rand_pool_info rpi;

	memset(&rpi, 0, sizeof(rpi));
	rpi.entropy_count = 8;

	caller_is_root(true);
	ioctl_call(RNDADDENTROPY, &rpi, sizeof(rpi), 0, -1);
	CHECK_EQ(reply.kind, REPLY_IOCTL);
	CHECK_EQ(raise_calls, 0);

	/* A negative count is refused first, as there */
	rpi.entropy_count = -1;
	ioctl_call(RNDADDENTROPY, &rpi, sizeof(rpi), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EINVAL);

	caller_is_root(false);
	rpi.entropy_count = 0;
	ioctl_call(RNDADDENTROPY, &rpi, sizeof(rpi), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EPERM);
	CHECK_EQ(raise_calls, 0);
}

/*
 * The commands that change the ESDM's state are for root. This is the check
 * that stands between any user of /dev/random and the entropy accounting, so
 * each command is asked for as an ordinary user and has to be refused.
 */
static void test_ioctl_privileged_refused(void)
{
	/*
	 * The kernel structure ends in a flexible array, so the request is
	 * built in a buffer sized for it plus its payload rather than by
	 * embedding it in another structure.
	 */
	uint8_t raw[sizeof(struct rand_pool_info) + 32] = { 0 };
	struct rand_pool_info *rpi = (struct rand_pool_info *)raw;
	const size_t datalen = 32;
	uint32_t bits = 8;

	caller_is_root(false);

	rpi->buf_size = (int)datalen;
	rpi->entropy_count = 8;

	ioctl_call(RNDADDTOENTCNT, &bits, sizeof(bits), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EPERM);

	ioctl_call(RNDADDENTROPY, raw, sizeof(raw), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EPERM);

	ioctl_call(RNDCLEARPOOL, NULL, 0, 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EPERM);

	ioctl_call(RNDZAPENTCNT, NULL, 0, 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EPERM);

	ioctl_call(RNDRESEEDCRNG, NULL, 0, 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EPERM);

	/* The two ESDM specific ones that reach the kernel directly */
	ioctl_call(43, raw, sizeof(raw), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EPERM);

	ioctl_call(44, NULL, 0, 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EPERM);
}

/*
 * The ESDM specific status ioctl before the status segment is attached, and a
 * command that is none of the above.
 */
static void test_ioctl_status_and_unknown(void)
{
	CHECK(esdm_cuse_shm_status == NULL,
	      "the status segment is attached, which this test does not expect");

	ioctl_call(42, NULL, 0, 4096, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EAGAIN);

	ioctl_call(0xdead, NULL, 0, 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EINVAL);
}

/*
 * Reading with no ESDM to ask. The fallback descriptor is what a running
 * /dev/random has for exactly this case, and the request has to be served from
 * it rather than failing - that is what keeps the device working while the
 * daemon is down.
 */
static void test_read_fallback(void)
{
	struct fuse_file_info fi;
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		CHECK(0, "cannot open /dev/urandom: %s", strerror(errno));
		return;
	}

	/* Small enough for the on-stack buffer */
	memset(&fi, 0, sizeof(fi));
	reply_reset();
	esdm_cuse_read_internal(TEST_REQ, 32, 0, &fi,
				esdm_rpcc_get_random_bytes_full_int, fd);
	CHECK_EQ(reply.kind, REPLY_BUF);
	CHECK_EQ(reply.size, 32);

	/* Larger than it, so the heap path is taken */
	memset(&fi, 0, sizeof(fi));
	reply_reset();
	esdm_cuse_read_internal(TEST_REQ, 1024, 0, &fi,
				esdm_rpcc_get_random_bytes_full_int, fd);
	CHECK_EQ(reply.kind, REPLY_BUF);
	CHECK_EQ(reply.size, 1024);

	/*
	 * O_SYNC asks for prediction resistance, which the fallback cannot
	 * provide either - but the request is still served from it.
	 */
	memset(&fi, 0, sizeof(fi));
	fi.flags = O_SYNC;
	reply_reset();
	esdm_cuse_read_internal(TEST_REQ, 32, 0, &fi,
				esdm_rpcc_get_random_bytes_full_int, fd);
	CHECK_EQ(reply.kind, REPLY_BUF);

	/* With neither an ESDM nor a fallback there is nothing to serve */
	memset(&fi, 0, sizeof(fi));
	reply_reset();
	esdm_cuse_read_internal(TEST_REQ, 32, 0, &fi,
				esdm_rpcc_get_random_bytes_full_int, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK(reply.err != 0, "a read with nothing behind it reported success");

	close(fd);

	/* A failing fallback reports its own error, not its -1 read as EPERM */
	fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		memset(&fi, 0, sizeof(fi));
		reply_reset();
		esdm_cuse_read_internal(
			TEST_REQ, 32, 0, &fi,
			esdm_rpcc_get_random_bytes_full_noblock_int, fd);
		CHECK_EQ(reply.kind, REPLY_ERR);
		CHECK_EQ(reply.err, EBADF);
		close(fd);
	}
}

static unsigned int test_get_calls;

static ssize_t test_get(uint8_t *buf, size_t len, void *int_data)
{
	(void)int_data;

	test_get_calls++;
	memset(buf, 0x5a, len);
	return (ssize_t)len;
}

/*
 * O_SYNC is __O_SYNC | O_DSYNC: O_DSYNC alone asks for no prediction
 * resistance, so the device's own getter serves it.
 */
static void test_dsync(void)
{
	struct fuse_file_info fi;

	memset(&fi, 0, sizeof(fi));
	fi.flags = O_DSYNC;
	test_get_calls = 0;
	reply_reset();
	esdm_cuse_read_internal(TEST_REQ, 32, 0, &fi, test_get, -1);
	CHECK_EQ(reply.kind, REPLY_BUF);
	CHECK_EQ(reply.size, 32);
	CHECK_EQ(test_get_calls, 1);
}

/* Whether this process holds CAP_SYS_ADMIN, asked without /proc */
static bool own_cap_sys_admin(void)
{
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
		.pid = 0,
	};
	struct __user_cap_data_struct data[2];

	if (syscall(SYS_capget, &hdr, data))
		return false;

	return !!(data[0].effective & (1U << CAP_SYS_ADMIN));
}

/*
 * A waiting child without CAP_SYS_ADMIN (@userns false) or in a user
 * namespace of its own (true); 0 if it could not get there.
 */
static pid_t spawn_caller(bool userns)
{
	char ready = 0;
	int p[2];
	pid_t pid;

	if (pipe(p))
		return 0;

	pid = fork();
	if (pid < 0) {
		close(p[0]);
		close(p[1]);
		return 0;
	}

	if (!pid) {
		struct __user_cap_header_struct hdr = {
			.version = _LINUX_CAPABILITY_VERSION_3,
			.pid = 0,
		};
		struct __user_cap_data_struct data[2];
		char c = 'y';

		if (userns) {
			if (unshare(CLONE_NEWUSER))
				c = 'n';
		} else if (syscall(SYS_capget, &hdr, data)) {
			c = 'n';
		} else {
			data[0].effective &= ~(1U << CAP_SYS_ADMIN);
			if (syscall(SYS_capset, &hdr, data))
				c = 'n';
		}

		if (write(p[1], &c, 1) != 1 || c != 'y')
			_exit(0);
		pause();
		_exit(0);
	}

	close(p[1]);
	if (read(p[0], &ready, 1) != 1 || ready != 'y') {
		waitpid(pid, NULL, 0);
		pid = 0;
	}
	close(p[0]);

	return pid;
}

static void reap(pid_t pid)
{
	if (pid > 0) {
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
	}
}

/*
 * The privileged ioctls require the caller's CAP_SYS_ADMIN, as the kernel's
 * do, not root: the daemon acts with its own, which neither a root service
 * without it nor root of any user namespace may reach.
 */
static void test_privileged_capability(void)
{
	bool has = own_cap_sys_admin();
	pid_t child;

	memset(&test_ctx, 0, sizeof(test_ctx));
	test_ctx.pid = getpid();

	test_ctx.uid = 1000;
	CHECK(esdm_cuse_client_privileged(TEST_REQ) == has,
	      "a caller with uid 1000 was not judged by its capabilities");
	test_ctx.uid = 0;
	CHECK(esdm_cuse_client_privileged(TEST_REQ) == has,
	      "a caller with uid 0 was not judged by its capabilities");

	child = spawn_caller(false);
	if (child) {
		test_ctx.pid = child;
		test_ctx.uid = 0;
		CHECK(!esdm_cuse_client_privileged(TEST_REQ),
		      "root without CAP_SYS_ADMIN was let through");

		ioctl_call(44, NULL, 0, 0, -1);
		CHECK_EQ(reply.kind, REPLY_ERR);
		CHECK_EQ(reply.err, EPERM);
		CHECK_EQ(raise_calls, 0);
		reap(child);
	}

	child = spawn_caller(true);
	if (child) {
		test_ctx.pid = child;
		CHECK(!esdm_cuse_client_privileged(TEST_REQ),
		      "root of a user namespace of its own was let through");
		reap(child);
	}

	/* A caller that cannot be looked up is refused */
	child = fork();
	if (!child)
		_exit(0);
	if (child > 0) {
		waitpid(child, NULL, 0);
		test_ctx.pid = child;
		test_ctx.uid = 0;
		CHECK(!esdm_cuse_client_privileged(TEST_REQ),
		      "a caller that cannot be looked up was let through");

		/* In a PID namespace of its own, the daemon asks for root */
		esdm_cuse_pid_namespace = true;
		CHECK(esdm_cuse_client_privileged(TEST_REQ),
		      "root was refused in the PID namespace fallback");
		test_ctx.uid = 1000;
		CHECK(!esdm_cuse_client_privileged(TEST_REQ),
		      "a user was let through in the PID namespace fallback");
		esdm_cuse_pid_namespace = false;
	}

	caller_is_root(false);
}

/*
 * Writing with no ESDM to take the data. It goes to the fallback whole or not
 * at all - a write split between the ESDM and the kernel would leave neither
 * with what the caller sent.
 */
static void test_write_fallback(void)
{
	char path[] = "/tmp/esdm-cuse-write-XXXXXX";
	uint8_t buf[128];
	struct fuse_file_info fi;
	struct stat sb;
	int fd = mkstemp(path);

	if (fd < 0) {
		CHECK(0, "cannot create a temporary file: %s", strerror(errno));
		return;
	}
	unlink(path);
	memset(buf, 0x5a, sizeof(buf));

	memset(&fi, 0, sizeof(fi));
	reply_reset();
	esdm_cuse_write_internal(TEST_REQ, (const char *)buf, sizeof(buf), 0,
				 &fi, fd);
	CHECK_EQ(reply.kind, REPLY_WRITE);
	CHECK_EQ(reply.size, sizeof(buf));
	CHECK(!fstat(fd, &sb) && sb.st_size == (off_t)sizeof(buf),
	      "the fallback did not receive the whole write");

	/* Nothing to write is a successful write of nothing */
	memset(&fi, 0, sizeof(fi));
	reply_reset();
	esdm_cuse_write_internal(TEST_REQ, (const char *)buf, 0, 0, &fi, fd);
	CHECK_EQ(reply.kind, REPLY_WRITE);
	CHECK_EQ(reply.size, 0);

	/* And with nowhere to put it, the caller is told */
	memset(&fi, 0, sizeof(fi));
	reply_reset();
	esdm_cuse_write_internal(TEST_REQ, (const char *)buf, sizeof(buf), 0,
				 &fi, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK(reply.err != 0, "a write with nothing behind it reported success");

	close(fd);

	/* A failing fallback reports its own error rather than EPERM */
	fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		reply_reset();
		esdm_cuse_write_internal(TEST_REQ, (const char *)buf,
					 sizeof(buf), 0, &fi, fd);
		CHECK_EQ(reply.kind, REPLY_ERR);
		CHECK_EQ(reply.err, EBADF);
		close(fd);
	}
}

/*
 * poll() with no status segment attached: nothing can be reported as ready, so
 * the handle is registered and the caller waits. Closing the descriptor has to
 * take the registration with it - a stale one would later be notified through
 * a handle that no longer exists.
 */
static void test_poll_registration(void)
{
	struct fuse_file_info fi;

	memset(&fi, 0, sizeof(fi));
	fi.fh = 4711;

	/* A poll for nothing cannot be answered */
	reply_reset();
	fi.poll_events = 0;
	esdm_cuse_poll(TEST_REQ, &fi, TEST_PH);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, EINVAL);

	reply_reset();
	fi.poll_events = POLLIN;
	esdm_cuse_poll(TEST_REQ, &fi, TEST_PH);
	CHECK_EQ(reply.kind, REPLY_POLL);
	CHECK_EQ(reply.revents, 0);
	CHECK(esdm_cuse_poll_list != NULL,
	      "the poll handle was not registered");
	CHECK_EQ(destroy_calls, 0);

	/*
	 * A second poll on the same descriptor replaces the first
	 * registration rather than adding to it, but keeps its events: another
	 * thread may poll the same file for other ones and must still wake.
	 */
	reply_reset();
	fi.poll_events = POLLOUT;
	esdm_cuse_poll(TEST_REQ, &fi, TEST_PH);
	CHECK_EQ(destroy_calls, 1);
	CHECK(esdm_cuse_poll_list && !esdm_cuse_poll_list->next,
	      "the stale registration was kept alongside the new one");
	CHECK(esdm_cuse_poll_list &&
		      esdm_cuse_poll_list->poll_events == (POLLIN | POLLOUT),
	      "the events of the replaced registration were dropped");

	/*
	 * A poll without a handle - nobody waited on the file when the kernel
	 * sent it - is answered but leaves the registration of a waiter alone:
	 * a NULL handle could not wake it.
	 */
	reply_reset();
	fi.poll_events = POLLIN;
	esdm_cuse_poll(TEST_REQ, &fi, NULL);
	CHECK_EQ(reply.kind, REPLY_POLL);
	CHECK_EQ(destroy_calls, 0);
	CHECK(esdm_cuse_poll_list && esdm_cuse_poll_list->ph == TEST_PH,
	      "a poll without a handle replaced the registration of a waiter");

	/* The release takes it with it */
	reply_reset();
	esdm_cuse_release(TEST_REQ, &fi);
	CHECK(esdm_cuse_poll_list == NULL,
	      "closing the descriptor left its poll registration behind");
	CHECK_EQ(destroy_calls, 1);
}

/*
 * The mask a poller is answered with. Without a status segment nothing is
 * ready, and what is ready is filtered by what the caller asked for - a poller
 * waiting to write must not be woken because reading became possible.
 */
static void test_pollmask(void)
{
	unsigned int mask = 0xffffffff;

	esdm_cuse_get_pollmask(&mask, NULL);
	CHECK_EQ(mask, 0);

	mask = POLLIN | POLLOUT;
	esdm_cuse_set_pollmask(POLLIN, &mask);
	CHECK_EQ(mask, POLLIN);
}

/*
 * The privileged half of the ioctl handler. With no ESDM answering, each of
 * these falls back to the kernel device, which is the path a privileged ioctl
 * takes while the daemon is down - and every one of them has to leave the
 * privilege level where it found it.
 */
static void test_privileged_ioctls(void)
{
	/*
	 * The kernel structure ends in a flexible array, so the request is
	 * built in a buffer sized for it plus its payload rather than by
	 * embedding it in another structure.
	 */
	uint8_t raw[sizeof(struct rand_pool_info) + 32] = { 0 };
	struct rand_pool_info *rpi = (struct rand_pool_info *)raw;
	const size_t datalen = 32;
	uint32_t bits = 8;
	int fd = open("/dev/random", O_RDONLY | O_CLOEXEC);

	caller_is_root(true);

	rpi->buf_size = (int)datalen;
	rpi->entropy_count = 8;

	/*
	 * What the kernel makes of the fallback ioctl depends on who runs the
	 * test - an unprivileged one does not get to perform it, a root one
	 * does. Either way the request is answered rather than left hanging,
	 * and the privilege level is put back.
	 */
	ioctl_call(RNDADDTOENTCNT, &bits, sizeof(bits), 0, fd);
	CHECK(reply.kind == REPLY_ERR || reply.kind == REPLY_IOCTL,
	      "RNDADDTOENTCNT was not answered");
	CHECK_EQ(raise_calls, 1);
	CHECK_EQ(drop_calls, 1);

	ioctl_call(RNDADDENTROPY, raw, sizeof(raw), 0, fd);
	CHECK(reply.kind == REPLY_ERR || reply.kind == REPLY_IOCTL,
	      "RNDADDENTROPY was not answered");
	CHECK_EQ(raise_calls, 1);
	CHECK_EQ(drop_calls, 1);

	ioctl_call(RNDCLEARPOOL, NULL, 0, 0, fd);
	CHECK(reply.kind == REPLY_ERR || reply.kind == REPLY_IOCTL,
	      "RNDCLEARPOOL was not answered");
	CHECK_EQ(raise_calls, 1);
	CHECK_EQ(drop_calls, 1);

	ioctl_call(RNDZAPENTCNT, NULL, 0, 0, fd);
	CHECK(reply.kind == REPLY_ERR || reply.kind == REPLY_IOCTL,
	      "RNDZAPENTCNT was not answered");

	ioctl_call(RNDRESEEDCRNG, NULL, 0, 0, fd);
	CHECK(reply.kind == REPLY_ERR || reply.kind == REPLY_IOCTL,
	      "RNDRESEEDCRNG was not answered");
	CHECK_EQ(raise_calls, 1);
	CHECK_EQ(drop_calls, 1);

	/* The two that go to the kernel without asking the ESDM at all */
	ioctl_call(43, raw, sizeof(raw), 0, fd);
	CHECK(reply.kind == REPLY_ERR || reply.kind == REPLY_IOCTL,
	      "the direct kernel entropy insertion was not answered");
	CHECK_EQ(raise_calls, 1);
	CHECK_EQ(drop_calls, 1);

	ioctl_call(44, NULL, 0, 0, fd);
	CHECK(reply.kind == REPLY_ERR || reply.kind == REPLY_IOCTL,
	      "the direct kernel CRNG reseed was not answered");
	CHECK_EQ(raise_calls, 1);
	CHECK_EQ(drop_calls, 1);

	/* And with no kernel device either, the answer is still an answer */
	ioctl_call(RNDRESEEDCRNG, NULL, 0, 0, -1);
	CHECK(reply.kind == REPLY_ERR || reply.kind == REPLY_IOCTL,
	      "RNDRESEEDCRNG without a fallback was not answered");

	/* Entropy that reached neither the ESDM nor the kernel is no success */
	ioctl_call(RNDADDTOENTCNT, &bits, sizeof(bits), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);
	ioctl_call(RNDADDENTROPY, raw, sizeof(raw), 0, -1);
	CHECK_EQ(reply.kind, REPLY_ERR);

	if (fd >= 0)
		close(fd);

	caller_is_root(false);
}

/*
 * The status segment and the semaphore that go with it.
 *
 * Both are machine-global names, so this test creates them in an IPC namespace
 * of its own (see tests/test_ipc_ns.c). What matters is that a segment nobody
 * is attached to is used if root or this user created it, never removed: it
 * may be the one a starting server is about to attach, and a segment without
 * the ready version is one no server publishes to, for which poll() follows
 * the kernel's device.
 */
static void test_shm_status(void)
{
	struct fuse_file_info fi;
	unsigned int mask;

	CHECK_EQ(esdm_cuse_shm_status_create_shm(), 0);
	CHECK(esdm_cuse_shm_status != NULL,
	      "the status segment was not attached");

	/* A segment without the version this build speaks is not usable */
	CHECK_EQ(esdm_cuse_shm_status_avail(), 0);
	esdm_cuse_shm_status->version = ESDM_SHM_STATUS_VERSION;
	CHECK(esdm_cuse_shm_status_avail() != 0,
	      "an attached status segment is not reported as available");

	/* Detaching and attaching again finds the same segment, no new one */
	esdm_cuse_shm_status_close_shm();
	CHECK(esdm_cuse_shm_status == NULL,
	      "the status segment was not detached");
	CHECK_EQ(esdm_cuse_shm_status_create_shm(), 0);
	CHECK(esdm_cuse_shm_status != NULL,
	      "the status segment was not attached again");
	CHECK_EQ(esdm_cuse_shm_status->version, ESDM_SHM_STATUS_VERSION);

	/*
	 * Without the ready version no server publishes: reads and writes use
	 * the kernel's device, here none, so they fail at once and do not wait.
	 */
	esdm_cuse_shm_status->version = 0;
	esdm_cuse_get_pollmask(&mask, NULL);
	CHECK_EQ(mask, POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM);
	esdm_cuse_shm_status->version = ESDM_SHM_STATUS_VERSION;

	/*
	 * With a segment in place the poll mask follows what it says. Each
	 * flag wakes a different waiter, and the shutdown one wakes both -
	 * a poller must not be left waiting on a device that is going away.
	 */
	atomic_store(&esdm_cuse_shm_status->operational, true);
	esdm_cuse_get_pollmask(&mask, NULL);
	CHECK_EQ(mask, POLLIN | POLLRDNORM);

	atomic_store(&esdm_cuse_shm_status->operational, false);
	atomic_store(&esdm_cuse_shm_status->need_entropy, true);
	esdm_cuse_get_pollmask(&mask, NULL);
	CHECK_EQ(mask, POLLOUT | POLLWRNORM);

	/* /dev/urandom reads the kernel device until the ESDM is operational */
	esdm_cuse_fallback(-1, true);
	esdm_cuse_get_pollmask(&mask, NULL);
	CHECK_EQ(mask, POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM);
	esdm_cuse_fallback(-1, false);

	atomic_store(&esdm_cuse_shm_status->need_entropy, false);
	/*
	 * A suspend generation the checker has not acted on wakes every
	 * poller; reading the mask does not consume it, and this daemon
	 * having seen it changes nothing in the segment - the other CUSE
	 * daemon reads the same counter.
	 */
	atomic_fetch_add(&esdm_cuse_shm_status->suspend_gen, 1);
	esdm_cuse_get_pollmask(&mask, NULL);
	CHECK_EQ(mask, POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM);
	esdm_cuse_get_pollmask(&mask, NULL);
	CHECK_EQ(mask, POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM);
	atomic_store(&esdm_cuse_suspend_seen,
		     atomic_load(&esdm_cuse_shm_status->suspend_gen));
	esdm_cuse_get_pollmask(&mask, NULL);
	CHECK_EQ(mask, 0);
	CHECK(atomic_load(&esdm_cuse_shm_status->suspend_gen) != 0,
	      "seeing a suspend generation changed the shared segment");

	/*
	 * A suspend notification between the answer to a poll and its
	 * registration, which the checker acts on while the handle is not in
	 * its list yet: the mask does not show it any more, so the poll itself
	 * has to notify for the newer generation instead of registering a
	 * handle nobody would wake.
	 */
	memset(&fi, 0, sizeof(fi));
	fi.fh = 4712;
	fi.poll_events = POLLIN;
	reply_reset();
	suspend_after_reply = true;
	esdm_cuse_poll(TEST_REQ, &fi, TEST_PH);
	suspend_after_reply = false;
	CHECK_EQ(reply.kind, REPLY_POLL);
	CHECK_EQ(reply.revents, 0);
	CHECK_EQ(notify_calls, 1);
	CHECK(esdm_cuse_poll_list == NULL,
	      "a poll that missed a suspend notification was left registered");

	/* Without one in between, the handle is registered and not notified */
	reply_reset();
	esdm_cuse_poll(TEST_REQ, &fi, TEST_PH);
	CHECK_EQ(notify_calls, 0);
	CHECK(esdm_cuse_poll_list != NULL,
	      "the poll handle was not registered");
	esdm_cuse_release(TEST_REQ, &fi);
	reply_reset();

	/* The status ioctl answers out of the same segment */
	esdm_cuse_shm_status->infolen = 5;
	memcpy(esdm_cuse_shm_status->info, "ESDM", 5);

	ioctl_call(42, NULL, 0, 0, -1);
	CHECK_EQ(reply.kind, REPLY_IOCTL_RETRY);

	ioctl_call(42, NULL, 0, sizeof(reply.buf), -1);
	CHECK_EQ(reply.kind, REPLY_IOCTL);
	CHECK_EQ(reply.size, 5);
	CHECK_STR_EQ((const char *)reply.buf, "ESDM");

	/*
	 * A length beyond the segment is clamped rather than read past - the
	 * segment is written by another process, so its length is not to be
	 * trusted.
	 */
	esdm_cuse_shm_status->infolen = ESDM_SHM_STATUS_INFO_SIZE * 2;
	ioctl_call(42, NULL, 0, sizeof(reply.buf), -1);
	CHECK(reply.kind == REPLY_IOCTL &&
		      reply.size == ESDM_SHM_STATUS_INFO_SIZE,
	      "an oversized info length was not clamped to the segment");

	/* Waiting on a semaphore that was never created says so and returns */
	CHECK_EQ(esdm_cuse_semid, SEM_FAILED);
	esdm_cuse_shm_status_down();

	/* The name is what the frontend passes in; without one there is none */
	CHECK_EQ(esdm_cuse_shm_status_create_sem(), -EFAULT);

	esdm_sem_name = "/esdm-cuse-device-test";
	CHECK_EQ(esdm_cuse_shm_status_create_sem(), 0);
	CHECK(esdm_cuse_semid != SEM_FAILED,
	      "the semaphore was not created");

	/* Opening the one that is already there is the other startup order */
	esdm_cuse_shm_status_close_sem();
	CHECK_EQ(esdm_cuse_shm_status_create_sem(), 0);

	/*
	 * The wait returns without blocking once the shutdown flag is set,
	 * which is how the poll checker is let go when the device stops.
	 */
	atomic_store(&esdm_cuse_poll_thread_shutdown, true);
	esdm_cuse_shm_status_down();
	atomic_store(&esdm_cuse_poll_thread_shutdown, false);

	esdm_cuse_shm_status_close_sem();
	sem_unlink(esdm_sem_name);
	CHECK_EQ(esdm_cuse_semid, SEM_FAILED);
	esdm_cuse_shm_status_close_sem();

	/*
	 * One that is there with a mode wider than 0644 can be posted and
	 * taken by every user: the daemon does not wait on it, and leaves its
	 * removal to the server.
	 */
	{
		mode_t old = umask(0);
		sem_t *sem = sem_open(esdm_sem_name, O_CREAT | O_EXCL, 0666, 0);

		umask(old);
		CHECK(sem != SEM_FAILED, "cannot create the semaphore");
		if (sem != SEM_FAILED)
			sem_close(sem);
		CHECK_EQ(esdm_cuse_shm_status_create_sem(), -EPERM);
		CHECK_EQ(esdm_cuse_semid, SEM_FAILED);
		CHECK_EQ(sem_unlink(esdm_sem_name), 0);
	}

	esdm_cuse_shm_status_close_shm();
}

/*
 * A server on the privileged socket that takes one request per connection and
 * answers it in one of the ways that leave the RPC client without a usable
 * answer - or refuses it properly, for comparison.
 */
enum test_answer {
	/* Fewer bytes than a header */
	ANSWER_SHORT,
	/* A header that announces more than a message may hold */
	ANSWER_OVERSIZED,
	/* A header of another request */
	ANSWER_OTHER_REQUEST,
	/* A well-formed header, a body that is no RetResponse */
	ANSWER_UNDECODABLE,
	/* The connection is closed instead */
	ANSWER_CLOSE,
	/* None at all */
	ANSWER_NONE,
	/* RetResponse with ret = -EPERM: the request was refused */
	ANSWER_REFUSED,
};

struct test_server {
	int fd;
	pthread_t thread;
	enum test_answer answer;
	atomic_int requests;
	atomic_bool stop;
};

static void test_server_answer(struct test_server *srv, int conn,
			       const uint8_t *req)
{
	struct esdm_rpc_proto_cs_header cs;
	struct esdm_rpc_proto_sc_header sc;
	/* RetResponse: field 1, varint, -1 as the ten bytes of an int32 */
	static const uint8_t refused[] = { 0x08, 0xff, 0xff, 0xff, 0xff, 0xff,
					   0xff, 0xff, 0xff, 0xff, 0x01 };
	/* Field 1 with a varint that does not end */
	static const uint8_t undecodable[] = { 0x08, 0xff, 0xff };
	uint8_t resp[sizeof(sc) + sizeof(refused)];
	size_t len = sizeof(sc), body = 0;

	/* The header fields are little endian, as the machines of the tests */
	memcpy(&cs, req, sizeof(cs));
	memset(&sc, 0, sizeof(sc));
	sc.status_code = PROTOBUF_C_RPC_STATUS_CODE_SUCCESS;
	sc.method_index = cs.method_index;
	sc.request_id = cs.request_id;

	switch (srv->answer) {
	case ANSWER_SHORT:
		len = sizeof(sc) / 2;
		break;
	case ANSWER_OVERSIZED:
		sc.message_length =
			le_bswap32(ESDM_RPC_MAX_INTERNAL_MSG_SIZE + 1);
		break;
	case ANSWER_OTHER_REQUEST:
		sc.request_id = le_bswap32(le_bswap32(cs.request_id) + 1);
		break;
	case ANSWER_UNDECODABLE:
		body = sizeof(undecodable);
		memcpy(resp + sizeof(sc), undecodable, body);
		break;
	case ANSWER_REFUSED:
		body = sizeof(refused);
		memcpy(resp + sizeof(sc), refused, body);
		break;
	case ANSWER_CLOSE:
	case ANSWER_NONE:
		return;
	}

	if (body) {
		sc.message_length = le_bswap32((uint32_t)body);
		len += body;
	}
	memcpy(resp, &sc, sizeof(sc));

	if (write(conn, resp, len) != (ssize_t)len)
		printf("fake server: cannot write the answer\n");
}

static void *test_server_serve(void *arg)
{
	struct test_server *srv = arg;
	struct pollfd pfd[8];
	nfds_t n = 1, i;
	uint8_t buf[4096];

	pfd[0].fd = srv->fd;
	pfd[0].events = POLLIN;

	while (!atomic_load(&srv->stop)) {
		if (esdm_ppoll_ms(pfd, n, 20) <= 0)
			continue;

		for (i = 1; i < n; i++) {
			if (!(pfd[i].revents & (POLLIN | POLLHUP)))
				continue;
			if (read(pfd[i].fd, buf, sizeof(buf)) >=
			    (ssize_t)sizeof(struct esdm_rpc_proto_cs_header)) {
				atomic_fetch_add(&srv->requests, 1);
				test_server_answer(srv, pfd[i].fd, buf);
				if (srv->answer != ANSWER_CLOSE)
					continue;
			}
			close(pfd[i].fd);
			pfd[i--] = pfd[--n];
		}

		if ((pfd[0].revents & POLLIN) && n < ARRAY_SIZE(pfd)) {
			int conn = accept(srv->fd, NULL, NULL);

			if (conn >= 0) {
				pfd[n].fd = conn;
				pfd[n].events = POLLIN;
				pfd[n].revents = 0;
				n++;
			}
		}
	}

	for (i = 1; i < n; i++)
		close(pfd[i].fd);

	return NULL;
}

static int test_server_start(struct test_server *srv, enum test_answer answer)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };

	memset(srv, 0, sizeof(*srv));
	srv->answer = answer;
	srv->fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (srv->fd < 0)
		return -errno;

	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s",
		 ESDM_RPC_PRIV_SOCKET);
	unlink(ESDM_RPC_PRIV_SOCKET);
	if (bind(srv->fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(srv->fd, 8) < 0 ||
	    pthread_create(&srv->thread, NULL, test_server_serve, srv)) {
		int ret = errno ? -errno : -EIO;

		close(srv->fd);
		unlink(ESDM_RPC_PRIV_SOCKET);
		return ret;
	}

	return 0;
}

static int test_server_stop(struct test_server *srv)
{
	atomic_store(&srv->stop, true);
	pthread_join(srv->thread, NULL);
	close(srv->fd);
	unlink(ESDM_RPC_PRIV_SOCKET);

	return atomic_load(&srv->requests);
}

/*
 * The ioctls that credit entropy, with an ESDM that took the request and gave
 * no usable answer: the ESDM may have credited the entropy, so the request
 * must not go to the kernel device as well, where it would count a second
 * time. The caller gets the error of the call.
 *
 * The device behind is /dev/null, which answers the ioctl with ENOTTY: that
 * error in the reply shows that the fallback was taken. It is taken when the
 * ESDM refused the request and when there is no ESDM.
 */
static void test_ioctl_outcome_unknown(void)
{
	static const struct {
		enum test_answer answer;
		const char *name;
		/* The reply; ENOTTY: the kernel device was asked */
		int err;
	} tests[] = {
		{ ANSWER_SHORT, "short answer", EPROTO },
		{ ANSWER_OVERSIZED, "oversized answer", EOVERFLOW },
		{ ANSWER_OTHER_REQUEST, "answer to another request", EPROTO },
		{ ANSWER_UNDECODABLE, "undecodable answer", EFAULT },
		{ ANSWER_CLOSE, "closed connection", ECONNRESET },
		{ ANSWER_NONE, "no answer", ETIMEDOUT },
		{ ANSWER_REFUSED, "refused request", ENOTTY },
	};
	uint8_t raw[sizeof(struct rand_pool_info) + 32] = { 0 };
	struct rand_pool_info *rpi = (struct rand_pool_info *)raw;
	uint32_t bits = 8;
	unsigned int i;
	int fd, ret;

	/* The socket has a fixed name in /tmp: bind it in a /tmp of its own */
	ret = test_isolate_namespaces();
	if (ret) {
		printf("SKIP unknown outcome of the entropy ioctls: cannot isolate the namespaces: %s\n",
		       strerror(-ret));
		return;
	}

	fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		CHECK(0, "cannot open /dev/null: %s", strerror(errno));
		return;
	}

	rpi->buf_size = 32;
	rpi->entropy_count = 8;

	caller_is_root(true);

	/* One connection, so that each call meets the server of its turn */
	esdm_rpcc_set_max_online_nodes(1);
	CHECK_EQ(esdm_rpcc_init_priv_service(NULL), 0);

	/* No ESDM at all: the kernel device is asked */
	ioctl_call(RNDADDTOENTCNT, &bits, sizeof(bits), 0, fd);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, ENOTTY);
	ioctl_call(RNDADDENTROPY, raw, sizeof(raw), 0, fd);
	CHECK_EQ(reply.kind, REPLY_ERR);
	CHECK_EQ(reply.err, ENOTTY);

	for (i = 0; i < ARRAY_SIZE(tests); i++) {
		struct test_server srv;
		int requests;

		ret = test_server_start(&srv, tests[i].answer);
		if (ret) {
			CHECK(0, "cannot start the fake server: %s",
			      strerror(-ret));
			break;
		}

		ioctl_call(RNDADDTOENTCNT, &bits, sizeof(bits), 0, fd);
		CHECK(reply.kind == REPLY_ERR && reply.err == tests[i].err,
		      "RNDADDTOENTCNT, %s: reply kind %d, error %d, expected error %d",
		      tests[i].name, reply.kind, reply.err, tests[i].err);

		ioctl_call(RNDADDENTROPY, raw, sizeof(raw), 0, fd);
		CHECK(reply.kind == REPLY_ERR && reply.err == tests[i].err,
		      "RNDADDENTROPY, %s: reply kind %d, error %d, expected error %d",
		      tests[i].name, reply.kind, reply.err, tests[i].err);

		/* Neither request was sent a second time */
		requests = test_server_stop(&srv);
		CHECK(requests == 2, "%s: %d requests for two ioctls",
		      tests[i].name, requests);
	}

	esdm_rpcc_fini_priv_service();
	close(fd);

	caller_is_root(false);
}

int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;

	caller_is_root(false);

	test_open();
	test_ioctl_compat();
	test_ioctl_retries();
	test_ioctl_addentropy_rejected();
	test_ioctl_addentropy_empty();
	test_ioctl_privileged_refused();
	test_ioctl_status_and_unknown();
	test_read_fallback();
	test_dsync();
	test_write_fallback();
	test_privileged_capability();
	test_poll_registration();
	test_pollmask();
	test_privileged_ioctls();
	test_shm_status();
	/* Last: it replaces /tmp and /dev/shm for itself */
	test_ioctl_outcome_unknown();

	return common_test_result("cuse_device");
}
