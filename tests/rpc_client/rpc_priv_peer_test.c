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
 * The privileged RPC interface towards a peer that is not root. The server
 * guards it twice, and each guard is tested on its own:
 *
 * - the socket has the file mode 0600 and belongs to root: the connect() of
 *   another user fails with EACCES,
 * - every call of the interface asks for the credentials of its peer with
 *   SO_PEERCRED, esdm_rpc_client_is_privileged(), and answers -EPERM to a
 *   user ID other than 0. To reach that check, the test opens the socket to
 *   everybody with chmod(), which leaves the server as it is.
 *
 * The peer is a child process that drops to nobody before its first
 * connection: the credentials are those of the connect(), and a connection
 * of the client library opened as root would stay privileged. The test
 * therefore opens its own connections, with which it has the refused call
 * carried out as root, only after the children.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "env.h"
#include "esdm_rpc_client.h"
#include "esdm_rpc_service.h"

/* nobody: any user ID but 0 that a user namespace around the test maps */
#define TEST_UNPRIV_ID 65534

/* Seconds a child is given */
#define TEST_WATCHDOG_SEC 60

static int test_drop(void)
{
	if (setgid(TEST_UNPRIV_ID) || setuid(TEST_UNPRIV_ID) || !getuid() ||
	    !geteuid()) {
		printf("cannot drop to UID %d: %s\n", TEST_UNPRIV_ID,
		       strerror(errno));
		return 1;
	}

	return 0;
}

/* The file mode: no connection for a peer that is not root */
static int test_connect_refused(void)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd, ret, errsv;

	if (test_drop())
		return 1;

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return 1;
	strncpy(addr.sun_path, ESDM_RPC_PRIV_SOCKET, sizeof(addr.sun_path) - 1);
	ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	errsv = errno;
	close(fd);

	printf("connect() to %s as UID %u: %s\n", ESDM_RPC_PRIV_SOCKET,
	       getuid(), ret ? strerror(errsv) : "connected");

	return (ret == -1 && errsv == EACCES) ? 0 : 1;
}

static int test_refused(const char *name, int ret)
{
	printf("%s as UID %u: %d%s\n", name, getuid(), ret,
	       ret == -EPERM ? "" : " instead of -EPERM");

	return ret != -EPERM;
}

/* The peer check: every call refused, nothing changed. Returns the failures */
static int test_calls_refused(void)
{
	static const uint8_t data[32] = { 1 };
	struct esdm_rpcc_selftest_result result;
	unsigned int thresh = 0, secs = 0, thresh_after = 0, secs_after = 0;
	int ret, failed = 0;

	if (test_drop())
		return 1;

	if (esdm_rpcc_init_unpriv_service(NULL) ||
	    esdm_rpcc_init_priv_service(NULL)) {
		printf("cannot set up the RPC client as UID %u\n", getuid());
		return 1;
	}

	esdm_invoke(esdm_rpcc_get_write_wakeup_thresh(&thresh));
	if (ret || thresh < 2) {
		printf("write wakeup threshold %u: %d\n", thresh, ret);
		failed++;
	}
	esdm_invoke(esdm_rpcc_get_min_reseed_secs(&secs));
	if (ret) {
		printf("minimum reseed interval: %d\n", ret);
		failed++;
	}

	esdm_invoke(esdm_rpcc_rnd_add_to_ent_cnt(64));
	failed += test_refused("rnd_add_to_ent_cnt", ret);
	esdm_invoke(esdm_rpcc_rnd_add_entropy(data, sizeof(data), 64));
	failed += test_refused("rnd_add_entropy", ret);
	esdm_invoke(esdm_rpcc_rnd_clear_pool());
	failed += test_refused("rnd_clear_pool", ret);
	esdm_invoke(esdm_rpcc_rnd_reseed_crng());
	failed += test_refused("rnd_reseed_crng", ret);
	esdm_invoke(esdm_rpcc_set_write_wakeup_thresh(thresh - 1));
	failed += test_refused("set_write_wakeup_thresh", ret);
	esdm_invoke(esdm_rpcc_set_min_reseed_secs(secs + 1));
	failed += test_refused("set_min_reseed_secs", ret);
	esdm_invoke(esdm_rpcc_selftest(&result));
	failed += test_refused("selftest", ret);
	esdm_invoke(esdm_rpcc_set_es_rate("all", 0));
	failed += test_refused("set_es_rate", ret);

	esdm_invoke(esdm_rpcc_get_write_wakeup_thresh(&thresh_after));
	if (ret || thresh_after != thresh) {
		printf("a refused call changed the write wakeup threshold: %u, then %u (%d)\n",
		       thresh, thresh_after, ret);
		failed++;
	}
	esdm_invoke(esdm_rpcc_get_min_reseed_secs(&secs_after));
	if (ret || secs_after != secs) {
		printf("a refused call changed the minimum reseed interval: %u, then %u (%d)\n",
		       secs, secs_after, ret);
		failed++;
	}

	esdm_rpcc_fini_priv_service();
	esdm_rpcc_fini_unpriv_service();

	return failed;
}

/* @check in a child process: 0 if it returned 0 */
static int test_as_child(int (*check)(void), const char *what)
{
	int wstatus;
	pid_t child;

	fflush(stdout);
	child = fork();
	if (child < 0) {
		printf("cannot fork: %s\n", strerror(errno));
		return 1;
	}
	if (!child) {
		int failed;

		alarm(TEST_WATCHDOG_SEC);
		failed = check();
		fflush(stdout);
		_exit(failed ? 1 : 0);
	}

	if (waitpid(child, &wstatus, 0) != child || !WIFEXITED(wstatus) ||
	    WEXITSTATUS(wstatus)) {
		printf("FAIL: %s (status 0x%x)\n", what, wstatus);
		return 1;
	}

	return 0;
}

/* The call refused above is carried out for root, on the same socket */
static int test_root_served(void)
{
	unsigned int thresh = 0, readback = 0;
	int ret, failed = 0;

	if (esdm_rpcc_init_unpriv_service(NULL))
		return 1;
	if (esdm_rpcc_init_priv_service(NULL)) {
		esdm_rpcc_fini_unpriv_service();
		return 1;
	}

	esdm_invoke(esdm_rpcc_get_write_wakeup_thresh(&thresh));
	if (ret || thresh < 2) {
		printf("write wakeup threshold %u: %d\n", thresh, ret);
		failed++;
	}
	esdm_invoke(esdm_rpcc_set_write_wakeup_thresh(thresh - 1));
	printf("set_write_wakeup_thresh as UID %u: %d\n", getuid(), ret);
	if (ret)
		failed++;
	esdm_invoke(esdm_rpcc_get_write_wakeup_thresh(&readback));
	if (ret || readback != thresh - 1) {
		printf("write wakeup threshold %u after setting %u (%d)\n",
		       readback, thresh - 1, ret);
		failed++;
	}

	esdm_rpcc_fini_priv_service();
	esdm_rpcc_fini_unpriv_service();

	return failed;
}

int main(int argc, char *argv[])
{
	struct stat sb;
	int ret;

	(void)argc;
	(void)argv;

	ret = env_init();
	if (ret)
		return ret;

	if (stat(ESDM_RPC_PRIV_SOCKET, &sb) || !S_ISSOCK(sb.st_mode) ||
	    sb.st_uid != 0 || (sb.st_mode & 07777) != (S_IRUSR | S_IWUSR)) {
		printf("FAIL: %s is not a socket of root with mode 0600 (mode 0%o, UID %u)\n",
		       ESDM_RPC_PRIV_SOCKET, sb.st_mode & 07777, sb.st_uid);
		ret = 1;
		goto out;
	}

	ret = test_as_child(
		test_connect_refused,
		"the socket of mode 0600 was not closed to an unprivileged peer");

	/* The file mode out of the way of the peer check */
	if (chmod(ESDM_RPC_PRIV_SOCKET, 0666)) {
		printf("FAIL: cannot open %s to other users: %s\n",
		       ESDM_RPC_PRIV_SOCKET, strerror(errno));
		ret = 1;
		goto out;
	}

	ret |= test_as_child(
		test_calls_refused,
		"the privileged calls of an unprivileged peer were not refused");

	if (test_root_served()) {
		printf("FAIL: a privileged call of root was not carried out\n");
		ret = 1;
	}

out:
	env_fini();
	return ret;
}
