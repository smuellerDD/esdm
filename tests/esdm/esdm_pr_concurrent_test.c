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
 * One prediction resistance request is in flight at a time: while one
 * collects its entropy, esdm_get_random_bytes_pr() and
 * esdm_get_random_bytes_pr_noblock() answer -EAGAIN without collecting
 * anything and without waiting for it.
 *
 * The request in flight is held in its collection: the hwrng entropy source
 * reads a FIFO of the test in place of /dev/hwrng and waits for it, up to its
 * read timeout of two seconds. One byte written to the FIFO and taken from it
 * shows that the collection has begun; the rest of the data ends it. A round
 * in which the request returned before the two calls were made - the read
 * timed out on a stalled machine - shows nothing and is repeated.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_es_aux.h"
#include "esdm_es_hwrand.h"
#include "esdm_es_mgr.h"
#include "pr_test.h"
#include "test_pertubation.h"

#ifdef ESDM_TESTMODE

#define TEST_BYTES 16
#define TEST_FILL 0x5a

/* Rounds tried until one holds the request for the two calls */
#define TEST_ROUNDS 5

/* Seconds the request is given to begin its collection, and to return */
#define TEST_WAIT_SECONDS 20

/* More than the hwrng entropy source reads for one collection */
#define TEST_DEVICE_BYTES 64

struct test_holder {
	pthread_t thread;
	atomic_bool returned;
	uint8_t buf[TEST_BYTES];
	ssize_t rc;
};

static void *test_holder_thread(void *arg)
{
	struct test_holder *holder = arg;

	holder->rc = esdm_get_random_bytes_pr(holder->buf, sizeof(holder->buf));
	atomic_store(&holder->returned, true);

	return NULL;
}

static void test_fifo_drain(int fd)
{
	uint8_t buf[TEST_DEVICE_BYTES];

	while (read(fd, buf, sizeof(buf)) > 0)
		;
}

static int test_fifo_fill(int fd)
{
	uint8_t data[TEST_DEVICE_BYTES];
	unsigned int i;

	for (i = 0; i < sizeof(data); i++)
		data[i] = (uint8_t)(i + 1);

	return write(fd, data, sizeof(data)) == sizeof(data) ? 0 : 1;
}

/* A refused call wrote nothing */
static int test_untouched(const char *name, ssize_t rc, const uint8_t *buf)
{
	uint8_t fill[TEST_BYTES];

	memset(fill, TEST_FILL, sizeof(fill));
	printf("%s during a PR request: %zd\n", name, rc);
	if (rc != -EAGAIN) {
		printf("%s did not return -EAGAIN\n", name);
		return 1;
	}
	if (memcmp(buf, fill, sizeof(fill))) {
		printf("%s wrote to the buffer\n", name);
		return 1;
	}

	return 0;
}

/* 0: shown, 1: failed, -EAGAIN: the request did not stay in flight */
static int test_round(const char *path, int fd)
{
	const struct esdm_es_cb *es = esdm_es[esdm_ext_es_hwrand];
	struct test_holder holder = { .returned = false };
	uint8_t blocking[TEST_BYTES], nonblocking[TEST_BYTES];
	ssize_t rc_blocking, rc_nonblocking;
	struct timespec deadline;
	bool returned;
	unsigned int i;
	int queued = 1, ret = 0;

	/* The device again, also after a read that timed out */
	esdm_hwrand_test_set_path(path);
	es->init();
	if (!es->active()) {
		printf("FIFO not taken as the hwrng device\n");
		return 1;
	}
	/* A source credited with nothing is not waited for */
	esdm_config_es_hwrand_entropy_rate_set(8);
	test_fifo_drain(fd);

	memset(blocking, TEST_FILL, sizeof(blocking));
	memset(nonblocking, TEST_FILL, sizeof(nonblocking));
	esdm_pool_set_entropy(esdm_get_digestsize());
	atomic_store(&seed_entropy_ptr, -1);

	if (pthread_create(&holder.thread, NULL, test_holder_thread, &holder)) {
		printf("cannot start the PR request\n");
		return 1;
	}

	/* Taken by the collection of the request: nothing else reads it */
	if (write(fd, "", 1) != 1)
		ret = 1;
	for (i = 0; i < TEST_WAIT_SECONDS * 1000; i++) {
		if (ioctl(fd, FIONREAD, &queued) || !queued ||
		    atomic_load(&holder.returned))
			break;
		test_pr_sleep_ms(1);
	}

	rc_blocking = esdm_get_random_bytes_pr(blocking, sizeof(blocking));
	rc_nonblocking = esdm_get_random_bytes_pr_noblock(nonblocking,
							  sizeof(nonblocking));
	returned = atomic_load(&holder.returned);

	/* The device delivers: the request in flight completes */
	ret |= test_fifo_fill(fd);
	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += TEST_WAIT_SECONDS;
	if (pthread_timedjoin_np(holder.thread, NULL, &deadline)) {
		printf("the PR request does not return\n");
		/* The thread cannot be joined: leave without it */
		fflush(stdout);
		_exit(1);
	}

	if (queued || returned) {
		printf("the PR request did not stay in flight (%d bytes left in the FIFO, %s), calls returned %zd and %zd: again\n",
		       queued, returned ? "returned" : "not returned",
		       rc_blocking, rc_nonblocking);
		return ret ? ret : -EAGAIN;
	}

	ret |= test_untouched("esdm_get_random_bytes_pr", rc_blocking,
			      blocking);
	ret |= test_untouched("esdm_get_random_bytes_pr_noblock",
			      rc_nonblocking, nonblocking);

	/* One collection, the one of the request in flight */
	printf("PR request in flight returned %zd after %d collections\n",
	       holder.rc, atomic_load(&seed_entropy_ptr) + 1);
	if (holder.rc != TEST_BYTES || atomic_load(&seed_entropy_ptr) != 0)
		ret = 1;

	/* The same calls are served once no request is in flight */
	ret |= test_fifo_fill(fd);
	esdm_pool_set_entropy(esdm_get_digestsize());
	rc_blocking = esdm_get_random_bytes_pr(blocking, sizeof(blocking));
	ret |= test_fifo_fill(fd);
	esdm_pool_set_entropy(esdm_get_digestsize());
	rc_nonblocking = esdm_get_random_bytes_pr_noblock(nonblocking,
							  sizeof(nonblocking));
	printf("after the PR request: esdm_get_random_bytes_pr %zd, esdm_get_random_bytes_pr_noblock %zd\n",
	       rc_blocking, rc_nonblocking);
	if (rc_blocking != TEST_BYTES || rc_nonblocking != TEST_BYTES)
		ret = 1;

	return ret;
}

static int esdm_pr_concurrent_test(void)
{
	char dir[] = "/tmp/esdm-pr-test-XXXXXX", path[sizeof(dir) + 8];
	unsigned int i;
	int ret, fd;

	if (!mkdtemp(dir)) {
		printf("no directory for the FIFO\n");
		return 1;
	}
	snprintf(path, sizeof(path), "%s/fifo", dir);
	/* Open for reading too: a FIFO without a writer reads as at its end */
	if (mkfifo(path, 0600) ||
	    (fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC)) < 0) {
		printf("no FIFO\n");
		rmdir(dir);
		return 1;
	}

	ret = test_pr_setup();
	if (ret)
		goto out;

	for (i = 0; i < TEST_ROUNDS; i++) {
		ret = test_round(path, fd);
		if (ret != -EAGAIN)
			break;
	}
	if (ret == -EAGAIN) {
		printf("in %d rounds, the PR request returned before the calls made during it did: they waited for it, or its collection timed out\n",
		       TEST_ROUNDS);
		ret = 1;
	}

out:
	esdm_fini();
	esdm_hwrand_test_set_path(NULL);
	close(fd);
	unlink(path);
	rmdir(dir);
	return ret;
}
#endif

int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;

#ifdef ESDM_TESTMODE
	return esdm_pr_concurrent_test();
#else
	return 77;
#endif
}
