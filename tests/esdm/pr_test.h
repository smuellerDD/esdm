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

#ifndef TEST_PR_H
#define TEST_PR_H

#include <errno.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_aux.h"
#include "esdm_es_mgr.h"
#include "esdm_logger.h"
#include "es_rates.h"
#include "helper.h"
#include "test_pertubation.h"

/*
 * The ESDM as the tests of the prediction resistance DRNG need it: one DRNG
 * instance, operational, the PR DRNG past its initial seeding, and from then
 * on no entropy but what the test credits to the auxiliary pool.
 *
 * Seeded from the entropy sources of the machine first: the initial seeding
 * is not what these tests are about, and an NTG.1 build needs two sources for
 * it. Then every source is declared to deliver no entropy. Without
 * esdm_init_monitor() no reseed worker and no ES monitor runs, and the only
 * DRNG is fully seeded, so nothing but a PR request collects from then on:
 * the auxiliary pool holds what the test set with test_pr_pool_set() until
 * the PR request draws it.
 */

/*
 * Set the entropy of the auxiliary pool to @credit bits. The level is given
 * to data the pool holds without credit, and an extraction takes these data
 * along: so data without entropy are inserted first.
 */
static inline void test_pr_pool_set(uint32_t credit)
{
	static const uint8_t data[] = "data without entropy";

	if (esdm_pool_insert_aux(data, sizeof(data), 0))
		printf("no data inserted into the auxiliary pool\n");
	esdm_pool_set_entropy(credit);
}

/* Seconds the entropy sources of the machine are given for the seeding */
#define TEST_PR_SEED_WAIT_SECONDS 30

static inline void test_pr_sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000,
			       .tv_nsec = (ms % 1000) * 1000000 };

	nanosleep(&ts, NULL);
}

static inline void test_pr_stats_cb(const struct esdm_drng_stats *stats,
				    void *priv)
{
	*(struct esdm_drng_stats *)priv = *stats;
}

/* The state of the PR DRNG, read without its lock */
static inline struct esdm_drng_stats test_pr_stats(void)
{
	struct esdm_drng_stats stats = { 0 };

	esdm_drng_stats_pr(test_pr_stats_cb, &stats);
	return stats;
}

/* 0, 77 where the machine does not seed the ESDM, 1 on a failure */
/*
 * A source whose read failed waits for a working read, and every seeding
 * collects for its sake, whatever the entropy available
 * (esdm_get_seed_buffers()). The tests rely on a seeding that collects nothing
 * below the security strength: they cannot run on a machine with such a
 * source - an Arm CPU whose RNDRRS does not deliver at times, for example.
 */
static inline bool test_pr_source_fails(void)
{
	uint32_t es;

	for_each_esdm_es (es) {
		if (esdm_es[es]->read_failed && esdm_es[es]->read_failed()) {
			printf("the entropy source %s fails its reads, every seeding collects: skipping\n",
			       esdm_es[es]->name);
			return true;
		}
	}
	return false;
}

/*
 * The result of a test, to be called before esdm_fini(): a source that began
 * to fail its reads during the test explains a failure, see above. Not for a
 * test that makes a source fail on purpose.
 */
static inline int test_pr_result(int ret)
{
	return (ret && ret != 77 && test_pr_source_fails()) ? 77 : ret;
}

static inline int test_pr_setup(void)
{
	static const uint8_t data[64] = { 1 };
	uint8_t buf[32];
	unsigned int i;
	int ret;

	esdm_logger_set_verbosity(LOGGER_WARN);
	esdm_config_max_nodes_set(1);

	ret = esdm_init();
	if (ret) {
		printf("esdm_init() failed: %d\n", ret);
		return 1;
	}
	if (esdm_drng_mgr_reseed_worker_running()) {
		printf("a reseed worker runs without esdm_init_monitor()\n");
		return 1;
	}

	for (i = 0; i < TEST_PR_SEED_WAIT_SECONDS * 10; i++) {
		if (esdm_get_random_bytes_full_noblock(buf, sizeof(buf)) > 0 &&
		    esdm_get_random_bytes_pr_noblock(buf, sizeof(buf)) > 0 &&
		    test_pr_stats().initiated)
			break;
		test_pr_sleep_ms(100);
	}
	if (!esdm_state_operational() || !test_pr_stats().initiated) {
		printf("the entropy sources did not seed the ESDM and its PR DRNG, skipping\n");
		return 77;
	}

	esdm_test_es_rates_zero();

	if (test_pr_source_fails())
		return 77;

	/* A pool that never received data is credited with nothing */
	if (esdm_pool_insert_aux(data, sizeof(data), 0)) {
		printf("no data inserted into the auxiliary pool\n");
		return 1;
	}
	esdm_pool_set_entropy(0);

	return 0;
}

/*
 * A PR request and the reseeds made for it.
 *
 * The auxiliary pool is the only source of entropy: credited with n bits, it
 * delivers them to the next collection, less its own oversampling, and never
 * more than the collection asked for. Its oversampling is taken once, by its
 * input hash; its XDRBG then generates the output in chunks of at most its
 * security strength of 256 bits: a collection of 320 bits is two chunks. The
 * entropy of every collection is recorded by the test mode in seed_entropy[].
 */

/* The seed size of a PR reseed and the oversampling added to it, in bits */
#define TEST_PR_SEED_BITS 256
#define TEST_PR_OSR_BITS 64

/* Collections that common/test_pertubation.c records */
#define TEST_PR_COLLECTIONS_MAX 7

#define TEST_PR_BUF_BYTES 64
#define TEST_PR_FILL 0x5a

struct test_pr_request {
	ssize_t rc;
	unsigned int collections;
	uint32_t entropy[TEST_PR_COLLECTIONS_MAX];
	/* Seedings of the PR DRNG that injected, each of one or more of them */
	long long seedings;
	/* What esdm_get_aux_ent() reports after the request */
	uint32_t aux_left;
};

/* Oversampling of the PR DRNG and of the auxiliary pool, in bits */
static uint32_t test_pr_osr, test_pr_aux_osr;

/*
 * The oversampling in effect, after test_pr_setup(): the one of the build,
 * which esdm_init() turns on where it is compiled in.
 */
static inline int test_pr_mode_check(void)
{
	uint32_t aux;

	test_pr_osr = esdm_compress_osr();
	if (test_pr_osr != ESDM_OVERSAMPLE_ES_BITS ||
	    (test_pr_osr && test_pr_osr != TEST_PR_OSR_BITS) ||
	    esdm_security_strength() != TEST_PR_SEED_BITS) {
		printf("security strength %u bits, oversampling %u bits, built with %u bits\n",
		       esdm_security_strength(), test_pr_osr,
		       (uint32_t)ESDM_OVERSAMPLE_ES_BITS);
		return 1;
	}
	printf("a PR reseed asks for %u bits, %u bits of them oversampling\n",
	       TEST_PR_SEED_BITS + test_pr_osr, test_pr_osr);

	/* The pool takes its own oversampling off what it holds, or does not */
	test_pr_pool_set(TEST_PR_SEED_BITS);
	aux = esdm_get_aux_ent();
	test_pr_aux_osr = TEST_PR_SEED_BITS - aux;
	if (aux > TEST_PR_SEED_BITS ||
	    (test_pr_aux_osr && test_pr_aux_osr != test_pr_osr)) {
		printf("auxiliary pool reports %u of %u bits credited\n", aux,
		       TEST_PR_SEED_BITS);
		return 1;
	}

	return 0;
}

/*
 * Credit with which the auxiliary pool reports @avail bits: the bits and the
 * oversampling of the pool, which its input hash takes once from what it is
 * credited with. A collection of @avail bits takes @avail bits from the pool.
 */
static inline uint32_t test_pr_credit(uint32_t avail)
{
	return avail + test_pr_aux_osr;
}

/* What the auxiliary pool reports with @credit bits: the reverse */
static inline uint32_t test_pr_avail(uint32_t credit)
{
	return credit - min_uint32(credit, test_pr_aux_osr);
}

/*
 * Bytes a reseed that injected @entropy bits allows: none below the security
 * strength, else the entropy less the oversampling, in whole bytes and capped
 * at the security strength.
 */
static inline size_t test_pr_chunk_bytes(uint32_t entropy)
{
	if (entropy < esdm_security_strength())
		return 0;

	return min_uint32(esdm_reduce_by_osr(entropy),
			  esdm_security_strength()) >>
	       3;
}

/*
 * One PR request for @len bytes with @credit bits in the auxiliary pool: the
 * collections made for it and the seedings of the PR DRNG they went into are
 * recorded in @req. Checked for every request: the buffer is written up to
 * the bytes returned and no further.
 */
static inline int test_pr_request_run(const char *name, uint32_t credit,
				      size_t len, bool nonblock,
				      struct test_pr_request *req)
{
	uint8_t buf[TEST_PR_BUF_BYTES], fill[TEST_PR_BUF_BYTES];
	long long seedings = test_pr_stats().seed_generation;
	size_t written;
	unsigned int i;
	int count, ret = 0;

	memset(buf, TEST_PR_FILL, sizeof(buf));
	memset(fill, TEST_PR_FILL, sizeof(fill));
	test_pr_pool_set(credit);
	atomic_store(&seed_entropy_ptr, -1);

	req->rc = nonblock ? esdm_get_random_bytes_pr_noblock(buf, len) :
			     esdm_get_random_bytes_pr(buf, len);

	count = atomic_load(&seed_entropy_ptr) + 1;
	req->seedings = test_pr_stats().seed_generation - seedings;
	req->aux_left = esdm_get_aux_ent();
	if (count < 1 || count > TEST_PR_COLLECTIONS_MAX) {
		printf("%s: %d collections\n", name, count);
		return 1;
	}
	req->collections = (unsigned int)count;

	printf("%s (%s): %u bits credited, %zu bytes requested: %zd, entropy collected:",
	       name, nonblock ? "non-blocking" : "blocking", credit, len,
	       req->rc);
	for (i = 0; i < req->collections; i++) {
		req->entropy[i] = seed_entropy[i];
		printf(" %u", req->entropy[i]);
	}
	printf(" bits\n");

	written = (req->rc > 0) ? (size_t)req->rc : 0;
	if (written > sizeof(buf) ||
	    memcmp(buf + written, fill, sizeof(buf) - written)) {
		printf("%s: buffer written past the %zu bytes returned\n", name,
		       written);
		ret = 1;
	}
	/* Random data equal to the fill pattern: 2^-128 from 16 bytes on */
	if (written >= 16 && !memcmp(buf, fill, written)) {
		printf("%s: no data in the %zu bytes returned\n", name,
		       written);
		ret = 1;
	}

	return ret;
}

/*
 * test_pr_request_run() for a request whose reseeds are not forced: one
 * seeding per collection, and the output is the sum of what the collections
 * allow, see test_pr_chunk_bytes().
 */
static inline int test_pr_request(const char *name, uint32_t credit, size_t len,
				  bool nonblock, struct test_pr_request *req)
{
	size_t allowed = 0;
	unsigned int i;
	ssize_t want;
	int ret = test_pr_request_run(name, credit, len, nonblock, req);

	if (ret)
		return ret;

	for (i = 0; i < req->collections; i++)
		allowed += test_pr_chunk_bytes(req->entropy[i]);

	if (req->seedings != (long long)req->collections) {
		printf("%s: %lld seedings of the PR DRNG for %u collections\n",
		       name, req->seedings, req->collections);
		ret = 1;
	}

	allowed = min_size(allowed, len);
	want = allowed ? (ssize_t)allowed : (nonblock ? -EAGAIN : 0);
	if (req->rc != want) {
		printf("%s: %zd returned, the collected entropy allows %zd\n",
		       name, req->rc, want);
		ret = 1;
	}

	return ret;
}

#endif /* TEST_PR_H */
