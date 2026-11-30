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
 * A reseed of a prediction resistance request that delivers less than the
 * security strength: no output follows from it - esdm_drng_get() with the PR
 * DRNG. A reseed has to bring at least the security strength (SP800-90A 8.6.3,
 * SP800-90C 5.3 requirement 8 and 6.3 requirement 6).
 *
 * A seeding does not collect while the entropy sources hold less than the
 * security strength, see esdm_pr_reseed_test.c, unless one of them waits for
 * a working read: esdm_get_seed_buffers() collects then, whatever there is.
 * That is the state of this test: every read of the CPU RNG fails, through
 * the test mode, after it delivered once. The CPU entropy source is credited
 * with nothing, and each collection delivers what the auxiliary pool holds.
 * Below the security strength it is injected and the request ends without a
 * chunk; from there on the chunk holds that entropy, less the oversampling,
 * in whole bytes.
 *
 * See pr_test.h for the set-up and for what is checked for every request, and
 * esdm_pr_forced_test.c for the other reseeds that collect less.
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "esdm.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_aux.h"
#include "esdm_es_mgr.h"
#include "helper.h"
#include "pr_test.h"
#include "test_pertubation.h"

#ifdef ESDM_TESTMODE

static int test_mode(bool nonblock)
{
	/* Entropy of the collection, in bits */
	static const uint32_t partial[] = {
		/* The security strength: a chunk */
		TEST_PR_SEED_BITS,
		/* Below: injected, no chunk */
		TEST_PR_SEED_BITS - 1,
		TEST_PR_SEED_BITS - 8,
		TEST_PR_SEED_BITS - TEST_PR_OSR_BITS,
		TEST_PR_SEED_BITS / 2,
		100,
		8,
		7,
		0,
	};
	struct test_pr_request req = { 0 };
	char name[32];
	uint32_t ent;
	ssize_t bytes, want;
	unsigned int i, collections;
	int ret = 0;

	for (i = 0; i < ARRAY_SIZE(partial); i++) {
		ent = partial[i];
		snprintf(name, sizeof(name), "%u bits available", ent);
		ret |= test_pr_request(name, test_pr_credit(ent), 32, nonblock,
				       &req);

		bytes = (ent < TEST_PR_SEED_BITS) ?
				0 :
				(ssize_t)((ent - test_pr_osr) >> 3);
		want = (!bytes && nonblock) ? -EAGAIN : bytes;
		/* A chunk below the request: a collection that finds nothing */
		collections = (bytes && bytes < 32) ? 2 : 1;
		if (req.rc != want || req.collections != collections ||
		    req.entropy[0] != ent ||
		    (req.collections > 1 && req.entropy[1]) || req.aux_left) {
			printf("%s: expected %zd from %u collections, the first of %u bits\n",
			       name, want, collections, ent);
			ret = 1;
		}
	}

	return ret;
}

/* 0, or 77 without a CPU RNG that delivers */
static int test_cpu_fail(void)
{
	const struct esdm_es_cb *es = esdm_es[esdm_ext_es_cpu];
	struct entropy_es eb_es;

	esdm_test_cpu_fail_reads(UINT_MAX);
	memset(&eb_es, 0, sizeof(eb_es));
	es->get_ent(&eb_es, TEST_PR_SEED_BITS);
	if (!es->read_failed || !es->read_failed()) {
		printf("no CPU RNG that delivered and can fail, skipping\n");
		return 77;
	}

	return 0;
}

static int esdm_pr_partial_test(void)
{
	int ret = test_pr_setup();

	if (!ret)
		ret = test_pr_mode_check();
	if (!ret)
		ret = test_cpu_fail();
	if (!ret) {
		ret = test_mode(false);
		ret |= test_mode(true);
	}

	esdm_test_cpu_fail_reads(0);
	esdm_fini();
	return ret;
}
#endif

int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;

#ifdef ESDM_TESTMODE
	return esdm_pr_partial_test();
#else
	return 77;
#endif
}
