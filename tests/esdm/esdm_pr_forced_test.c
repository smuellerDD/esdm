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
 * A reseed of a prediction resistance request that collects although the
 * entropy sources hold less than the security strength, and injects less: no
 * output follows from it - esdm_drng_get() with the PR DRNG. Two of the three
 * reseeds that do, see esdm_get_seed_buffers(); esdm_pr_partial_test.c has
 * the third, an entropy source that waits for a working read:
 *
 * - the reseed is forced, which for the PR DRNG follows a failed seed
 *   operation - esdm_drng_inject(). The seed operation of the request before
 *   fails through the test mode;
 * - the initial DRNG is not fully seeded. It serves no request then, so it
 *   has to lose that state during a request: the collection of the first
 *   chunk takes it, on the way through the auxiliary pool, and credits the
 *   pool for the collection of the second chunk.
 *
 * See pr_test.h for the set-up and for what is checked for every request.
 */

#include <errno.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "config.h"
#include "esdm.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_aux.h"
#include "esdm_es_mgr.h"
#include "helper.h"
#include "pr_test.h"
#include "test_pertubation.h"

#ifdef ESDM_TESTMODE

/*
 * Entropy of the reseed below the security strength, in bits: enough for a
 * chunk of the code before, also less the oversampling, and below what makes
 * the auxiliary pool start a seeding of the initial DRNG that is not fully
 * seeded - the least of that is 240 bits, of a build with the NTG.1 seeding
 * strategy and the Jitter RNG in its NTG.1 mode, see esdm_es_add_entropy().
 */
#define TEST_PARTIAL_BITS (TEST_PR_SEED_BITS - TEST_PR_OSR_BITS)

static int test_forced(bool nonblock)
{
	const ssize_t nothing = nonblock ? -EAGAIN : 0;
	struct test_pr_request req = { 0 };
	int ret;

	/*
	 * The seed operation fails: nothing is injected, no output, and the
	 * next reseed is forced.
	 */
	esdm_test_drng_fail_seeds(1);
	ret = test_pr_request_run("failed seed operation", test_pr_credit(0),
				  32, nonblock, &req);
	if (esdm_test_drng_seed_fails()) {
		printf("failed seed operation: no seed operation took place\n");
		ret = 1;
	}
	esdm_test_drng_fail_seeds(0);
	if (req.rc != nothing || req.collections != 1 || req.entropy[0] ||
	    req.seedings) {
		printf("failed seed operation: expected %zd from one collection of nothing and no seeding\n",
		       nothing);
		ret = 1;
	}

	/*
	 * The forced reseed collects what there is and once more, as an
	 * emergency reseeding does: one seeding of two injections.
	 */
	ret |= test_pr_request_run("forced reseed",
				   test_pr_credit(TEST_PARTIAL_BITS), 32,
				   nonblock, &req);
	if (req.rc != nothing || req.collections != 2 ||
	    req.entropy[0] != TEST_PARTIAL_BITS || req.entropy[1] ||
	    req.seedings != 1 || req.aux_left) {
		printf("forced reseed: expected %zd from one seeding of %u and 0 bits\n",
		       nothing, TEST_PARTIAL_BITS);
		ret = 1;
	}

	/* The seed operation worked: the next reseed is not forced */
	ret |= test_pr_request("reseed after the forced one",
			       test_pr_credit(TEST_PARTIAL_BITS), 32, nonblock,
			       &req);
	if (req.rc != nothing || req.collections != 1 || req.entropy[0] ||
	    req.aux_left != TEST_PARTIAL_BITS) {
		printf("reseed after the forced one: expected %zd, nothing collected and %u bits left (%u left)\n",
		       nothing, TEST_PARTIAL_BITS, req.aux_left);
		ret = 1;
	}

	return ret;
}

static void (*test_aux_get_ent)(struct entropy_es *eb_es,
				uint32_t requested_bits);
static atomic_bool test_unset_armed = false;

/*
 * The auxiliary pool delivers, then the initial DRNG leaves the fully seeded
 * state and the pool holds the entropy of the next collection.
 */
static void test_get_ent_unset(struct entropy_es *eb_es,
			       uint32_t requested_bits)
{
	test_aux_get_ent(eb_es, requested_bits);

	if (atomic_exchange(&test_unset_armed, false)) {
		esdm_unset_fully_seeded(esdm_drng_init_instance());
		test_pr_pool_set(test_pr_credit(TEST_PARTIAL_BITS));
	}
}

/* Leaves the ESDM not operational: the last test */
static int test_init_lost(bool nonblock)
{
	const uint32_t seed_bits = TEST_PR_SEED_BITS + test_pr_osr;
	struct esdm_es_cb *es = esdm_es[esdm_ext_es_aux];
	struct test_pr_request req = { 0 };
	int ret;

	test_aux_get_ent = es->get_ent;
	es->get_ent = test_get_ent_unset;
	atomic_store(&test_unset_armed, true);
	ret = test_pr_request("initial DRNG not fully seeded",
			      test_pr_credit(seed_bits), 64, nonblock, &req);
	es->get_ent = test_aux_get_ent;

	if (esdm_state_operational() || atomic_load(&test_unset_armed)) {
		printf("initial DRNG not fully seeded: the ESDM is operational\n");
		ret = 1;
	}
	/* The first chunk, and no second one from the collection below */
	if (req.rc != 32 || req.collections != 2 ||
	    req.entropy[0] != seed_bits ||
	    req.entropy[1] != TEST_PARTIAL_BITS || req.aux_left) {
		printf("initial DRNG not fully seeded: expected 32 bytes from collections of %u and %u bits\n",
		       seed_bits, TEST_PARTIAL_BITS);
		ret = 1;
	}

	return ret;
}

static int esdm_pr_forced_test(bool nonblock)
{
	int ret = test_pr_setup();

	if (!ret)
		ret = test_pr_mode_check();
	if (!ret) {
		ret = test_forced(false);
		ret |= test_forced(true);
		ret |= test_init_lost(nonblock);
	}

	esdm_test_drng_fail_seeds(0);
	ret = test_pr_result(ret);
	esdm_fini();
	return ret;
}
#endif

int main(int argc, char *argv[])
{
#ifdef ESDM_TESTMODE
	return esdm_pr_forced_test(argc > 1 && argv[1][0] == 'n');
#else
	(void)argc;
	(void)argv;

	return 77;
#endif
}
