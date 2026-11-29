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
 * The reseed of a prediction resistance request, esdm_drng_get() with the PR
 * DRNG and esdm_get_seed_buffers():
 *
 * - every chunk of output is preceded by one seeding of the PR DRNG,
 * - the seeding collects from the entropy sources only if they hold the
 *   security strength, 256 bits; with less they are left as they are, nothing
 *   is credited and the request ends - with what it has, or with -EAGAIN from
 *   esdm_get_random_bytes_pr_noblock() that has nothing,
 * - the collection asks for the security strength plus the oversampling where
 *   that applies: 256 or 320 bits,
 * - a chunk holds at most the entropy the collection delivered, less the
 *   oversampling, in whole bytes and capped at the security strength. With
 *   oversampling, a collection of 256 to 319 bits yields 24 to 31 bytes.
 *
 * See pr_test.h for the set-up and for what is checked for every request.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "config.h"
#include "esdm.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_aux.h"
#include "helper.h"
#include "pr_test.h"

#ifdef ESDM_TESTMODE

static int test_mode(bool nonblock)
{
	/* Entropy the auxiliary pool reports before the request, in bits */
	static const uint32_t avail[] = {
		/* The security strength and above: collected */
		TEST_PR_SEED_BITS,
		TEST_PR_SEED_BITS + 8,
		TEST_PR_SEED_BITS + 44,
		TEST_PR_SEED_BITS + TEST_PR_OSR_BITS - 1,
		TEST_PR_SEED_BITS + TEST_PR_OSR_BITS,
		/* Below: left where it is */
		TEST_PR_SEED_BITS - 1,
		TEST_PR_SEED_BITS / 2,
		0,
	};
	const uint32_t seed_bits = TEST_PR_SEED_BITS + test_pr_osr;
	const uint32_t pool_bits = esdm_get_digestsize();
	const ssize_t nothing = nonblock ? -EAGAIN : 0;
	struct test_pr_request req = { 0 };
	uint32_t left, second, ent;
	char name[32];
	ssize_t want;
	unsigned int i;
	int ret;

	/*
	 * A pool holding more than a reseed asks for delivers what was asked
	 * for and keeps the rest: the size of the request for entropy.
	 */
	ret = test_pr_request("full pool", pool_bits, 32, nonblock, &req);
	left = pool_bits - min_uint32(pool_bits, seed_bits + test_pr_aux_osr);
	left -= min_uint32(left, test_pr_aux_osr);
	if (req.rc != 32 || req.collections != 1 ||
	    req.entropy[0] != seed_bits || req.aux_left != left) {
		printf("full pool: expected 32 bytes from one collection of %u bits, leaving %u bits (%u left)\n",
		       seed_bits, left, req.aux_left);
		ret = 1;
	}

	for (i = 0; i < ARRAY_SIZE(avail); i++) {
		snprintf(name, sizeof(name), "%u bits available", avail[i]);
		ret |= test_pr_request(name, test_pr_credit(avail[i]), 32,
				       nonblock, &req);

		if (avail[i] < TEST_PR_SEED_BITS) {
			/* One seeding that collected nothing */
			if (req.rc != nothing || req.collections != 1 ||
			    req.entropy[0] || req.aux_left != avail[i]) {
				printf("%s: expected %zd, nothing collected and %u bits left (%u left)\n",
				       name, nothing, avail[i], req.aux_left);
				ret = 1;
			}
			continue;
		}

		/*
		 * A chunk below the request is followed by a second seeding,
		 * which finds less than the security strength.
		 */
		ent = min_uint32(avail[i], seed_bits);
		want = (ssize_t)(min_uint32(ent - test_pr_osr,
					    TEST_PR_SEED_BITS) >>
				 3);
		if (req.rc != want || req.entropy[0] != ent ||
		    req.collections != (want < 32 ? 2 : 1) ||
		    (want < 32 && req.entropy[1]) ||
		    req.aux_left != avail[i] - ent) {
			printf("%s: expected %zd bytes from a collection of %u bits, leaving %u bits (%u left)\n",
			       name, want, ent, avail[i] - ent, req.aux_left);
			ret = 1;
		}
	}

	/*
	 * More than the security strength takes a second reseed, which gets
	 * what the first one left in the pool if that is the security
	 * strength.
	 */
	ret |= test_pr_request("two chunks", pool_bits, 48, nonblock, &req);
	second = (left < TEST_PR_SEED_BITS) ? 0 : min_uint32(left, seed_bits);
	want = 32 + (ssize_t)min_uint32(16, esdm_reduce_by_osr(second) >> 3);
	if (req.rc != want || req.collections != 2 ||
	    req.entropy[0] != seed_bits || req.entropy[1] != second) {
		printf("two chunks: expected %zd bytes from collections of %u and %u bits\n",
		       want, seed_bits, second);
		ret = 1;
	}

	return ret;
}

static int esdm_pr_reseed_test(void)
{
	int ret = test_pr_setup();

	if (!ret)
		ret = test_pr_mode_check();
	if (!ret) {
		ret = test_mode(false);
		ret |= test_mode(true);
	}

	esdm_fini();
	return ret;
}
#endif

int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;

#ifdef ESDM_TESTMODE
	return esdm_pr_reseed_test();
#else
	return 77;
#endif
}
