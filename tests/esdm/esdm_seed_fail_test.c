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
 * A seed operation of the DRNG that fails - the drng_seed callback of its
 * implementation - ends the seeding: esdm_drng_seed_es() makes no further
 * collection for it. The emergency reseeding of a DRNG that is not fully
 * seeded otherwise goes on while the entropy sources deliver, each collection
 * taken from them and lost in the failing seed operation. The DRNG stays not
 * fully seeded, and the next seeding tries again.
 *
 * Every seed operation fails through the test mode, and the entropy sources
 * of the machine deliver as they do: a seeding that does not return runs into
 * the alarm.
 */

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_drng_mgr.h"
#include "esdm_logger.h"
#include "helper.h"
#include "test_pertubation.h"

#ifdef ESDM_TESTMODE

/* Seconds a seeding may take; one that does not return spins for good */
#define SF_SECONDS 30

static void sf_alarm(int sig)
{
	static const char msg[] = "FAIL: the seeding did not return\n";

	(void)sig;
	if (write(STDOUT_FILENO, msg, sizeof(msg) - 1) < 0)
		_exit(2);
	_exit(1);
}

/* 0, 1 on a failure, 77 where the entropy sources deliver nothing */
static int sf_test(void)
{
	int collections, ret = 0;
	uint8_t buf[32];
	ssize_t rc;

	esdm_config_max_nodes_set(1);
	esdm_test_drng_fail_seeds(UINT_MAX);

	/* Seeds every DRNG - esdm_force_fully_seeded_all_drbgs() */
	alarm(SF_SECONDS);
	if (esdm_init()) {
		printf("FAIL: esdm_init failed\n");
		return 1;
	}
	alarm(0);

	if (esdm_state_fully_seeded() || esdm_state_operational()) {
		printf("FAIL: the ESDM is seeded by seed operations that failed\n");
		ret = 1;
		goto out;
	}

	/* The next seeding: one collection, one failed seed operation */
	atomic_store(&seed_entropy_ptr, -1);
	alarm(SF_SECONDS);
	esdm_force_fully_seeded();
	alarm(0);
	collections = atomic_load(&seed_entropy_ptr) + 1;
	if (collections < 1 || !seed_entropy[0]) {
		printf("the entropy sources deliver no entropy here\n");
		ret = 77;
		goto out;
	}
	printf("failing seed operation: %d collection(s), %u bits with the first\n",
	       collections, seed_entropy[0]);
	if (collections != 1) {
		printf("FAIL: the seeding collected again after the failed seed operation\n");
		ret = 1;
	}
	if (esdm_state_fully_seeded() || esdm_state_operational()) {
		printf("FAIL: the ESDM is seeded by a seed operation that failed\n");
		ret = 1;
	}

	/* The seed operation works again: the next seeding takes */
	esdm_test_drng_fail_seeds(0);
	alarm(SF_SECONDS);
	esdm_force_fully_seeded();
	alarm(0);
	if (!esdm_state_operational()) {
		printf("the entropy sources do not seed the ESDM here\n");
		if (!ret)
			ret = 77;
		goto out;
	}

	/*
	 * A reseed interval of zero seconds promises a reseed before every
	 * request: one whose seed operation fails gets no output of the old
	 * seed, the next one is served.
	 */
	esdm_set_reseed_max_time(0);
	esdm_test_drng_fail_seeds(1);
	rc = esdm_get_random_bytes_full(buf, sizeof(buf));
	if (rc != -EFAULT) {
		printf("FAIL: interval 0, failed seed operation: %zd, expected %d\n",
		       rc, -EFAULT);
		ret = 1;
	}
	rc = esdm_get_random_bytes_full(buf, sizeof(buf));
	if (rc != (ssize_t)sizeof(buf)) {
		printf("FAIL: interval 0, request after the failure: %zd\n",
		       rc);
		ret = 1;
	}

out:
	esdm_test_drng_fail_seeds(0);
	esdm_fini();
	return ret;
}

int main(void)
{
	struct sigaction sa = { .sa_handler = sf_alarm };
	int ret;

	esdm_logger_set_verbosity(LOGGER_NONE);
	sigaction(SIGALRM, &sa, NULL);

	ret = sf_test();
	if (!ret)
		printf("PASS: the seeding returned after the failed seed operation\n");
	return ret;
}

#else

int main(void)
{
	printf("Test mode not compiled in\n");

	return 77;
}

#endif
