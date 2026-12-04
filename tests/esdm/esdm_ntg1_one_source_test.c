/*
 * Test of the seeding under the AIS 20/31 NTG.1 seeding strategy with one
 * entropy source that delivers
 *
 * Copyright (C) 2026, Stephan Mueller <smueller@chronox.de>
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
 * One entropy source other than the Jitter RNG delivers with every collection,
 * and no other source delivers anything. Under the NTG.1 seeding strategy this
 * fully seeds no DRNG, with or without the NTG.1 mode of the Jitter RNG
 * (es_jent_ntg1): the seeding has to return and leave the ESDM not fully
 * seeded. With the Jitter RNG credited in addition, at half of what a full
 * seed takes of it, the seeding has to add up collections and reach the fully
 * seeded level.
 */

#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_jent.h"
#include "esdm_logger.h"
#include "es_rates.h"
#include "helper.h"
#include "test_pertubation.h"

#if defined(ESDM_TESTMODE) && defined(ESDM_AIS2031_NTG1_SEEDING_STRATEGY) &&   \
	defined(ESDM_ES_JENT)

/* Seconds a seeding may take; one that does not return spins for good */
#define OS_SECONDS 30

/* Entropy of the Jitter RNG per collection: two collections for 240 bits */
#define OS_JENT_RATE 128

static void os_cpu(void)
{
	esdm_config_es_cpu_entropy_rate_set(256);
}

static void os_krng(void)
{
	esdm_config_es_krng_entropy_rate_set(256);
}

/* The sources tried as the one that delivers: any present one serves */
static const struct os_source {
	const char *name;
	void (*credit)(void);
} os_sources[] = {
	{ "CPU RNG", os_cpu },
	{ "kernel RNG", os_krng },
};

static void os_alarm(int sig)
{
	static const char msg[] = "FAIL: the seeding did not return\n";

	(void)sig;
	if (write(STDOUT_FILENO, msg, sizeof(msg) - 1) < 0)
		_exit(2);
	_exit(1);
}

/*
 * Return 0 when the seeding behaved, 1 when it did not, and 77 when the source
 * delivers nothing on this machine, so that nothing was tested.
 */
static int os_test(const struct os_source *source)
{
	int ret = 0;

	esdm_test_es_rates_zero();
	source->credit();
	atomic_store(&seed_entropy_ptr, -1);

	/* Seeds every DRNG - esdm_force_fully_seeded_all_drbgs() */
	alarm(OS_SECONDS);
	if (esdm_init()) {
		printf("FAIL: esdm_init failed\n");
		return 1;
	}
	alarm(0);

	if (atomic_load(&seed_entropy_ptr) < 0 || !seed_entropy[0]) {
		printf("%s: delivers no entropy here\n", source->name);
		ret = 77;
		goto out;
	}
	printf("%s: %u bits with the first collection\n", source->name,
	       seed_entropy[0]);

	if (esdm_state_fully_seeded() || esdm_state_operational()) {
		printf("FAIL: one source other than the Jitter RNG fully seeded the ESDM\n");
		ret = 1;
		goto out;
	}

	/* The next attempt returns as well */
	alarm(OS_SECONDS);
	esdm_force_fully_seeded_all_drbgs();
	alarm(0);
	if (esdm_state_fully_seeded()) {
		printf("FAIL: the second attempt fully seeded the ESDM\n");
		ret = 1;
		goto out;
	}

	/*
	 * Now the fully seeded level is in reach: of the Jitter RNG alone in
	 * its NTG.1 mode, of the two sources otherwise - with the second
	 * collection in either case.
	 */
	atomic_store(&seed_entropy_ptr, -1);
	alarm(OS_SECONDS);
	esdm_config_es_jent_entropy_rate_set(OS_JENT_RATE);
	esdm_force_fully_seeded_all_drbgs();
	alarm(0);
	printf("with the Jitter RNG: %u and %u bits with the first two collections\n",
	       seed_entropy[0], seed_entropy[1]);
	if (!esdm_state_fully_seeded()) {
		printf("FAIL: %s and the Jitter RNG at %u bits (NTG.1 mode: %s) did not fully seed the ESDM\n",
		       source->name, OS_JENT_RATE,
		       esdm_jent_ntg1() ? "yes" : "no");
		ret = 1;
	}

out:
	esdm_fini();
	return ret;
}

int main(void)
{
	struct sigaction sa = { .sa_handler = os_alarm };
	unsigned int i;
	int ret = 77;

	esdm_logger_set_verbosity(LOGGER_NONE);
	sigaction(SIGALRM, &sa, NULL);

	for (i = 0; i < ARRAY_SIZE(os_sources) && ret == 77; i++)
		ret = os_test(&os_sources[i]);

	if (!ret)
		printf("PASS: the seeding returned, and reached the fully seeded level with the Jitter RNG\n");
	return ret;
}

#else

int main(void)
{
	printf("Test mode, NTG.1 seeding strategy or Jitter RNG not compiled in\n");

	return 77;
}

#endif
