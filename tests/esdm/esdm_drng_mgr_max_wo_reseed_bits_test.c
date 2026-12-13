/*
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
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

#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_config_internal.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_mgr.h"
#include "esdm_logger.h"
#include "esdm_node.h"
#include "es_rates.h"
#include "ret_checkers.h"

#ifdef ESDM_TESTMODE
/* Bits a DRNG may produce without a full reseed once the test lowered it */
#define TEST_MAX_BITS 256

/*
 * At exactly 2^32 bytes, narrowing the remaining size before limiting
 * the chunk makes a request of zero bytes. Only the initial DRNG serves
 * this test, so its budget limits the pages touched to the first one.
 */
static int test_large_read(void)
{
	const size_t len = (size_t)UINT32_MAX + 1;
	uint8_t *buf;
	ssize_t rc;

	if (ESDM_DRNG_RESEED_THRESH_BITS < TEST_MAX_BITS)
		return 77;

	buf = mmap(NULL, len, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (buf == MAP_FAILED)
		return 77;

	esdm_config_es_cpu_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_config_es_jent_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	if (esdm_init()) {
		munmap(buf, len);
		return 1;
	}

	esdm_config_drng_max_wo_reseed_bits_set(TEST_MAX_BITS);
	esdm_test_es_rates_zero();
	rc = esdm_get_random_bytes_full_noblock(buf, len);
	esdm_fini();
	munmap(buf, len);
	if (rc != TEST_MAX_BITS / 8) {
		printf("4 GiB read returned %zd bytes, expected %u\n", rc,
		       TEST_MAX_BITS / 8);
		return 1;
	}
	return 0;
}

static int esdm_drng_mgr_max_wo_reseed_bits_test(bool multi)
{
	uint8_t buf[256];
	unsigned int i;
	ssize_t rc;
	int ret;

	esdm_logger_set_verbosity(LOGGER_DEBUG);

	esdm_config_es_cpu_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_config_es_jent_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	CKINT(esdm_init());

	esdm_get_random_bytes(buf, sizeof(buf));

	/* Wait for fully seeded */
	sleep(1);

	if (!esdm_state_fully_seeded()) {
		printf("ESDM is not fully seeded!\n");
		goto err;
	}

	for (i = 0; i < 10; i++) {
		if (esdm_get_random_bytes(buf, sizeof(buf)) != sizeof(buf)) {
			printf("cannot obtain random data\n");
			goto err;
		}
	}

	esdm_drng_force_reseed();
	esdm_config_drng_max_wo_reseed_bits_set(TEST_MAX_BITS);

	esdm_test_es_rates_zero();

	if (!esdm_state_operational()) {
		printf("failed to remain in operational mode\n");
		goto err;
	}

	/*
	 * No DRNG reseeds with entropy, and the limit is checked before every
	 * chunk. With one DRNG, the initial one is spent already. With more,
	 * the node DRNG of this CPU is spent and the initial one, unused since
	 * its last full seed, serves at most its own maximum: short of the
	 * request either way.
	 */
	esdm_drng_force_reseed();
	rc = esdm_get_random_bytes(buf, sizeof(buf));
	if (rc > (multi ? (ssize_t)(TEST_MAX_BITS / 8) : 0)) {
		printf("%zd bytes generated past the maximum of %u bits\n", rc,
		       TEST_MAX_BITS);
		goto err;
	}

	/* Which takes the ESDM out of operation with the initial DRNG */
	if (esdm_state_operational()) {
		printf("failed to enter non-operational mode\n");
		goto err;
	}

out:
	esdm_fini();
	return ret;
err:
	ret = 1;
	goto out;
}

/*
 * A request starting below the maximum of bits without a full reseed is served
 * whole, crossing it (SP800-90C 5.2.3, AIS 20/31 DRG.4.10), and the DRNG serves
 * nothing more before a reseed. A node DRNG: the initial one keeps within the
 * maximum, see esdm_drng_get().
 */
static int esdm_drng_mgr_max_wo_reseed_bits_crossing(void)
{
	uint8_t buf[256];
	struct esdm_drng *drng;
	unsigned int i;
	uint64_t used;
	bool seeded;
	ssize_t rc;
	int ret;

	esdm_logger_set_verbosity(LOGGER_DEBUG);
	esdm_config_es_cpu_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_config_es_jent_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	CKINT(esdm_init());

	/* Until the node DRNG of this CPU serves */
	for (i = 0; i < 100; i++) {
		esdm_get_random_bytes(buf, sizeof(buf));
		drng = esdm_drng_node_instance();
		seeded = drng != esdm_drng_init_instance() &&
			 atomic_load(&drng->fully_seeded);
		esdm_drng_put_instances();
		if (seeded)
			break;
		usleep(100000);
	}
	if (!seeded) {
		printf("the node DRNG did not become fully seeded\n");
		goto err;
	}

	/*
	 * 64 bytes left below a maximum of 2^31 bits, no entropy for a reseed:
	 * the request takes the counter past what 31 bits hold
	 */
	drng = esdm_drng_node_instance();
	atomic_store(&drng->request_bits_since_fully_seeded,
		     (1ULL << 31) - 64 * 8);
	used = atomic_load(&drng->request_bits_since_fully_seeded);
	esdm_config_drng_max_wo_reseed_bits_set((uint32_t)used + 64 * 8);
	esdm_test_es_rates_zero();

	rc = esdm_get_random_bytes(buf, sizeof(buf));
	if (rc != (ssize_t)sizeof(buf)) {
		printf("a request crossing the maximum got %zd of %zu bytes\n",
		       rc, sizeof(buf));
		goto err_put;
	}
	if (atomic_load(&drng->request_bits_since_fully_seeded) !=
	    used + sizeof(buf) * 8) {
		printf("the node DRNG did not count all bits of the request\n");
		goto err_put;
	}

	/* Spent, it serves the next request no more: another instance does */
	used = atomic_load(&drng->request_bits_since_fully_seeded);
	esdm_get_random_bytes(buf, sizeof(buf));
	if (atomic_load(&drng->request_bits_since_fully_seeded) > used) {
		printf("the node DRNG serves past the maximum before a reseed\n");
		goto err_put;
	}
	esdm_drng_put_instances();

out:
	esdm_fini();
	return ret;

err_put:
	esdm_drng_put_instances();
err:
	ret = 1;
	goto out;
}
#endif

int main(int argc, char *argv[])
{
#ifdef ESDM_TESTMODE
	cpu_set_t set;
	unsigned long drng_instances;
	int ret;

	if (argc == 2 && !strcmp(argv[1], "large")) {
		esdm_config_max_nodes_set(1);
		return test_large_read();
	}

	if (argc != 2 && !(argc == 3 && !strcmp(argv[2], "crossing"))) {
		printf("Provide number of DRNG instances to be created [crossing]\n");
		return 1;
	}

	drng_instances = strtoul(argv[1], NULL, 10);
	if (drng_instances == ULONG_MAX)
		return errno;
	if (drng_instances > UINT32_MAX)
		return 1;

	/*
	 * Test idea: set the maximum of bits without a full reseed below what
	 * the DRNGs produced and starve the entropy sources. Request more than
	 * that maximum: no DRNG may generate past it, and the ESDM goes
	 * non-operational.
	 */
	esdm_config_max_nodes_set((uint32_t)drng_instances);
	if (drng_instances > 1) {
		CPU_ZERO(&set);
		CPU_SET(1, &set);
		if (sched_setaffinity(getpid(), sizeof(cpu_set_t), &set) ==
		    -1) {
			printf("Cannot pin process to CPU 1\n");
			return 1;
		}
		if (sched_getcpu() < 1) {
			printf("Cannot pin process to CPU 1\n");
			return 1;
		}
	}
	if (argc == 3)
		ret = drng_instances > 1 ?
			      esdm_drng_mgr_max_wo_reseed_bits_crossing() :
			      77;
	else
		ret = esdm_drng_mgr_max_wo_reseed_bits_test(
			drng_instances > 1 ? true : false);

	return ret;
#else
	(void)argc;
	(void)argv;
	return 77;
#endif
}
