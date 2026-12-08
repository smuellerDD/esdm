/*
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
 * Structural / graceful-absence test for the Linux /dev/hwrng entropy source.
 *
 * Unlike the CPU and Jitter RNG tests, this hardware-backed source may simply
 * not be present on the test machine (no /dev/hwrng). The test therefore does
 * NOT require entropy to be delivered; it verifies that the ES callback vector
 * is well-formed and that every callback is safe to invoke and internally
 * consistent whether the device is present or absent. That still catches NULL
 * derefs, crashes, malformed state strings and max/curr_entropy divergence.
 */

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "esdm_config.h"
#include "esdm_definitions.h"
#include "esdm_es_aux.h"
#include "esdm_es_hwrand.h"
#include "esdm_es_mgr.h"
#include "helper.h"
#include "../es_state_check.h"

#define ES_IDX esdm_ext_es_hwrand
#define ES_NAME "hwrand"

static int es_hwrand_name(void)
{
	const char *name = esdm_es[ES_IDX]->name;

	if (!name) {
		printf("ES %s - fail: name not set!\n", ES_NAME);
		return 1;
	}
	printf("ES %s - pass: name: %s\n", ES_NAME, name);
	return 0;
}

static int es_hwrand_state(void)
{
	struct json_object *state = es_state_get(esdm_es[ES_IDX]);
	int ret = 0;

	if (!es_state_member(state, "available_entropy", json_type_int)) {
		printf("ES " ES_NAME
		       " - fail: state information contains unexpected content: %s\n",
		       es_state_print(state));
		ret = 1;
	} else {
		printf("ES " ES_NAME " - pass: state information found:\n%s\n",
		       es_state_print(state));
	}

	json_object_put(state);
	return ret;
}

static int es_hwrand_poolsize(void)
{
	uint32_t maxe, curr;

	if (!esdm_es[ES_IDX]->max_entropy || !esdm_es[ES_IDX]->curr_entropy)
		return 0;

	/*
	 * Both may legitimately be 0 when the device is absent. The invariant
	 * that must hold either way is that max_entropy() agrees with
	 * curr_entropy() evaluated at the security strength.
	 */
	maxe = esdm_es[ES_IDX]->max_entropy();
	curr = esdm_es[ES_IDX]->curr_entropy(esdm_security_strength());
	if (maxe != curr) {
		printf("ES %s - fail: max_entropy (%u) inconsistent with curr_entropy (%u)\n",
		       ES_NAME, maxe, curr);
		return 1;
	}
	printf("ES %s - pass: entropy accounting consistent (%u bits)\n",
	       ES_NAME, maxe);
	return 0;
}

static int es_hwrand_getdata(void)
{
	struct entropy_es eb_es;

	if (!esdm_es[ES_IDX]->get_ent)
		return 0;

	memset(&eb_es, 0, sizeof(eb_es));
	esdm_es[ES_IDX]->get_ent(&eb_es, ESDM_DRNG_INIT_SEED_SIZE_BITS);

	/*
	 * With no device present, get_ent must gracefully return 0 credited
	 * bits rather than crash or over-credit. When a device IS present it
	 * may return up to the requested amount.
	 */
	if (eb_es.e_bits > ESDM_DRNG_INIT_SEED_SIZE_BITS) {
		printf("ES %s - fail: get_ent over-credited entropy: %u bits\n",
		       ES_NAME, eb_es.e_bits);
		return 1;
	}
	printf("ES %s - pass: get_ent returned %u bits (device %s)\n", ES_NAME,
	       eb_es.e_bits, eb_es.e_bits ? "present" : "absent");
	return 0;
}

#ifdef ESDM_TESTMODE
/*
 * A device blocking for good (a FIFO nobody writes) costs a seeding the read
 * timeout once: the source then fails, claims nothing and is skipped until an
 * ES monitor probe finds data again.
 */
static int es_hwrand_stalled(void)
{
	const struct esdm_es_cb *es = esdm_es[ES_IDX];
	char dir[] = "/tmp/esdm-hwrand-test-XXXXXX", path[sizeof(dir) + 8];
	struct entropy_es eb_es;
	uint8_t data[96];
	uint64_t start, ms;
	unsigned int i;
	int ret = 0, wfd;

	for (i = 0; i < sizeof(data); i++)
		data[i] = (uint8_t)(i + 1);

	if (!mkdtemp(dir)) {
		printf("ES %s - fail: no directory for the FIFO\n", ES_NAME);
		return 1;
	}
	snprintf(path, sizeof(path), "%s/fifo", dir);
	if (mkfifo(path, 0600) ||
	    (wfd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC)) < 0) {
		printf("ES %s - fail: no FIFO\n", ES_NAME);
		rmdir(dir);
		return 1;
	}

	esdm_config_es_hwrand_entropy_rate_set(
		ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_hwrand_test_set_path(path);
	es->init();
	if (!es->active() || !es->max_entropy()) {
		printf("ES %s - fail: FIFO not taken as the device\n", ES_NAME);
		ret++;
		goto out;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	start = esdm_monotonic_now_ns();
	es->get_ent(&eb_es, ESDM_DRNG_SECURITY_STRENGTH_BITS);
	ms = (esdm_monotonic_now_ns() - start) / 1000000;
	if (eb_es.e_bits || ms > 4000 || es->max_entropy() || !es->selftest()) {
		printf("ES %s - fail: stalled device: %u bits in %llu ms, %u bits claimed after\n",
		       ES_NAME, eb_es.e_bits, (unsigned long long)ms,
		       es->max_entropy());
		ret++;
	}

	/* Failed, the device is not read for a seeding */
	start = esdm_monotonic_now_ns();
	es->get_ent(&eb_es, ESDM_DRNG_SECURITY_STRENGTH_BITS);
	ms = (esdm_monotonic_now_ns() - start) / 1000000;
	if (eb_es.e_bits || ms > 200) {
		printf("ES %s - fail: failed device read again: %u bits in %llu ms\n",
		       ES_NAME, eb_es.e_bits, (unsigned long long)ms);
		ret++;
	}

	/*
	 * The monitor probe finds data and a seeding gets it again. The timed
	 * out read, retrying until its deadline, takes the first 32 bytes if
	 * they arrive before it gives up; they reach nobody.
	 */
	if (write(wfd, data, sizeof(data)) != sizeof(data))
		ret++;
	usleep(100000);
	es->monitor_es();
	memset(&eb_es, 0, sizeof(eb_es));
	es->get_ent(&eb_es, ESDM_DRNG_SECURITY_STRENGTH_BITS);
	if (eb_es.e_bits != ESDM_DRNG_SECURITY_STRENGTH_BITS ||
	    (memcmp(eb_es.e, data + 32, 32) &&
	     memcmp(eb_es.e, data + 64, 32))) {
		printf("ES %s - fail: recovered device delivered %u bits\n",
		       ES_NAME, eb_es.e_bits);
		ret++;
	}

	if (!ret)
		printf("ES %s - pass: stalled device bounded, skipped and recovered\n",
		       ES_NAME);

out:
	es->fini();
	esdm_hwrand_test_set_path(NULL);
	close(wfd);
	unlink(path);
	rmdir(dir);
	return ret;
}

/* ESDM_ES_HWRAND_PROBE_INTERVAL_SEC and a margin */
#define ES_HWRAND_PROBE_WAIT_US 10500000

/*
 * Without an ES monitor - libesdm without esdm_init_monitor() - a seeding
 * probes the failed device once the probe interval passed without a read.
 */
static int es_hwrand_no_monitor(void)
{
	const struct esdm_es_cb *es = esdm_es[ES_IDX];
	char dir[] = "/tmp/esdm-hwrand-test-XXXXXX", path[sizeof(dir) + 8];
	struct entropy_es eb_es;
	uint8_t data[32];
	int ret = 0, wfd;

	memset(data, 0x5a, sizeof(data));

	if (!mkdtemp(dir)) {
		printf("ES %s - fail: no directory for the FIFO\n", ES_NAME);
		return 1;
	}
	snprintf(path, sizeof(path), "%s/fifo", dir);
	if (mkfifo(path, 0600) ||
	    (wfd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC)) < 0) {
		printf("ES %s - fail: no FIFO\n", ES_NAME);
		rmdir(dir);
		return 1;
	}

	esdm_config_es_hwrand_entropy_rate_set(
		ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_hwrand_test_set_path(path);
	es->init();

	/* The read times out: the device fails */
	memset(&eb_es, 0, sizeof(eb_es));
	es->get_ent(&eb_es, ESDM_DRNG_SECURITY_STRENGTH_BITS);
	if (eb_es.e_bits || es->max_entropy() || es->read_failed()) {
		printf("ES %s - fail: stalled device: %u bits, probe due %d\n",
		       ES_NAME, eb_es.e_bits, es->read_failed());
		ret++;
	}

	/* After the timed out read gave up, so that the probe gets the data */
	if (write(wfd, data, sizeof(data)) != sizeof(data))
		ret++;
	usleep(ES_HWRAND_PROBE_WAIT_US);

	if (!es->read_failed()) {
		printf("ES %s - fail: no probe due after the interval\n",
		       ES_NAME);
		ret++;
	}
	memset(&eb_es, 0, sizeof(eb_es));
	es->get_ent(&eb_es, ESDM_DRNG_SECURITY_STRENGTH_BITS);
	if (eb_es.e_bits != ESDM_DRNG_SECURITY_STRENGTH_BITS ||
	    memcmp(eb_es.e, data, sizeof(data)) || es->read_failed()) {
		printf("ES %s - fail: device not recovered by a seeding: %u bits\n",
		       ES_NAME, eb_es.e_bits);
		ret++;
	}

	if (!ret)
		printf("ES %s - pass: recovered by a seeding without the monitor\n",
		       ES_NAME);

	es->fini();
	esdm_hwrand_test_set_path(NULL);
	close(wfd);
	unlink(path);
	rmdir(dir);
	return ret;
}
#endif

int main(int argc, char *argv[])
{
	int ret = 0;

	(void)argc;
	(void)argv;

	esdm_logger_set_verbosity(LOGGER_DEBUG);

	if (esdm_es[ES_IDX]->init)
		/* init may fail when the device is absent - tolerate it */
		(void)esdm_es[ES_IDX]->init();

	ret += es_hwrand_name();
	ret += es_hwrand_state();
	ret += es_hwrand_poolsize();
	ret += es_hwrand_getdata();

	if (esdm_es[ES_IDX]->fini)
		esdm_es[ES_IDX]->fini();

#ifdef ESDM_TESTMODE
	ret += es_hwrand_stalled();
	ret += es_hwrand_no_monitor();
#endif

	return ret;
}
