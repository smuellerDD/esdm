/*
 * ESDM Fast Entropy Source: Linux kernel RNG
 *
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
#include <json-c/json.h>
#include <stdatomic.h>
#include <sys/random.h>
#include <sys/stat.h>

#include <string.h>
#include "config.h"
#include "esdm_config.h"
#include "esdm_es_aux.h"
#include "esdm_es_krng.h"
#include "memset_secure.h"
#include "os_random.h"
#include "esdm_es_sched.h"
#include "helper.h"
#include "esdm_logger.h"

static uint32_t krng_entropy = ESDM_KERNEL_RNG_ENTROPY_RATE;

/* A failed self test: no entropy is claimed until a later one passes */
static atomic_bool krng_selftest_failed = false;

static void esdm_krng_fini(void)
{
}

static int esdm_krng_init(void)
{
	/* Allow the init function to be called multiple times */
	esdm_krng_fini();

	/* Do not trigger a reseed if the DRNG manger is not available */
	if (!esdm_get_available())
		return 0;

	return 0;
}

/*
 * This function adjusts the entropy level depending on system properties
 */
static uint32_t esdm_krng_properties_entropylevel(uint32_t entropylevel)
{
	/*
	 * If SP800-90C compliant mode is enabled, we cannot claim that the
	 * kernel provides entropy as the kernel is not SP800-90B compliant.
	 */
	return esdm_es_oversampling() ||
			       /*
	 * If the scheduler-based entropy source is enabled, the kernel is
	 * claimed to not return any entropy. This is due to the fact that
	 * interrupts may trigger scheduling events. This implies that
	 * interrupts are not independent of interrupts.
	 */
			       esdm_sched_enabled() ?
		       0 :
		       entropylevel;
}

static uint32_t esdm_krng_entropylevel(uint32_t requested_bits)
{
	uint32_t entropylevel = krng_entropy;

	if (atomic_load(&krng_selftest_failed))
		return 0;

	/*
	 * If a specific entropy value is configured, use it instead of the
	 * heuristic.
	 */
	if (esdm_config_es_krng_entropy_rate() != ESDM_KERNEL_RNG_ENTROPY_RATE)
		entropylevel = esdm_config_es_krng_entropy_rate();
	return esdm_fast_noise_entropylevel(
		esdm_krng_properties_entropylevel(entropylevel),
		requested_bits);
}

static uint32_t esdm_krng_poolsize(void)
{
	return esdm_krng_entropylevel(esdm_security_strength());
}

/*
 * esdm_krng_get() - Get kernel RNG entropy
 *
 * @eb: entropy buffer to store entropy
 * @requested_bits: requested entropy in bits
 */
static void esdm_krng_get(struct entropy_es *eb_es, uint32_t requested_bits)
{
	uint32_t ent_bits = esdm_krng_entropylevel(requested_bits);
	ssize_t ret =
		esdm_os_getrandom(eb_es->e, requested_bits >> 3, GRND_NONBLOCK);

	if (ret < 0) {
		if (ret == -EAGAIN) {
			esdm_logger(
				LOGGER_DEBUG, LOGGER_C_ES,
				"Kernel RNG not yet initialized, implying 0 bits of entropy\n");
		} else {
			esdm_logger(
				LOGGER_WARN, LOGGER_C_ES,
				"Gathering of random numbers from kernel failed with error: %zd\n",
				ret);
		}
		eb_es->e_bits = 0;
	} else {
		esdm_logger(
			LOGGER_DEBUG, LOGGER_C_ES,
			"obtained %u bits of entropy from kernel RNG noise source\n",
			ent_bits);
		eb_es->e_bits = ent_bits;
	}
}

static void esdm_krng_es_state_json(char *buf, size_t buflen)
{
	struct json_object *obj = json_object_new_object();

	if (obj) {
		json_object_object_add(
			obj, "available_entropy",
			json_object_new_int64(esdm_krng_poolsize()));
		json_object_object_add(
			obj, "entropy_rate_per_256_data_bits",
			json_object_new_int64(esdm_krng_entropylevel(256)));
	}

	esdm_es_state_write(obj, buf, buflen);
}

static bool esdm_krng_active(void)
{
	return true;
}

/*
 * The kernel still answers getrandom(2), and with something other than a
 * constant: two reads differ. Equal reads can happen by chance, so they call
 * for a third one, and only three equal reads, or two and none to tell them
 * apart, are a repetition. A kernel RNG not initialized yet is not tested, as get_ent
 * credits it with nothing anyway.
 */
static int esdm_krng_selftest(void)
{
	uint8_t first[16], second[16];
	ssize_t r1, r2 = 0;
	int ret = 0;

	r1 = esdm_os_getrandom(first, sizeof(first), GRND_NONBLOCK);
	if (r1 == (ssize_t)sizeof(first))
		r2 = esdm_os_getrandom(second, sizeof(second), GRND_NONBLOCK);

	if (r1 == -EAGAIN || r2 == -EAGAIN) {
		esdm_logger(
			LOGGER_DEBUG, LOGGER_C_ES,
			"KernelRNG ES: kernel RNG not initialized - nothing to test\n");
		goto out;
	}

	if (r1 != (ssize_t)sizeof(first) || r2 != (ssize_t)sizeof(second)) {
		esdm_logger(LOGGER_ERR, LOGGER_C_ES,
			    "KernelRNG ES: getrandom(2) did not deliver\n");
		ret = -EFAULT;
	} else if (!memcmp(first, second, sizeof(first)) &&
		   (esdm_os_getrandom(second, sizeof(second), GRND_NONBLOCK) !=
			    (ssize_t)sizeof(second) ||
		    !memcmp(first, second, sizeof(first)))) {
		esdm_logger(LOGGER_ERR, LOGGER_C_ES,
			    "KernelRNG ES: getrandom(2) repeated its output\n");
		ret = -EFAULT;
	}

	if (ret)
		atomic_store(&krng_selftest_failed, true);
	else if (atomic_exchange(&krng_selftest_failed, false))
		esdm_logger(LOGGER_STATUS, LOGGER_C_ES,
			    "KernelRNG ES: self test passed again\n");

out:
	memset_secure(first, 0, sizeof(first));
	memset_secure(second, 0, sizeof(second));

	return ret;
}

struct esdm_es_cb esdm_es_krng = {
	.name = "KernelRNG",
	.init = esdm_krng_init,
	.fini = esdm_krng_fini,
	.monitor_es = NULL,
	.get_ent = esdm_krng_get,
	.curr_entropy = esdm_krng_entropylevel,
	.max_entropy = esdm_krng_poolsize,
	.state_json = esdm_krng_es_state_json,
	.reset = NULL,
	.active = esdm_krng_active,
	.selftest = esdm_krng_selftest,
};
