/*
 * ESDM Fast Entropy Source: CPU-based entropy source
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

#include <json-c/json.h>
#include <stdatomic.h>
#include <stdio.h>

#include "build_bug_on.h"
#include "es_cpu/cpu_random.h"
#include "esdm_config.h"
#include "esdm_crypto.h"
#include "esdm_definitions.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_aux.h"
#include "esdm_es_cpu.h"
#include "esdm_node.h"
#include "helper.h"
#include "mutex.h"
#include "ret_checkers.h"
#include "test_pertubation.h"

static uint32_t esdm_cpu_data_multiplier = 0;

/*
 * Tracks whether the last read from the CPU RNG failed (e.g. a transient
 * RDSEED/RNDRRS starvation that outlasted the bounded retry loop). While set,
 * no entropy is claimed; the next successful read clears it. This deliberately
 * leaves the configured entropy rate untouched: zeroing the rate on a
 * transient failure would disable the source for the daemon's lifetime with no
 * recovery path. Mirrors esdm_hwrand_read_failed.
 */
static atomic_bool esdm_cpu_read_failed = false;

/* Tracks whether the CPU RNG ever delivered. */
static atomic_bool esdm_cpu_delivered = false;

/*
 * A CPU RNG repeating its output in the self test is credited with nothing
 * until a later self test passes - a read that works does not clear it.
 */
static atomic_bool esdm_cpu_selftest_failed = false;

static bool esdm_cpu_read(unsigned long *val)
{
	return !esdm_test_cpu_read_fails() && cpu_es_get(val);
}

static int esdm_cpu_init(void)
{
	unsigned long probe;

	/* No CPU RNG instruction (or RISC-V seed CSR access): no entropy */
	if (esdm_cpu_read(&probe)) {
		atomic_store(&esdm_cpu_read_failed, false);
		atomic_store(&esdm_cpu_delivered, true);
	} else {
		atomic_store(&esdm_cpu_read_failed, true);
		esdm_logger(LOGGER_VERBOSE, LOGGER_C_ES,
			    "CPU ES: no CPU RNG usable on this system\n");
	}
	memset_secure(&probe, 0, sizeof(probe));

	esdm_cpu_data_multiplier = cpu_es_multiplier();
	if (!esdm_cpu_data_multiplier)
		esdm_cpu_data_multiplier = 1;

	/* Apply configured multiplier */
	esdm_cpu_data_multiplier = max_uint32(esdm_cpu_data_multiplier,
					      ESDM_CPU_FULL_ENT_MULTIPLIER);

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ES,
		    "Setting CPU ES multiplier to %u\n",
		    esdm_cpu_data_multiplier);

	return 0;
}

static uint32_t esdm_cpu_entropylevel(uint32_t requested_bits)
{
	if (atomic_load(&esdm_cpu_read_failed) ||
	    atomic_load(&esdm_cpu_selftest_failed))
		return 0;

	return esdm_fast_noise_entropylevel(esdm_config_es_cpu_entropy_rate(),
					    requested_bits);
}

static uint32_t esdm_cpu_poolsize(void)
{
	return esdm_cpu_entropylevel(esdm_security_strength());
}

/* Not a CPU without a CPU RNG, which never delivered */
static bool esdm_cpu_read_failed_get(void)
{
	return atomic_load(&esdm_cpu_read_failed) &&
	       atomic_load(&esdm_cpu_delivered);
}

static uint32_t esdm_get_cpu_data(uint8_t *outbuf, uint32_t requested_bits)
{
	uint32_t i;

	/* operate on full blocks */
	BUILD_BUG_ON(ESDM_DRNG_SECURITY_STRENGTH_BYTES % sizeof(unsigned long));
	BUILD_BUG_ON(ESDM_SEED_BUFFER_INIT_ADD_BITS % sizeof(unsigned long));

	for (i = 0; i < (requested_bits >> 3); i += sizeof(unsigned long)) {
		unsigned long val;

		/*
		 * Via a local variable: the buffer of the caller is not
		 * aligned for an unsigned long in every case.
		 */
		if (!esdm_cpu_read(&val)) {
			atomic_store(&esdm_cpu_read_failed, true);
			/*
			 * Wipe any partial CPU-ES output already written so it
			 * does not linger in the caller's buffer, consistent
			 * with the compress path's failure handling. The data is
			 * credited 0 bits and thus never used, but is cleared
			 * defensively.
			 */
			memset_secure(outbuf, 0, requested_bits >> 3);
			return 0;
		}
		memcpy(outbuf + i, &val, sizeof(val));
		memset_secure(&val, 0, sizeof(val));
	}

	atomic_store(&esdm_cpu_read_failed, false);
	atomic_store(&esdm_cpu_delivered, true);
	return requested_bits;
}

static uint32_t esdm_get_cpu_data_compress(uint8_t *outbuf,
					   uint32_t requested_bits,
					   uint32_t multiplier)
{
#if defined(ESDM_HASH_SHA512)
	ESDM_HASH_CTX_ON_STACK(shash, esdm_sha512);
	bool shash_free = false;
#elif defined(ESDM_HASH_SHA3_512)
	ESDM_HASH_CTX_ON_STACK(shash, esdm_sha3_512);
	bool shash_free = false;
#else
	void *shash = NULL;
	bool shash_free = true;
#endif
	const struct esdm_hash_cb *hash_cb;
	struct esdm_drng *drng = esdm_drng_node_instance();
	uint32_t ent_bits = 0, i, partial_bits = 0, digestsize, digestsize_bits,
		 full_bits, full_chunks;

	hash_cb = drng->hash_cb;

	if (shash_free) {
		if (hash_cb->hash_alloc) {
			if (hash_cb->hash_alloc((void **)&shash))
				goto err;
		}
	}

	digestsize = hash_cb->hash_digestsize(shash);
	digestsize_bits = digestsize << 3;
	/* Cap to maximum entropy that can ever be generated with given hash */
	esdm_cap_requested(digestsize_bits, requested_bits);
	full_bits = requested_bits * multiplier;
	full_chunks = multiplier;

	/* Calculate oversampling for SP800-90C */
	if (esdm_es_oversampling()) {
		/* Complete amount of bits to be pulled */
		full_bits += ESDM_OVERSAMPLE_ES_BITS * multiplier;
		/* Full blocks that will be pulled */
		full_chunks = full_bits / requested_bits;
		/* Partial block in bits to be pulled */
		partial_bits = full_bits - (full_chunks * requested_bits);
	}

	if (hash_cb->hash_init(shash))
		goto err;

	/* Hash all data from the CPU entropy source */
	for (i = 0; i < full_chunks; i++) {
		ent_bits = esdm_get_cpu_data(outbuf, requested_bits);
		if (!ent_bits)
			goto err;

		if (hash_cb->hash_update(shash, outbuf, ent_bits >> 3))
			goto err;
	}

	/* Hash partial block, if applicable */
	if (partial_bits) {
		ent_bits = esdm_get_cpu_data(outbuf, partial_bits);
		if (!ent_bits)
			goto err;
		if (hash_cb->hash_update(shash, outbuf, ent_bits >> 3))
			goto err;
	}

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ES,
		    "pulled %u bits from CPU RNG entropy source\n", full_bits);
	ent_bits = requested_bits;

	/* Generate the compressed data to be returned to the caller */
	if (requested_bits < digestsize_bits) {
		uint8_t digest[ESDM_MAX_DIGESTSIZE];

		if (hash_cb->hash_final(shash, digest))
			goto err;

		/* Truncate output data to requested size */
		memcpy(outbuf, digest, requested_bits >> 3);
		memset_secure(digest, 0, digestsize);
	} else {
		if (hash_cb->hash_final(shash, outbuf))
			goto err;
	}

out:
	if (shash)
		hash_cb->hash_desc_zero(shash);
	if (shash_free && shash)
		hash_cb->hash_dealloc(shash);
	esdm_drng_put_instances();
	return ent_bits;

err:
	memset_secure(outbuf, 0, requested_bits >> 3);
	ent_bits = 0;
	goto out;
}

/*
 * If CPU entropy source requires does not return full entropy, return the
 * multiplier of how much data shall be sampled from it.
 */
static uint32_t esdm_cpu_multiplier(void)
{
	return esdm_cpu_data_multiplier;
}

/*
 * esdm_cpu_get() - Get CPU entropy source entropy
 *
 * @eb: entropy buffer to store entropy
 * @requested_bits: requested entropy in bits
 */
static void esdm_cpu_get(struct entropy_es *eb_es, uint32_t requested_bits)
{
	uint32_t ent_bits, multiplier = esdm_cpu_multiplier();

	if (multiplier <= 1) {
		ent_bits = esdm_get_cpu_data(eb_es->e, requested_bits);
	} else {
		ent_bits = esdm_get_cpu_data_compress(eb_es->e, requested_bits,
						      multiplier);
	}

	ent_bits = esdm_cpu_entropylevel(ent_bits);
	esdm_logger(LOGGER_DEBUG, LOGGER_C_ES,
		    "obtained %u bits of entropy from CPU RNG entropy source\n",
		    ent_bits);
	eb_es->e_bits = ent_bits;
}

static void esdm_cpu_es_state_json(char *buf, size_t buflen)
{
	const struct esdm_drng *esdm_drng_init = esdm_drng_init_instance();
	uint32_t multiplier = esdm_cpu_multiplier();
	struct json_object *obj = json_object_new_object();

	/* Assume the esdm_drng_init lock is taken by caller */
	if (obj) {
		/* Without a multiplier, nothing is compressed */
		json_object_object_add(
			obj, "hash_for_compressing_data",
			(multiplier <= 1) ?
				NULL :
				json_object_new_string(
					esdm_drng_init->hash_cb->hash_name()));
		json_object_object_add(
			obj, "available_entropy",
			json_object_new_int64(esdm_cpu_poolsize()));
		json_object_object_add(obj, "data_multiplier",
				       json_object_new_int64(multiplier));
		json_object_object_add(
			obj, "entropy_rate_per_256_data_bits",
			json_object_new_int64(esdm_cpu_entropylevel(256)));
	}

	esdm_es_state_write(obj, buf, buflen);
}

static bool esdm_cpu_active(void)
{
#ifdef ESDM_CPU_ES_IMPLEMENTED
	return true;
#else
	return false;
#endif
}

/*
 * Two reads of the CPU RNG differ. Equal reads can happen by chance, so they
 * call for a third one: only three equal reads, or two and none to tell them
 * apart, are a repetition.
 */
static int esdm_cpu_selftest(void)
{
#ifdef ESDM_CPU_ES_IMPLEMENTED
	unsigned long first, second;

	if (!esdm_cpu_read(&first) || !esdm_cpu_read(&second)) {
		/*
		 * Nothing to test: a CPU that never delivered lacks the
		 * instruction, and one that stalls - RDSEED or RNDRRS starved
		 * past the retry loop - is a read failure, credited with
		 * nothing until a read works again, rather than a reason to
		 * stop the ESDM.
		 */
		if (atomic_load(&esdm_cpu_delivered)) {
			atomic_store(&esdm_cpu_read_failed, true);
			esdm_logger(
				LOGGER_WARN, LOGGER_C_ES,
				"CPU ES: the CPU RNG did not deliver - no entropy until it does\n");
		} else {
			esdm_logger(
				LOGGER_DEBUG, LOGGER_C_ES,
				"CPU ES: no CPU RNG on this system - nothing to test\n");
		}
		return 0;
	}

	atomic_store(&esdm_cpu_read_failed, false);
	atomic_store(&esdm_cpu_delivered, true);

	if (first == second && (!esdm_cpu_read(&second) || first == second)) {
		atomic_store(&esdm_cpu_selftest_failed, true);
		esdm_logger(LOGGER_ERR, LOGGER_C_ES,
			    "CPU ES: the CPU RNG repeated its output\n");
		return -EFAULT;
	}

	memset_secure(&first, 0, sizeof(first));
	memset_secure(&second, 0, sizeof(second));

	if (atomic_exchange(&esdm_cpu_selftest_failed, false))
		esdm_logger(LOGGER_STATUS, LOGGER_C_ES,
			    "CPU ES: self test passed again\n");

	return 0;
#else
	/* Nothing to test where the ESDM has no CPU RNG to read */
	return 0;
#endif
}

struct esdm_es_cb esdm_es_cpu = {
	.name = "CPU",
	.init = esdm_cpu_init,
	.fini = NULL,
	.monitor_es = NULL,
	.get_ent = esdm_cpu_get,
	.curr_entropy = esdm_cpu_entropylevel,
	.max_entropy = esdm_cpu_poolsize,
	.state_json = esdm_cpu_es_state_json,
	.reset = NULL,
	.active = esdm_cpu_active,
	.selftest = esdm_cpu_selftest,
	.read_failed = esdm_cpu_read_failed_get,
};
