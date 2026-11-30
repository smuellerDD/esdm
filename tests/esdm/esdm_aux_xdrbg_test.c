/*
 * Test that the auxiliary pool is the XDRBG-256 as specified
 *
 * Instantiated from the bytes 0x00 ... 0x3f, the pool has to deliver the
 * output of XDRBG-256 (SHAKE256) with its alpha, and reseeded from 0x40 ...
 * 0x7f the output after the reseed - the known answers are computed
 * independently of the ESDM. Each seed is inserted at once, and in a second
 * pass in chunks: chunked seeding has to give the same known answers. Its
 * state is 64 bytes, which is the entropy it can hold at most.
 *
 * Driven through the entropy source callbacks without the rest of the ESDM, so
 * that nothing else is inserted into the pool between the steps.
 *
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

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esdm.h"
#include "esdm_config.h"
#include "esdm_definitions.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_mgr.h"
#include "esdm_logger.h"
#include "esdm_xdrbg.h"
#include "helper.h"

#define ESDM_AXT_OUTLEN 32
#define ESDM_AXT_SEEDLEN 64

/*
 * Insert a seed at once, or in chunks. With entropy, so that the data goes into
 * the first pool only - the chunks with their share of it.
 */
static int esdm_axt_insert(const uint8_t *seed, bool chunked)
{
	static const size_t chunks[] = { 1, 7, 56 };
	size_t i;
	int ret;

	if (!chunked)
		return esdm_pool_insert_aux(seed, ESDM_AXT_SEEDLEN,
					    ESDM_AXT_OUTLEN << 3);

	for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
		ret = esdm_pool_insert_aux(seed, chunks[i],
					   (uint32_t)(chunks[i] *
						      (ESDM_AXT_OUTLEN << 3) /
						      ESDM_AXT_SEEDLEN));
		if (ret)
			return ret;
		seed += chunks[i];
	}

	return 0;
}

static int esdm_axt_extract(struct esdm_es_cb *aux, const uint8_t *seed,
			    bool chunked, const uint8_t *exp, const char *what)
{
	struct entropy_es eb_es;
	int ret;

	ret = esdm_axt_insert(seed, chunked);
	if (ret) {
		printf("%s: insert into the auxiliary pool failed: %d\n", what,
		       ret);
		return 1;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	aux->get_ent(&eb_es, ESDM_AXT_OUTLEN << 3);
	if (!eb_es.e_bits) {
		printf("%s: no entropy credited\n", what);
		return 1;
	}
	if (memcmp(eb_es.e, exp, ESDM_AXT_OUTLEN)) {
		printf("%s: the output is not that of XDRBG-256\n", what);
		return 1;
	}

	printf("%s: XDRBG-256 output\n", what);
	return 0;
}

/* Security strength of the XDRBG-256 of a pool in bits */
#define ESDM_AXT_STRENGTH_BITS 256
#define ESDM_AXT_REQUESTS_MAX 8

/*
 * The output of the XDRBG-256 of pool 0 for a request of @outlen bytes when
 * no generate operation emits more than the security strength: blocks of at
 * most 32 bytes, each after a reseed - the first one with @seed, if any.
 */
static int esdm_axt_blocks(struct esdm_xdrbg *xdrbg, const uint8_t *seed,
			   size_t seedlen, uint8_t *out, size_t outlen)
{
	/* "ESDM aux pool" and the index 0 as two bytes */
	static const char alpha[] = "ESDM aux pool\0";
	int ret;

	while (outlen) {
		size_t len = outlen;

		if (len > (ESDM_AXT_STRENGTH_BITS >> 3))
			len = ESDM_AXT_STRENGTH_BITS >> 3;

		ret = esdm_xdrbg_seed(xdrbg, seed, seedlen,
				      (const uint8_t *)alpha, sizeof(alpha));
		if (!ret)
			ret = esdm_xdrbg_generate(xdrbg, (const uint8_t *)alpha,
						  sizeof(alpha), out, len);
		if (ret)
			return ret;

		seed = NULL;
		seedlen = 0;
		out += len;
		outlen -= len;
	}

	return 0;
}

/*
 * No generate operation of the XDRBG-256 of a pool emits or is credited with
 * more than its security strength of 256 bits (FIPS 140-3 IG D.K resolutions
 * 5 and 19). The seeding requests more - 384 bits for the initial seed of a
 * build with the SP800-90C oversampling: the pool then generates a second
 * block after a reseed of its own, so its output is that of an XDRBG-256
 * operated in blocks of at most 256 bits. Each block spends the oversampling
 * of its own, and the available entropy the source reports is what the
 * requests deliver: for a full pool the initial seed, in one request.
 */
static int esdm_axt_strength(struct esdm_es_cb *aux, const uint8_t *seed)
{
	const size_t reqlen = ESDM_DRNG_INIT_SEED_SIZE_BYTES;
	struct esdm_xdrbg ref = { 0 };
	struct entropy_es eb_es;
	uint8_t exp[ESDM_DRNG_INIT_SEED_SIZE_BYTES];
	uint32_t avail, delivered = 0;
	unsigned int n;
	int ret = 0;

	if (esdm_xdrbg_alloc(&ref)) {
		printf("Strength: no XDRBG-256 for the reference\n");
		return 1;
	}
	if (aux->init()) {
		printf("Auxiliary pool initialization failed\n");
		esdm_xdrbg_zero_free(&ref);
		return 1;
	}

	if (esdm_pool_insert_aux(seed, ESDM_AXT_SEEDLEN,
				 ESDM_AXT_SEEDLEN << 3)) {
		printf("Strength: insert into the auxiliary pool failed\n");
		ret = 1;
		goto out;
	}
	avail = esdm_get_aux_ent();
	printf("Strength: oversampling of %u bits, %u bits available\n",
	       esdm_compress_osr(), avail);

	for (n = 0; n < ESDM_AXT_REQUESTS_MAX; n++) {
		memset(&eb_es, 0, sizeof(eb_es));
		aux->get_ent(&eb_es, ESDM_DRNG_INIT_SEED_SIZE_BITS);

		printf("Strength: request %u for %u bits is credited with %u bits\n",
		       n, (uint32_t)ESDM_DRNG_INIT_SEED_SIZE_BITS,
		       eb_es.e_bits);

		if (esdm_axt_blocks(&ref, n ? NULL : seed,
				    n ? 0 : ESDM_AXT_SEEDLEN, exp, reqlen)) {
			printf("Strength: the reference XDRBG-256 failed\n");
			ret = 1;
			break;
		}
		if (memcmp(eb_es.e, exp, reqlen)) {
			printf("Strength: the output of request %u is not that of XDRBG-256 generating at most %u bits per reseed\n",
			       n, ESDM_AXT_STRENGTH_BITS);
			ret = 1;
		}
		if (!n &&
		    eb_es.e_bits !=
			    min_uint32(avail, ESDM_DRNG_INIT_SEED_SIZE_BITS)) {
			printf("Strength: a full pool reporting %u bits delivers %u of the %u bits of the initial seed\n",
			       avail, eb_es.e_bits,
			       (uint32_t)ESDM_DRNG_INIT_SEED_SIZE_BITS);
			ret = 1;
		}

		if (!eb_es.e_bits)
			break;
		delivered += eb_es.e_bits;
	}

	if (delivered != avail) {
		printf("Strength: %u bits reported as available, %u bits delivered by %u requests\n",
		       avail, delivered, n);
		ret = 1;
	}
	if (!ret)
		printf("Strength: %u bits delivered in blocks of at most %u bits\n",
		       delivered, ESDM_AXT_STRENGTH_BITS);

out:
	aux->fini();
	esdm_xdrbg_zero_free(&ref);
	return ret;
}

int main(int argc, char *argv[])
{
	static const uint8_t exp_instantiate[] = {
		0xa6, 0x72, 0xf6, 0xb2, 0x42, 0x5b, 0x61, 0xb0, 0xa3, 0xfe,
		0xad, 0x10, 0x1c, 0x71, 0xbc, 0x1e, 0x2b, 0xef, 0x4c, 0xf6,
		0x43, 0xf0, 0xa8, 0xf5, 0x27, 0x5e, 0x64, 0xaa, 0x66, 0xf1,
		0x95, 0x71,
	};
	static const uint8_t exp_reseed[] = {
		0x28, 0x38, 0x6c, 0x23, 0x92, 0xb8, 0xd1, 0x1f, 0x17, 0xa3,
		0x19, 0x95, 0x5c, 0x7b, 0x72, 0x2d, 0x9f, 0x82, 0xf6, 0x92,
		0xc7, 0xe3, 0x1b, 0x78, 0xae, 0x36, 0xab, 0x87, 0xd2, 0xc6,
		0xe7, 0x57,
	};
	struct esdm_es_cb *aux = esdm_es[esdm_ext_es_aux];
	uint8_t seed[2 * ESDM_AXT_SEEDLEN];
	unsigned int i;
	int ret = 0;

	(void)argc;
	(void)argv;

	esdm_logger_set_verbosity(LOGGER_DEBUG);

	if (esdm_get_digestsize() != 512) {
		printf("Auxiliary pool reports a state of %u bits instead of 512\n",
		       esdm_get_digestsize());
		return 1;
	}

	for (i = 0; i < sizeof(seed); i++)
		seed[i] = (uint8_t)i;

	/* The seeds inserted at once, then in chunks, each into a new pool */
	for (i = 0; i < 2; i++) {
		bool chunked = i == 1;

		if (aux->init()) {
			printf("Auxiliary pool initialization failed\n");
			return 1;
		}

		ret += esdm_axt_extract(aux, seed, chunked, exp_instantiate,
					chunked ? "Instantiate, chunked" :
						  "Instantiate");
		ret += esdm_axt_extract(aux, seed + ESDM_AXT_SEEDLEN, chunked,
					exp_reseed,
					chunked ? "Reseed, chunked" : "Reseed");

		aux->fini();
	}

	/* Without the SP800-90C oversampling, and with it where it is built */
	esdm_config_force_fips_set(esdm_config_force_fips_disabled);
	ret += esdm_axt_strength(aux, seed);
	esdm_config_force_fips_set(esdm_config_force_sp80090c_enabled);
	ret += esdm_axt_strength(aux, seed);
	esdm_config_force_fips_set(esdm_config_force_fips_unset);

	return ret;
}
