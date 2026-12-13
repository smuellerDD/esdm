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
#include <time.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_definitions.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_aux.h"
#include "esdm_es_mgr.h"
#include "esdm_logger.h"
#include "esdm_xdrbg.h"
#include "helper.h"

/*
 * The auxiliary pool: the hash of the ESDM as input hash, blocks of its
 * digests, one XDRBG-256 as output function - see esdm/esdm_es_aux.c. The
 * tests compare the pool with the same steps taken on the hash and the
 * XDRBG-256 of the tree, and with outputs computed independently of the ESDM.
 */

#define ESDM_AXT_OUTLEN 32
#define ESDM_AXT_SEEDLEN 64
#define ESDM_AXT_BLOCK 64
#define ESDM_AXT_BLOCK_BITS (ESDM_AXT_BLOCK << 3)

/* Security strength of the XDRBG-256 of the pool in bits */
#define ESDM_AXT_STRENGTH_BITS 256
#define ESDM_AXT_REQUESTS_MAX 8

/*
 * The strings that lead data without entropy in the XDRBG and in the input
 * hash, restated here from esdm/esdm_es_aux.c
 */
static const char esdm_axt_domain_xdrbg[] = "ESDM aux drbg";
static const char esdm_axt_domain_hash[] = "ESDM aux hash";

/* The additional input of the pool, without the terminating zero byte */
static const char esdm_axt_alpha[] = "ESDM aux pool";
#define ESDM_AXT_ALPHA_LEN (sizeof(esdm_axt_alpha) - 1)

/* The digest of @in with the hash of the ESDM, its first 64 bytes */
static int esdm_axt_hash(const uint8_t *in, size_t inlen,
			 uint8_t block[ESDM_AXT_BLOCK])
{
	const struct esdm_hash_cb *hash_cb = esdm_default_hash_cb;
	uint8_t digest[ESDM_MAX_DIGESTSIZE];
	void *hash = NULL;
	int ret;

	ret = hash_cb->hash_alloc(&hash);
	if (ret)
		return ret;
	ret = hash_cb->hash_init(hash);
	if (!ret)
		ret = hash_cb->hash_update(hash, in, inlen);
	if (!ret)
		ret = hash_cb->hash_final(hash, digest);
	if (!ret)
		memcpy(block, digest, ESDM_AXT_BLOCK);
	hash_cb->hash_dealloc(hash);
	return ret;
}

/* Oversampling of the input hash in bits */
static uint32_t esdm_axt_osr(void)
{
#ifdef ESDM_AUX_INPUT_HAS_FULL_ENTROPY
	return 0;
#else
	return esdm_compress_osr();
#endif
}

/*
 * The reference: @outlen bytes of an XDRBG-256 generating at most 256 bits
 * per reseed, each block of output after a reseed with as many bytes of
 * @seed, as far as it reaches.
 */
static int esdm_axt_blocks(struct esdm_xdrbg *xdrbg, const uint8_t *seed,
			   size_t seedlen, uint8_t *out, size_t outlen)
{
	int ret;

	while (outlen) {
		size_t len = outlen, slen;

		if (len > (ESDM_AXT_STRENGTH_BITS >> 3))
			len = ESDM_AXT_STRENGTH_BITS >> 3;
		slen = seedlen < len ? seedlen : len;

		ret = esdm_xdrbg_seed(xdrbg, seed, slen,
				      (const uint8_t *)esdm_axt_alpha,
				      ESDM_AXT_ALPHA_LEN);
		if (!ret)
			ret = esdm_xdrbg_generate(
				xdrbg, (const uint8_t *)esdm_axt_alpha,
				ESDM_AXT_ALPHA_LEN, out, len);
		if (ret)
			return ret;

		seed += slen;
		seedlen -= slen;
		out += len;
		outlen -= len;
	}

	return 0;
}

/*
 * Insert a seed at once, or in chunks, with @ent_bits bits of entropy - the
 * chunks with their share of it.
 */
static int esdm_axt_insert(const uint8_t *seed, bool chunked,
			   uint32_t ent_bits)
{
	static const size_t chunks[] = { 1, 7, 56 };
	size_t i;
	int ret;

	if (!chunked)
		return esdm_pool_insert_aux(seed, ESDM_AXT_SEEDLEN, ent_bits);

	for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
		ret = esdm_pool_insert_aux(seed, chunks[i],
					   (uint32_t)(chunks[i] * ent_bits /
						      ESDM_AXT_SEEDLEN));
		if (ret)
			return ret;
		seed += chunks[i];
	}

	return 0;
}

/*
 * Known answer: 64 bytes with 256 bits of entropy are one message of the
 * input hash, however they are inserted. A request closes the input hash
 * early: the block is the leftmost bytes of the digest for 256 bits less the
 * oversampling, and the XDRBG-256 is instantiated with them. The known
 * answers were computed with Python's hashlib, for SHA-512 and for SHA3-512 as
 * the hash of the ESDM:
 *
 *	block = sha512(bytes(range(64)))[:(256 - osr) / 8], or sha3_512
 *	V = shake_256(block || alpha || (0 * 85 + 13))[:64]
 *	exp = shake_256(V || alpha || (2 * 85 + 13))[64:96]
 */
static int esdm_axt_kat(struct esdm_es_cb *aux, const uint8_t *seed,
			bool chunked)
{
	static const uint8_t exp_sha3_osr0[] = {
		0x27, 0xba, 0xb2, 0x86, 0x2a, 0xf3, 0xee, 0xa1, 0xb1, 0x52,
		0x2f, 0x06, 0xd8, 0x7b, 0x0b, 0x0f, 0x4c, 0x09, 0x41, 0x19,
		0x19, 0x7f, 0x90, 0xcc, 0x58, 0x9b, 0x0e, 0x24, 0xa7, 0x4d,
		0xbb, 0x5c,
	};
	static const uint8_t exp_sha3_osr64[] = {
		0xb7, 0x7b, 0x9b, 0x27, 0x25, 0x27, 0x18, 0x92, 0x5f, 0x4e,
		0xdf, 0xf7, 0xbf, 0x0a, 0x8b, 0x34, 0x3e, 0xcc, 0xa5, 0x4e,
		0x01, 0xd5, 0x41, 0xfb, 0x81, 0x53, 0x0e, 0x12, 0x92, 0x09,
		0x69, 0x95,
	};
	static const uint8_t exp_sha2_osr0[] = {
		0xeb, 0xf1, 0x10, 0xfa, 0xb7, 0x12, 0x49, 0x1f, 0xb6, 0xca,
		0xda, 0xd1, 0xfc, 0x1f, 0xdb, 0x97, 0x85, 0xd5, 0x0e, 0xcc,
		0xb4, 0x6e, 0x96, 0xa0, 0xe0, 0xa8, 0x50, 0x6c, 0x28, 0x36,
		0x8c, 0x84,
	};
	static const uint8_t exp_sha2_osr64[] = {
		0x34, 0x4d, 0x5d, 0xc2, 0xbc, 0x10, 0x62, 0xaf, 0xc3, 0xeb,
		0xab, 0xf6, 0xee, 0xed, 0x9f, 0x47, 0x3a, 0x9c, 0x27, 0x73,
		0xba, 0xd3, 0xf3, 0x56, 0xf4, 0xdc, 0xcb, 0xe5, 0xe8, 0x07,
		0x95, 0xaf,
	};
	const char *what = chunked ? "Known answer, chunked" : "Known answer";
	const char *hash_name = esdm_default_hash_cb->hash_name();
	const uint32_t osr = esdm_axt_osr();
	const uint8_t *exp;
	struct entropy_es eb_es;
	int ret = 0;

	if (strstr(hash_name, "SHA3-512")) {
		exp = osr ? exp_sha3_osr64 : exp_sha3_osr0;
	} else if (strstr(hash_name, "SHA-512")) {
		exp = osr ? exp_sha2_osr64 : exp_sha2_osr0;
	} else {
		printf("%s: no vector for the hash %s\n", what, hash_name);
		return 1;
	}

	if (osr != 0 && osr != 64) {
		printf("%s: no vector for an oversampling of %u bits\n", what,
		       osr);
		return 1;
	}
	if (aux->init()) {
		printf("Auxiliary pool initialization failed\n");
		return 1;
	}

	if (esdm_axt_insert(seed, chunked, ESDM_AXT_OUTLEN << 3)) {
		printf("%s: insert into the auxiliary pool failed\n", what);
		ret = 1;
		goto out;
	}
	if (esdm_get_aux_ent() != (ESDM_AXT_OUTLEN << 3) - osr) {
		printf("%s: %u bits available, expected %u\n", what,
		       esdm_get_aux_ent(), (ESDM_AXT_OUTLEN << 3) - osr);
		ret = 1;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	aux->get_ent(&eb_es, ESDM_AXT_OUTLEN << 3);
	if (eb_es.e_bits != (ESDM_AXT_OUTLEN << 3) - osr) {
		printf("%s: %u bits credited, expected %u\n", what,
		       eb_es.e_bits, (ESDM_AXT_OUTLEN << 3) - osr);
		ret = 1;
	}
	if (memcmp(eb_es.e, exp, ESDM_AXT_OUTLEN)) {
		printf("%s: the output is not the known answer\n", what);
		ret = 1;
	}
	if (esdm_get_aux_ent()) {
		printf("%s: %u bits available after the request\n", what,
		       esdm_get_aux_ent());
		ret = 1;
	}
	if (!ret)
		printf("%s: %s, oversampling of %u bits, output as computed\n",
		       what, hash_name, osr);

out:
	aux->fini();
	return ret;
}

/*
 * A block: data with full entropy of 512 bits and the oversampling closes the
 * input hash into one block of 512 bits, and the data that follows goes into
 * the next message. Data without entropy before it stirs the XDRBG: it is in
 * the seed of the first reseed. No generate operation of the XDRBG-256 emits
 * more than its security strength of 256 bits (FIPS 140-3 IG D.K resolution
 * 5): a request above it takes a second block of output after a reseed of its
 * own. Each block of output is reseeded with as many bits of the block as it
 * is long and credited with them, the oversampling is spent once, by the
 * input hash, and the available entropy the source reports is what the
 * requests deliver.
 */
static int esdm_axt_strength(struct esdm_es_cb *aux, const uint8_t *seed)
{
	static const uint8_t stir[] = "data without entropy";
	const size_t reqlen = ESDM_DRNG_INIT_SEED_SIZE_BYTES;
	const uint32_t osr = esdm_axt_osr();
	const size_t msglen = (ESDM_AXT_BLOCK_BITS + osr) >> 3;
	struct esdm_xdrbg ref = { 0 };
	struct entropy_es eb_es;
	uint8_t block[ESDM_AXT_BLOCK];
	uint8_t exp[ESDM_DRNG_INIT_SEED_SIZE_BYTES];
	uint8_t msg[sizeof(esdm_axt_domain_hash) + sizeof(stir) +
		    2 * ESDM_AXT_SEEDLEN];
	uint32_t avail, delivered = 0;
	size_t used = 0;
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

	/*
	 * Data without entropy go into the XDRBG and into the input hash,
	 * each led by its string
	 */
	if (esdm_pool_insert_aux(stir, sizeof(stir), 0) ||
	    esdm_xdrbg_insert(&ref, (const uint8_t *)esdm_axt_domain_xdrbg,
			      sizeof(esdm_axt_domain_xdrbg) - 1) ||
	    esdm_xdrbg_insert(&ref, stir, sizeof(stir))) {
		printf("Strength: insert of data without entropy failed\n");
		ret = 1;
		goto out;
	}
	if (esdm_get_aux_ent()) {
		printf("Strength: %u bits available for data without entropy\n",
		       esdm_get_aux_ent());
		ret = 1;
	}

	/* One message of the input hash exactly, with full entropy */
	if (esdm_pool_insert_aux(seed, msglen, (uint32_t)(msglen << 3))) {
		printf("Strength: insert into the auxiliary pool failed\n");
		ret = 1;
		goto out;
	}
	memcpy(msg, esdm_axt_domain_hash, sizeof(esdm_axt_domain_hash) - 1);
	memcpy(msg + sizeof(esdm_axt_domain_hash) - 1, stir, sizeof(stir));
	memcpy(msg + sizeof(esdm_axt_domain_hash) - 1 + sizeof(stir), seed,
	       msglen);
	if (esdm_axt_hash(msg,
			  sizeof(esdm_axt_domain_hash) - 1 + sizeof(stir) +
				  msglen,
			  block)) {
		printf("Strength: the reference hash failed\n");
		ret = 1;
		goto out;
	}

	avail = esdm_get_aux_ent();
	printf("Strength: oversampling of %u bits, %u bits available\n", osr,
	       avail);
	if (avail != ESDM_AXT_BLOCK_BITS) {
		printf("Strength: a message of %zu bits with full entropy gives %u bits instead of one block of %u\n",
		       msglen << 3, avail, ESDM_AXT_BLOCK_BITS);
		ret = 1;
	}

	for (n = 0; n < ESDM_AXT_REQUESTS_MAX; n++) {
		size_t left = sizeof(block) - used;

		memset(&eb_es, 0, sizeof(eb_es));
		aux->get_ent(&eb_es, ESDM_DRNG_INIT_SEED_SIZE_BITS);

		printf("Strength: request %u for %u bits is credited with %u bits\n",
		       n, (uint32_t)ESDM_DRNG_INIT_SEED_SIZE_BITS,
		       eb_es.e_bits);

		if (esdm_axt_blocks(&ref, block + used, left, exp, reqlen)) {
			printf("Strength: the reference XDRBG-256 failed\n");
			ret = 1;
			break;
		}
		if (memcmp(eb_es.e, exp, reqlen)) {
			printf("Strength: the output of request %u is not that of XDRBG-256 reseeded with the block, generating at most %u bits per reseed\n",
			       n, ESDM_AXT_STRENGTH_BITS);
			ret = 1;
		}
		if (eb_es.e_bits !=
		    (uint32_t)((left < reqlen ? left : reqlen) << 3)) {
			printf("Strength: request %u is credited with %u bits with %zu bits in the block\n",
			       n, eb_es.e_bits, left << 3);
			ret = 1;
		}
		used += left < reqlen ? left : reqlen;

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
	memset(block, 0, sizeof(block));
	return ret;
}

/*
 * The accounting of the input hash: an insert whose entropy is below its
 * length is not cut and yields its entropy less the oversampling; the pool
 * never reports more than its blocks hold, whatever is inserted; and a credit
 * given later is for the data the XDRBG absorbed without credit, which takes
 * the way of an insert.
 */
static int esdm_axt_accounting(struct esdm_es_cb *aux, const uint8_t *seed)
{
	static const uint8_t stir[] = "data without entropy";
	static uint8_t flood[(ESDM_NUM_AUX_BLOCKS + 2) * (ESDM_AXT_BLOCK + 8)];
	const uint32_t osr = esdm_axt_osr();
	uint32_t avail;
	int ret = 0;

	if (aux->init()) {
		printf("Auxiliary pool initialization failed\n");
		return 1;
	}

	/* 300 bits in 64 bytes: one insert, not cut */
	if (esdm_pool_insert_aux(seed, ESDM_AXT_SEEDLEN, 300)) {
		printf("Accounting: insert failed\n");
		ret = 1;
	}
	avail = esdm_get_aux_ent();
	if (avail != 300 - osr) {
		printf("Accounting: 300 bits inserted, %u available, expected %u\n",
		       avail, 300 - osr);
		ret = 1;
	}

	/* More than the pool holds: it reports what its blocks hold */
	memset(flood, 0x5a, sizeof(flood));
	if (esdm_pool_insert_aux(flood, sizeof(flood),
				 (uint32_t)(sizeof(flood) << 3))) {
		printf("Accounting: insert of more than the pool holds failed\n");
		ret = 1;
	}
	avail = esdm_get_aux_ent();
	if (avail != esdm_avail_poolsize_aux() ||
	    avail != ESDM_NUM_AUX_BLOCKS * ESDM_AXT_BLOCK_BITS) {
		printf("Accounting: a full pool reports %u bits, its size is %u bits, %u blocks\n",
		       avail, esdm_avail_poolsize_aux(), ESDM_NUM_AUX_BLOCKS);
		ret = 1;
	}

	/* No credit left after the entropy was set to zero */
	esdm_pool_set_entropy(0);
	if (esdm_get_aux_ent()) {
		printf("Accounting: %u bits available after the reset\n",
		       esdm_get_aux_ent());
		ret = 1;
	}
	aux->fini();

	/* A later credit without data in the XDRBG is not given */
	if (aux->init()) {
		printf("Auxiliary pool initialization failed\n");
		return 1;
	}
	esdm_pool_add_entropy(256);
	if (esdm_get_aux_ent()) {
		printf("Accounting: %u bits credited to a pool without data\n",
		       esdm_get_aux_ent());
		ret = 1;
	}
	/* With data, it is given less the oversampling */
	if (esdm_pool_insert_aux(stir, sizeof(stir), 0)) {
		printf("Accounting: insert of data without entropy failed\n");
		ret = 1;
	}
	esdm_pool_add_entropy(256);
	avail = esdm_get_aux_ent();
	if (avail != 256 - osr) {
		printf("Accounting: a later credit of 256 bits gives %u bits, expected %u\n",
		       avail, 256 - osr);
		ret = 1;
	}

	/*
	 * The data without credit went into one state of the XDRBG, which is
	 * 512 bits: 256 bits of credit are left for them and no more.
	 */
	esdm_pool_add_entropy(512);
	avail = esdm_get_aux_ent();
	if (avail != 512 - osr) {
		printf("Accounting: credits of 256 and 512 bits give %u bits, expected %u\n",
		       avail, 512 - osr);
		ret = 1;
	}
	esdm_pool_add_entropy(64);
	if (esdm_get_aux_ent() != avail) {
		printf("Accounting: credit beyond the state of the XDRBG: %u bits\n",
		       esdm_get_aux_ent());
		ret = 1;
	}

	if (!ret)
		printf("Accounting: oversampling of %u bits spent once\n", osr);

	aux->fini();
	return ret;
}

/*
 * Inserts whose entropy is below their length fill the pool up to its size
 * as well: the input hash is not closed early for them, which would leave
 * short blocks behind and the pool below the write wakeup threshold for good.
 */
static int esdm_axt_partial_fill(struct esdm_es_cb *aux, const uint8_t *seed)
{
	const uint32_t full = ESDM_NUM_AUX_BLOCKS * ESDM_AXT_BLOCK_BITS;
	unsigned int i;
	int ret = 0;

	if (aux->init()) {
		printf("Auxiliary pool initialization failed\n");
		return 1;
	}

	for (i = 0; i < 4 * (ESDM_NUM_AUX_BLOCKS + 1); i++) {
		if (esdm_pool_insert_aux(seed, ESDM_AXT_SEEDLEN, 300)) {
			printf("Partial fill: insert failed\n");
			ret = 1;
			break;
		}
	}

	if (esdm_get_aux_ent() != full) {
		printf("Partial fill: %u of %u bits after %u inserts of 300 bits\n",
		       esdm_get_aux_ent(), full, i);
		ret = 1;
	}

	if (!ret)
		printf("Partial fill: inserts of 300 bits fill the pool to %u bits\n",
		       full);

	aux->fini();
	return ret;
}

/*
 * Fresh entropy overwrites the oldest block: with every block in use, one
 * more message of the input hash becomes a block and the first one is gone.
 * The pool stays full, and the next request is seeded from the second
 * message.
 */
static int esdm_axt_overwrite(struct esdm_es_cb *aux, const uint8_t *seed)
{
	const uint32_t full = ESDM_NUM_AUX_BLOCKS * ESDM_AXT_BLOCK_BITS;
	const size_t msglen = (ESDM_AXT_BLOCK_BITS + esdm_axt_osr()) >> 3;
	struct esdm_xdrbg ref = { 0 };
	struct entropy_es eb_es;
	uint8_t msg[ESDM_AXT_BLOCK + 8], second[ESDM_AXT_BLOCK + 8];
	uint8_t block[ESDM_AXT_BLOCK], exp[ESDM_AXT_OUTLEN];
	unsigned int i;
	size_t j;
	int ret = 0;

	if (esdm_xdrbg_alloc(&ref)) {
		printf("Overwrite: no XDRBG-256 for the reference\n");
		return 1;
	}
	if (aux->init()) {
		printf("Auxiliary pool initialization failed\n");
		esdm_xdrbg_zero_free(&ref);
		return 1;
	}

	/* One message more than there are blocks, each one different */
	for (i = 0; i <= ESDM_NUM_AUX_BLOCKS; i++) {
		for (j = 0; j < msglen; j++)
			msg[j] = (uint8_t)(seed[j % ESDM_AXT_SEEDLEN] ^
					   (i + 1));
		if (i == 1)
			memcpy(second, msg, msglen);
		if (esdm_pool_insert_aux(msg, msglen,
					 (uint32_t)(msglen << 3))) {
			printf("Overwrite: insert %u failed\n", i);
			ret = 1;
			goto out;
		}
	}
	if (esdm_get_aux_ent() != full) {
		printf("Overwrite: %u bits available, expected %u\n",
		       esdm_get_aux_ent(), full);
		ret = 1;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	aux->get_ent(&eb_es, ESDM_AXT_OUTLEN << 3);
	if (esdm_axt_hash(second, msglen, block) ||
	    esdm_axt_blocks(&ref, block, sizeof(block), exp, sizeof(exp))) {
		printf("Overwrite: the reference failed\n");
		ret = 1;
		goto out;
	}
	if (eb_es.e_bits != (ESDM_AXT_OUTLEN << 3) ||
	    memcmp(eb_es.e, exp, sizeof(exp))) {
		printf("Overwrite: the output is not seeded from the second message: the oldest block was kept\n");
		ret = 1;
	} else {
		printf("Overwrite: the oldest block was replaced\n");
	}

out:
	aux->fini();
	esdm_xdrbg_zero_free(&ref);
	memset(block, 0, sizeof(block));
	return ret;
}

static void esdm_axt_sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000,
			       .tv_nsec = (ms % 1000) * 1000000 };

	nanosleep(&ts, NULL);
}

/*
 * Retirement: a block is delivered while it is younger than the maximum age
 * less the fuzz offset of at most one eighth, and is retired once it is older
 * than the maximum age: its credit is gone, and so is that of the input hash.
 * The times are full seconds, so a block of 4 s, which has no fuzz offset, is
 * retired between 3 s and 4 s after its first data.
 */
static int esdm_axt_retire(struct esdm_es_cb *aux, const uint8_t *seed)
{
	const uint32_t osr = esdm_axt_osr();
	const size_t msglen = (ESDM_AXT_BLOCK_BITS + osr) >> 3;
	struct entropy_es eb_es;
	int ret = 0;

	esdm_aux_block_max_age_set(4);
	if (aux->init()) {
		printf("Auxiliary pool initialization failed\n");
		return 1;
	}

	/* One block, and 128 bits left in the input hash */
	if (esdm_pool_insert_aux(seed, msglen + 16,
				 (uint32_t)((msglen + 16) << 3))) {
		printf("Retire: insert failed\n");
		ret = 1;
		goto out;
	}

	/* 2 s: before the earliest time a block of 4 s is retired */
	esdm_axt_sleep_ms(2000);
	memset(&eb_es, 0, sizeof(eb_es));
	aux->get_ent(&eb_es, 128);
	if (eb_es.e_bits != 128) {
		printf("Retire: %u of 128 bits credited before the maximum age\n",
		       eb_es.e_bits);
		ret = 1;
	}

	/*
	 * 4.2 s: past the maximum age. The reader of the available entropy
	 * tells so on its own, with no operation on the pool before it.
	 */
	esdm_axt_sleep_ms(2200);
	if (esdm_get_aux_ent()) {
		printf("Retire: %u bits reported past the maximum age\n",
		       esdm_get_aux_ent());
		ret = 1;
	}
	memset(&eb_es, 0, sizeof(eb_es));
	aux->get_ent(&eb_es, ESDM_AXT_STRENGTH_BITS);
	if (eb_es.e_bits) {
		printf("Retire: %u bits credited past the maximum age\n",
		       eb_es.e_bits);
		ret = 1;
	}
	if (esdm_get_aux_ent()) {
		printf("Retire: %u bits available past the maximum age\n",
		       esdm_get_aux_ent());
		ret = 1;
	}

	/* Data inserted now is young again */
	if (esdm_pool_insert_aux(seed, msglen, (uint32_t)(msglen << 3))) {
		printf("Retire: insert after the retirement failed\n");
		ret = 1;
	}
	memset(&eb_es, 0, sizeof(eb_es));
	aux->get_ent(&eb_es, ESDM_AXT_STRENGTH_BITS);
	if (eb_es.e_bits != ESDM_AXT_STRENGTH_BITS) {
		printf("Retire: %u bits credited from a new block\n",
		       eb_es.e_bits);
		ret = 1;
	}

	if (!ret)
		printf("Retire: blocks and input hash retired by their age\n");

out:
	aux->fini();
	esdm_aux_block_max_age_set(ESDM_AUX_BLOCK_MAX_AGE);
	return ret;
}

/*
 * Fuzz of the retirement: with a maximum age of 16 s, a block is retired 0,
 * 1 or 2 full seconds early. All blocks of the pool are filled at once. They
 * are all there 12.5 s later - before 16 s less the fuzz, less the second the
 * clock of full seconds may be ahead - and all gone after 17.2 s. The seconds
 * in between at which entropy was retired are printed and not checked: the
 * fuzz is random, and with one block there is nothing to spread.
 */
static int esdm_axt_retire_fuzz(struct esdm_es_cb *aux, const uint8_t *seed)
{
	const uint32_t osr = esdm_axt_osr();
	const size_t msglen = (ESDM_AXT_BLOCK_BITS + osr) >> 3;
	const uint32_t full = ESDM_NUM_AUX_BLOCKS * ESDM_AXT_BLOCK_BITS;
	uint32_t avail, last;
	unsigned int i, ms;
	int ret = 0;

	esdm_aux_block_max_age_set(16);
	if (aux->init()) {
		printf("Auxiliary pool initialization failed\n");
		return 1;
	}

	for (i = 0; i < ESDM_NUM_AUX_BLOCKS; i++) {
		if (esdm_pool_insert_aux(seed, msglen,
					 (uint32_t)(msglen << 3))) {
			printf("Fuzz: insert failed\n");
			ret = 1;
			goto out;
		}
	}

	esdm_axt_sleep_ms(12500);
	avail = esdm_get_aux_ent();
	if (avail != full) {
		printf("Fuzz: %u of %u bits left 12.5 s after the insert\n",
		       avail, full);
		ret = 1;
	}

	last = avail;
	for (ms = 12500; ms < 17200; ms += 100) {
		esdm_axt_sleep_ms(100);
		avail = esdm_get_aux_ent();
		if (avail != last)
			printf("Fuzz: %u bits retired after %u.%u s\n",
			       last - avail, (ms + 100) / 1000,
			       ((ms + 100) % 1000) / 100);
		last = avail;
	}

	if (avail) {
		printf("Fuzz: %u bits left 17.2 s after the insert\n", avail);
		ret = 1;
	}

	if (!ret)
		printf("Fuzz: %u blocks retired within the fuzz before the maximum age\n",
		       (uint32_t)ESDM_NUM_AUX_BLOCKS);

out:
	aux->fini();
	esdm_aux_block_max_age_set(ESDM_AUX_BLOCK_MAX_AGE);
	return ret;
}

static int esdm_axt_all(struct esdm_es_cb *aux, const uint8_t *seed)
{
	int ret = 0;

	ret += esdm_axt_kat(aux, seed, false);
	ret += esdm_axt_kat(aux, seed, true);
	ret += esdm_axt_strength(aux, seed);
	ret += esdm_axt_accounting(aux, seed);
	ret += esdm_axt_partial_fill(aux, seed);
	ret += esdm_axt_overwrite(aux, seed);
	return ret;
}

int main(int argc, char *argv[])
{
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

	/* Without the SP800-90C oversampling, and with it where it is built */
	esdm_config_force_fips_set(esdm_config_force_fips_disabled);
	ret += esdm_axt_all(aux, seed);
	esdm_config_force_fips_set(esdm_config_force_sp80090c_enabled);
	ret += esdm_axt_all(aux, seed);
	esdm_config_force_fips_set(esdm_config_force_fips_unset);

	ret += esdm_axt_retire(aux, seed);
	ret += esdm_axt_retire_fuzz(aux, seed);

	return ret;
}
