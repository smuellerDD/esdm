/*
 * Test the auxiliary pool with a failing input hash
 *
 * The input hash of the auxiliary pool is the hash of the ESDM,
 * esdm_default_hash_cb. The test wraps it and lets single operations fail:
 *
 * - A hash with a digest below 64 bytes is refused at the initialization.
 * - A failing update loses what the input hash held, with its credit; the
 *   insert reports the error, and the next insert is credited again.
 * - A failing finalization at an extraction loses the data of the input hash
 *   with their credit; the pool still delivers output, credited with 0 bits.
 * - A hash that cannot be initialized for a new message is released: the pool
 *   credits no data and fails its self test until it is initialized again.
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

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esdm.h"
#include "esdm_crypto.h"
#include "esdm_definitions.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_mgr.h"
#include "esdm_logger.h"

/* The hash of the ESDM, wrapped: single operations fail on demand */
static struct esdm_hash_cb esdm_ahh_cb;
static const struct esdm_hash_cb *esdm_ahh_real;
static bool esdm_ahh_fail_init, esdm_ahh_fail_update, esdm_ahh_fail_final,
	esdm_ahh_short_digest;

static uint32_t esdm_ahh_digestsize(void *hash)
{
	return esdm_ahh_short_digest ? 32 : esdm_ahh_real->hash_digestsize(hash);
}

static int esdm_ahh_init(void *hash)
{
	return esdm_ahh_fail_init ? -EFAULT : esdm_ahh_real->hash_init(hash);
}

static int esdm_ahh_update(void *hash, const uint8_t *inbuf, size_t inbuflen)
{
	return esdm_ahh_fail_update ?
		       -EFAULT :
		       esdm_ahh_real->hash_update(hash, inbuf, inbuflen);
}

static int esdm_ahh_final(void *hash, uint8_t *digest)
{
	return esdm_ahh_fail_final ? -EFAULT :
				     esdm_ahh_real->hash_final(hash, digest);
}

/* Oversampling of the input hash in bits */
static uint32_t esdm_ahh_osr(void)
{
#ifdef ESDM_AUX_INPUT_HAS_FULL_ENTROPY
	return 0;
#else
	return esdm_compress_osr();
#endif
}

/* 32 bytes credited with 256 bits: they stay in the input hash */
static int esdm_ahh_insert(void)
{
	uint8_t data[32];

	memset(data, 0x5a, sizeof(data));
	return esdm_pool_insert_aux(data, sizeof(data), 256);
}

static bool esdm_ahh_all_zero(const uint8_t *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (buf[i])
			return false;
	}
	return true;
}

/* A digest below 64 bytes: the pool does not initialize */
static int esdm_ahh_test_digestsize(struct esdm_es_cb *aux)
{
	int ret;

	esdm_ahh_short_digest = true;
	ret = aux->init();
	esdm_ahh_short_digest = false;

	if (!ret) {
		printf("Digest size: a hash with 32 bytes of digest was accepted\n");
		aux->fini();
		return 1;
	}
	if (!aux->selftest()) {
		printf("Digest size: self test passes without an input hash\n");
		aux->fini();
		return 1;
	}
	aux->fini();

	printf("Digest size: a hash with 32 bytes of digest is refused (%d)\n",
	       ret);
	return 0;
}

/* A failing update: the insert fails, nothing is credited, the next one is */
static int esdm_ahh_test_update(struct esdm_es_cb *aux)
{
	int ret = 0, rc;

	if (aux->init()) {
		printf("Update: initialization failed\n");
		return 1;
	}

	esdm_ahh_fail_update = true;
	rc = esdm_ahh_insert();
	esdm_ahh_fail_update = false;

	if (!rc) {
		printf("Update: insert with a failing hash reported success\n");
		ret = 1;
	}
	if (esdm_get_aux_ent()) {
		printf("Update: %u bits credited with a failing hash\n",
		       esdm_get_aux_ent());
		ret = 1;
	}

	if (esdm_ahh_insert() || !esdm_get_aux_ent()) {
		printf("Update: the insert after the failure was not credited\n");
		ret = 1;
	}

	aux->fini();
	if (!ret)
		printf("Update: failure reported, no credit, next insert credited\n");
	return ret;
}

/* A failing finalization: output without credit, the credit is gone */
static int esdm_ahh_test_final(struct esdm_es_cb *aux)
{
	struct entropy_es eb_es;
	int ret = 0;

	if (aux->init()) {
		printf("Final: initialization failed\n");
		return 1;
	}
	if (esdm_ahh_insert() || !esdm_get_aux_ent()) {
		printf("Final: insert was not credited\n");
		ret = 1;
		goto out;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	esdm_ahh_fail_final = true;
	aux->get_ent(&eb_es, 256);
	esdm_ahh_fail_final = false;

	if (eb_es.e_bits) {
		printf("Final: %u bits credited with a failing hash\n",
		       eb_es.e_bits);
		ret = 1;
	}
	if (esdm_ahh_all_zero(eb_es.e, 32)) {
		printf("Final: no output delivered\n");
		ret = 1;
	}
	if (esdm_get_aux_ent()) {
		printf("Final: %u bits left after the data were lost\n",
		       esdm_get_aux_ent());
		ret = 1;
	}

	if (esdm_ahh_insert() || !esdm_get_aux_ent()) {
		printf("Final: the insert after the failure was not credited\n");
		ret = 1;
	}

out:
	aux->fini();
	if (!ret)
		printf("Final: output without credit, next insert credited\n");
	return ret;
}

/* A hash that cannot start a new message: released until the next init */
static int esdm_ahh_test_init(struct esdm_es_cb *aux)
{
	struct entropy_es eb_es;
	int ret = 0;

	if (aux->init()) {
		printf("Init: initialization failed\n");
		return 1;
	}
	if (esdm_ahh_insert()) {
		printf("Init: insert failed\n");
		ret = 1;
		goto out;
	}

	/*
	 * An extraction closes the input hash into a block and starts a new
	 * message of it, which fails: the block is delivered all the same
	 */
	memset(&eb_es, 0, sizeof(eb_es));
	esdm_ahh_fail_init = true;
	aux->get_ent(&eb_es, 256);
	esdm_ahh_fail_init = false;
	/* With oversampling (SP800-90C), the block is credited less of it */
	if (eb_es.e_bits != 256 - esdm_ahh_osr()) {
		printf("Init: %u of %u bits credited from the closed block\n",
		       eb_es.e_bits, 256 - esdm_ahh_osr());
		ret = 1;
	}

	if (!aux->selftest()) {
		printf("Init: self test passes without an input hash\n");
		ret = 1;
	}

	/* Data with entropy are taken, as data without credit */
	if (esdm_ahh_insert()) {
		printf("Init: insert without an input hash failed\n");
		ret = 1;
	}
	if (esdm_get_aux_ent()) {
		printf("Init: %u bits credited without an input hash\n",
		       esdm_get_aux_ent());
		ret = 1;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	aux->get_ent(&eb_es, 256);
	if (eb_es.e_bits || esdm_ahh_all_zero(eb_es.e, 32)) {
		printf("Init: expected output with 0 bits, got %u bits\n",
		       eb_es.e_bits);
		ret = 1;
	}

	/* The next initialization of the pool brings the input hash back */
	if (aux->init() || aux->selftest()) {
		printf("Init: the pool did not recover with its initialization\n");
		ret = 1;
		goto out;
	}
	if (esdm_ahh_insert() || !esdm_get_aux_ent()) {
		printf("Init: the insert after the recovery was not credited\n");
		ret = 1;
	}

out:
	aux->fini();
	if (!ret)
		printf("Init: no credit without an input hash, recovered by init\n");
	return ret;
}

int main(int argc, char *argv[])
{
	struct esdm_es_cb *aux = esdm_es[esdm_ext_es_aux];
	int ret = 0;

	(void)argc;
	(void)argv;

	esdm_logger_set_verbosity(LOGGER_DEBUG);

	esdm_ahh_real = esdm_default_hash_cb;
	esdm_ahh_cb = *esdm_ahh_real;
	esdm_ahh_cb.hash_digestsize = esdm_ahh_digestsize;
	esdm_ahh_cb.hash_init = esdm_ahh_init;
	esdm_ahh_cb.hash_update = esdm_ahh_update;
	esdm_ahh_cb.hash_final = esdm_ahh_final;
	esdm_default_hash_cb = &esdm_ahh_cb;

	ret += esdm_ahh_test_digestsize(aux);
	ret += esdm_ahh_test_update(aux);
	ret += esdm_ahh_test_final(aux);
	ret += esdm_ahh_test_init(aux);

	esdm_default_hash_cb = esdm_ahh_real;
	return ret;
}
