/*
 * Test the auxiliary pool with a failing XOF
 *
 * The known-answer test of its XDRBG fails with an XOF that fails or delivers
 * wrong output.
 *
 * When the XDRBG of an extraction fails, it drops its state and takes the
 * seed of a new instantiation from the next insert on - and with it drops
 * everything it absorbed, the bits of the blocks taken for the failed output
 * among them. Their entropy is gone and must not be handed back to the pool:
 * the next extraction would be credited with entropy it never sees. The
 * blocks that were not used for the failed output keep their credit.
 *
 * Driven through the entropy source callbacks without the rest of the ESDM, so
 * that no reseed running in the background takes the pool's entropy away
 * between the steps.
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
#include "esdm_xdrbg.h"
#include "helper.h"

static struct esdm_xof_cb esdm_ahf_xof_cb;
static int (*esdm_ahf_xof_final_real)(void *xof, uint8_t *out, size_t outlen);
static bool esdm_ahf_fail, esdm_ahf_corrupt;

/*
 * The default XOF, except that its final operation fails, or delivers output
 * off by a bit, on demand
 */
static int esdm_ahf_xof_final(void *xof, uint8_t *out, size_t outlen)
{
	int ret;

	if (esdm_ahf_fail)
		return -EFAULT;
	ret = esdm_ahf_xof_final_real(xof, out, outlen);
	if (!ret && esdm_ahf_corrupt && outlen)
		out[outlen - 1] ^= 0x01;
	return ret;
}

/* The known-answer test of the XDRBG tells a broken XOF */
static int esdm_ahf_selftest(void)
{
	int ret = 0;

	if (esdm_xdrbg_selftest()) {
		printf("XDRBG self test fails with an intact XOF\n");
		ret = 1;
	}

	esdm_ahf_fail = true;
	if (!esdm_xdrbg_selftest()) {
		printf("XDRBG self test passes with a failing XOF\n");
		ret = 1;
	}
	esdm_ahf_fail = false;

	esdm_ahf_corrupt = true;
	if (!esdm_xdrbg_selftest()) {
		printf("XDRBG self test passes with a corrupting XOF\n");
		ret = 1;
	}
	esdm_ahf_corrupt = false;

	if (!ret)
		printf("XDRBG self test tells a broken XOF\n");
	return ret;
}

static int esdm_ahf_insert(void)
{
	uint8_t data[ESDM_DRNG_INIT_SEED_SIZE_BYTES];

	memset(data, 0x5a, sizeof(data));
	return esdm_pool_insert_aux(data, sizeof(data),
				    ESDM_DRNG_INIT_SEED_SIZE_BITS);
}

int main(int argc, char *argv[])
{
	const struct esdm_xof_cb *xof_cb = esdm_default_xof_cb;
	struct esdm_es_cb *aux = esdm_es[esdm_ext_es_aux];
	struct entropy_es eb_es;
	uint32_t avail, before, left;
	int ret;

	(void)argc;
	(void)argv;

	esdm_logger_set_verbosity(LOGGER_DEBUG);

	esdm_ahf_xof_cb = *xof_cb;
	esdm_ahf_xof_final_real = xof_cb->xof_final;
	esdm_ahf_xof_cb.xof_final = esdm_ahf_xof_final;
	esdm_default_xof_cb = &esdm_ahf_xof_cb;

	if (esdm_ahf_selftest()) {
		ret = 1;
		goto out;
	}

	ret = aux->init();
	if (ret) {
		printf("Auxiliary pool initialization failed: %d\n", ret);
		goto out;
	}

	ret = esdm_ahf_insert();
	if (ret) {
		printf("Insert into the auxiliary pool failed: %d\n", ret);
		goto fini;
	}

	before = aux->curr_entropy(0);
	if (!before) {
		printf("Auxiliary pool credited no entropy for the insert\n");
		ret = 1;
		goto fini;
	}

	/* An extraction whose XDRBG fails */
	esdm_ahf_fail = true;
	memset(&eb_es, 0, sizeof(eb_es));
	aux->get_ent(&eb_es, ESDM_DRNG_INIT_SEED_SIZE_BITS);
	esdm_ahf_fail = false;

	if (eb_es.e_bits) {
		printf("Failed extraction credited with %u bits\n",
		       eb_es.e_bits);
		ret = 1;
	}

	/*
	 * The first output of at most 256 bits failed: the bits taken from the
	 * pool for it are gone. What the pool holds beyond them was not
	 * touched by the failure and keeps its credit.
	 */
	left = before - min_uint32(before, ESDM_XDRBG_SECURITY_STRENGTH_BITS);
	avail = aux->curr_entropy(0);
	if (avail != left) {
		printf("Auxiliary pool reports %u bits after the failed extraction of %u bits, expected %u\n",
		       avail, before, left);
		ret = 1;
	}

	/*
	 * The XDRBG holds no data now, so there is nothing RNDADDTOENTCNT
	 * could credit: no extraction would deliver it, and the next insert
	 * would have it handed out for its data.
	 */
	esdm_pool_add_entropy(64);
	avail = esdm_get_aux_ent();
	if (avail != left) {
		printf("Auxiliary pool without a state of its XDRBG was credited: %u bits instead of %u\n",
		       avail, left);
		ret = 1;
	}

	/* The next insert begins a new instantiation, credited from then on */
	if (esdm_ahf_insert()) {
		printf("Insert after the failed extraction failed\n");
		ret = 1;
		goto fini;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	aux->get_ent(&eb_es, ESDM_DRNG_INIT_SEED_SIZE_BITS);
	if (!eb_es.e_bits) {
		printf("Auxiliary pool delivered no entropy after its recovery\n");
		ret = 1;
	}

	/*
	 * The same after a re-initialization, as esdm_reinit() does it: the
	 * pool has a new XOF context and no state until the next insert.
	 */
	if (aux->init()) {
		printf("Auxiliary pool re-initialization failed\n");
		ret = 1;
		goto fini;
	}

	esdm_pool_add_entropy(64);
	avail = esdm_get_aux_ent();
	if (avail) {
		printf("Auxiliary pool was credited %u bits after its re-initialization\n",
		       avail);
		ret = 1;
	}

	/* An insert without entropy gives the pool a state, and no credit */
	if (esdm_pool_insert_aux((const uint8_t *)"stir", 4, 0)) {
		printf("Insert after the re-initialization failed\n");
		ret = 1;
		goto fini;
	}

	avail = esdm_get_aux_ent();
	if (avail) {
		printf("Refused credit of %u bits came back with the next insert\n",
		       avail);
		ret = 1;
	}

	/*
	 * Now the credit is taken. The whole pool is credited, as the pool
	 * reports its entropy less the oversampling, which may be 64 bits.
	 */
	esdm_pool_add_entropy(esdm_get_digestsize());
	if (!esdm_get_aux_ent()) {
		printf("Auxiliary pool with a state took no credit\n");
		ret = 1;
	}

	if (!ret)
		printf("Auxiliary pool keeps no credit for discarded data\n");

fini:
	aux->fini();
out:
	esdm_default_xof_cb = xof_cb;
	return ret;
}
