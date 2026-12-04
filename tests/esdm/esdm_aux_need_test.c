/*
 * Test the need for entropy the auxiliary pool publishes
 *
 * The need for entropy is published in the status segment
 * (esdm_shm_status_set_need_entropy()), where the writers of entropy read it.
 * It has to follow the entropy of the auxiliary pool where this entropy
 * falls without an insert or an extraction:
 *
 * - blocks reach their maximum age, and esdm_pool_add_entropy() drops them
 *   but credits nothing;
 * - blocks reach their maximum age, and nothing operates on the pool: the
 *   round of the ES monitor publishes the need;
 * - the input hash fails while data without entropy are inserted, and loses
 *   its credit.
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
#include <sys/ipc.h>
#include <sys/shm.h>
#include <time.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_crypto.h"
#include "esdm_definitions.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_aux.h"
#include "esdm_es_mgr.h"
#include "esdm_logger.h"
#include "esdm_rpc_service.h"

#define ESDM_ANT_BLOCK_BITS 512
#define ESDM_ANT_MAX_AGE_S 2

/* The hash of the ESDM, wrapped: its update fails on demand */
static struct esdm_hash_cb esdm_ant_cb;
static const struct esdm_hash_cb *esdm_ant_real;
static bool esdm_ant_fail_update;

static int esdm_ant_update(void *hash, const uint8_t *inbuf, size_t inbuflen)
{
	return esdm_ant_fail_update ?
		       -EFAULT :
		       esdm_ant_real->hash_update(hash, inbuf, inbuflen);
}

/* The status segment, as a reader sees it */
static const struct esdm_shm_status *esdm_ant_status;

static bool esdm_ant_need(void)
{
	return atomic_load(&((struct esdm_shm_status *)esdm_ant_status)
				    ->need_entropy);
}

/* Oversampling of the input hash in bits */
static uint32_t esdm_ant_osr(void)
{
#ifdef ESDM_AUX_INPUT_HAS_FULL_ENTROPY
	return 0;
#else
	return esdm_compress_osr();
#endif
}

static void esdm_ant_sleep(unsigned int seconds)
{
	struct timespec ts = { .tv_sec = seconds };

	nanosleep(&ts, NULL);
}

/*
 * Fill all blocks: one message of the input hash with full entropy per
 * block, so that the input hash is left empty. The need is off then.
 */
static int esdm_ant_fill(struct esdm_es_cb *aux, const char *name)
{
	uint8_t data[(ESDM_ANT_BLOCK_BITS + 64) >> 3];
	const uint32_t msg_bits = ESDM_ANT_BLOCK_BITS + esdm_ant_osr();
	uint32_t i;

	esdm_pool_set_entropy(0);
	for (i = 0; i < aux->max_entropy() / ESDM_ANT_BLOCK_BITS; i++) {
		memset(data, (int)(0x30 + i), sizeof(data));
		if (esdm_pool_insert_aux(data, msg_bits >> 3, msg_bits)) {
			printf("%s: insert failed\n", name);
			return 1;
		}
	}

	if (esdm_get_aux_ent() != aux->max_entropy() || esdm_ant_need()) {
		printf("%s: %u of %u bits after the fill, need %d\n", name,
		       esdm_get_aux_ent(), aux->max_entropy(),
		       esdm_ant_need());
		return 1;
	}
	return 0;
}

/* A later credit that drops outdated blocks and credits nothing */
static int esdm_ant_test_add(struct esdm_es_cb *aux)
{
	if (esdm_ant_fill(aux, "Add"))
		return 1;

	esdm_ant_sleep(ESDM_ANT_MAX_AGE_S + 2);
	esdm_pool_add_entropy(64);

	if (!esdm_ant_need()) {
		printf("Add: blocks dropped by their age, need not published\n");
		return 1;
	}
	printf("Add: need published after a credit that dropped the blocks\n");
	return 0;
}

/* Outdated blocks and no operation: the round of the ES monitor */
static int esdm_ant_test_monitor(struct esdm_es_cb *aux)
{
	if (esdm_ant_fill(aux, "Monitor"))
		return 1;

	esdm_ant_sleep(ESDM_ANT_MAX_AGE_S + 2);
	if (!aux->monitor_es) {
		printf("Monitor: the auxiliary pool has no round of the ES monitor\n");
		return 1;
	}
	aux->monitor_es();

	if (!esdm_ant_need()) {
		printf("Monitor: blocks outdated, need not published\n");
		return 1;
	}
	printf("Monitor: need published by the round of the ES monitor\n");
	return 0;
}

/* Data without entropy and a failing input hash: its credit is lost */
static int esdm_ant_test_stir(void)
{
	static const uint8_t data[64] = { 0x55 };
	const uint32_t wakeup = esdm_get_write_wakeup_bits();
	int ret = 0;

	esdm_pool_set_entropy(0);
	esdm_set_write_wakeup_bits(128);

	/* 256 bits in the input hash, above the threshold: no need */
	if (esdm_pool_insert_aux(data, sizeof(data), 256) || esdm_ant_need()) {
		printf("Stir: %u bits in the input hash, need %d\n",
		       esdm_get_aux_ent(), esdm_ant_need());
		ret = 1;
		goto out;
	}

	esdm_ant_fail_update = true;
	if (!esdm_pool_insert_aux(data, sizeof(data), 0)) {
		printf("Stir: the failure of the input hash is not reported\n");
		ret = 1;
	}
	esdm_ant_fail_update = false;

	if (!esdm_ant_need()) {
		printf("Stir: credit of the input hash lost, need not published\n");
		ret = 1;
	} else {
		printf("Stir: need published after the input hash failed\n");
	}

out:
	esdm_set_write_wakeup_bits(wakeup);
	return ret;
}

int main(int argc, char *argv[])
{
	struct esdm_es_cb *aux = esdm_es[esdm_ext_es_aux];
	int shmid, ret = 0;

	(void)argc;
	(void)argv;

	esdm_logger_set_verbosity(LOGGER_DEBUG);

	esdm_ant_real = esdm_default_hash_cb;
	esdm_ant_cb = *esdm_ant_real;
	esdm_ant_cb.hash_update = esdm_ant_update;
	esdm_default_hash_cb = &esdm_ant_cb;

	/*
	 * Without esdm_init_monitor(): no thread operates on the pool. The
	 * DRNGs count as fully seeded, so that no seeding draws from it.
	 */
	if (esdm_init()) {
		printf("esdm_init() failed, skipping\n");
		return 77;
	}
	esdm_force_fully_seeded_all_drbgs();

	shmid = shmget(esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS),
		       sizeof(struct esdm_shm_status), 0);
	esdm_ant_status = shmid < 0 ? (void *)-1 :
				      shmat(shmid, NULL, SHM_RDONLY);
	if (esdm_ant_status == (void *)-1) {
		printf("cannot attach the status segment, skipping\n");
		esdm_fini();
		return 77;
	}

	esdm_aux_block_max_age_set(ESDM_ANT_MAX_AGE_S);
	ret += esdm_ant_test_add(aux);
	ret += esdm_ant_test_monitor(aux);
	esdm_aux_block_max_age_set(ESDM_AUX_BLOCK_MAX_AGE);
	ret += esdm_ant_test_stir();

	shmdt(esdm_ant_status);
	esdm_fini();
	esdm_default_hash_cb = esdm_ant_real;
	return ret;
}
