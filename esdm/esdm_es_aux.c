/*
 * ESDM Slow Entropy Source: Auxiliary entropy pool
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

#include <assert.h>
#include <errno.h>
#include <json-c/json.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "config.h"
#include "build_bug_on.h"
#include "esdm.h"
#include "esdm_crypto.h"
#include "esdm_definitions.h"
#include "esdm_es_aux.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_mgr.h"
#include "esdm_shm_status.h"
#include "esdm_xdrbg.h"
#include "helper.h"
#include "memset_secure.h"
#include "mutex_w.h"
#include "ret_checkers.h"
#include "selftest_kat.h"
#include "visibility.h"
#include "xoshiro_prng.h"

/*
 * This is the auxiliary pool
 *
 * Data flow:
 *
 *   data with     data without entropy
 *   entropy       (no credit) |    |
 *      |      +---------------+    +----------------------+
 *      v      v                                           v
 *   +------------+  digest  +--------------+  seed bits  +-----------+
 *   | input hash | -------> | blocks, FIFO | ----------> | XDRBG-256 | -> out
 *   +------------+          +--------------+             +-----------+
 *
 * 1. Input hash. One running hash - the hash of the ESDM,
 *    esdm_default_hash_cb, with a digest of at least 64 bytes - absorbs the
 *    data inserted with entropy and counts the entropy they are credited
 *    with.
 *
 * 2. Blocks. Once the input hash holds 512 bits of entropy plus the
 *    oversampling, its digest becomes a block of 512 bits with full entropy.
 *    The oversampling is 64 bits in SP800-90C or FIPS mode
 *    (esdm_compress_osr()) and 0 bits otherwise or with the build option
 *    aux-has-full-entropy: a vetted conditioning function that is given 64
 *    bits of entropy more than its output is long delivers full entropy
 *    (SP800-90C section 3.2.2.2, FIPS 140-3 IG D.K resolution 19). The pool
 *    keeps up to ESDM_AUX_BLOCKS blocks (build option num-aux-blocks) and uses
 *    the oldest first.
 *
 *    If an extraction finds the blocks empty, the input hash is closed
 *    early: the block is then only as long as the entropy the input hash
 *    holds, less the oversampling.
 *
 * 3. XDRBG-256 (esdm_xdrbg.h). It produces the output of the pool. For every
 *    chunk of output of at most 256 bits it is reseeded with as many bits
 *    from the blocks and generates the chunk, which is credited with the
 *    entropy of these bits. The oversampling is applied once, at the input
 *    hash, and not again here.
 *
 *    The XDRBG also absorbs all data that get no credit: data inserted
 *    without entropy, and data with entropy that find no room in the input
 *    hash and the blocks. Hence the pool always delivers output; when it is
 *    depleted, the output is credited with 0 bits.
 *
 * Data without credit also go into the input hash, where they wait without
 * credit: if they are credited later (esdm_pool_add_entropy()), the credit of
 * the input hash is raised, and they take the way of credited data. No data
 * flow back from the XDRBG. The XDRBG and the input hash absorb such data led
 * by different strings. Inserting data together with their entropy
 * (esdm_pool_insert_aux()) is the preferred way; the later credit exists for
 * RNDADDTOENTCNT of the kernel's random devices.
 *
 * Retirement. Entropy is not kept forever: a block is wiped when it is older
 * than the maximum age (build option aux-block-max-age, in seconds), counted
 * from the first data that went into it. This bounds the time a local
 * process has to read the block out of the memory of the ESDM through a
 * microarchitectural attack: entropy that waits for a seeding is the secret
 * that stays in place the longest. To avoid that blocks filled by one
 * burst of input are all retired at once, each block is retired earlier by a
 * random number of seconds of at most one eighth of the maximum age, which
 * keeps its life at seven eighths of the maximum age at least. This
 * fuzz comes from a xoshiro PRNG seeded from the random number generator of
 * the operating system. The input hash is emptied at the maximum age. Times
 * are full seconds of the clock that also counts while the system is
 * suspended.
 *
 * Entropy is counted in bits, data in bytes: a block that was closed early
 * may be up to seven bits longer than the entropy it is credited with.
 */

/* The additional input alpha: the name of the pool, see esdm_aux_alpha() */
#define ESDM_AUX_XDRBG_ALPHA "ESDM aux pool"
#define ESDM_AUX_XDRBG_ALPHA_LEN (sizeof(ESDM_AUX_XDRBG_ALPHA) - 1 + 2)

/*
 * Data without credit go into the XDRBG and into the input hash. The two get
 * different messages: each one is led by a string of its own.
 */
#define ESDM_AUX_DOMAIN_XDRBG "ESDM aux pool, data without entropy, XDRBG"
#define ESDM_AUX_DOMAIN_HASH "ESDM aux pool, data without entropy, hash"

/* A block: the first 64 bytes of a digest of the input hash */
#define ESDM_AUX_BLOCK_SIZE 64
#define ESDM_AUX_BLOCK_BITS (ESDM_AUX_BLOCK_SIZE << 3)

/* Number of blocks */
#define ESDM_AUX_BLOCKS ESDM_NUM_AUX_BLOCKS

/* The fuzz offset of a block is at most this share of the maximum age */
#define ESDM_AUX_FUZZ_DIVISOR 8

struct esdm_aux_block {
	/* The digest of the input hash, or its first len bytes */
	uint8_t data[ESDM_AUX_BLOCK_SIZE];
	uint16_t len;

	/* data[0] ... data[off - 1] were handed out already and are wiped */
	uint16_t off;

	/* Entropy of the remaining bytes data[off] ... data[len - 1] in bits */
	uint16_t ent_bits;

	/* Time in seconds at which the block is retired */
	uint64_t retire_s;
};

struct esdm_aux_pool {
	/* The output function, which also absorbs data without entropy */
	struct esdm_xdrbg xdrbg;

	/*
	 * The input hash: the context of hash_cb, which is initialized for a
	 * message whenever it exists, and the entropy of what it absorbed
	 */
	const struct esdm_hash_cb *hash_cb;
	void *hash;
	uint32_t hash_ent_bits;

	/* Time in seconds of the first data in the input hash */
	uint64_t hash_time_s;

	/* The blocks in use: blocks[0] is the oldest */
	struct esdm_aux_block blocks[ESDM_AUX_BLOCKS];
	uint32_t blocks_used;

	/* Entropy of all blocks in bits */
	uint32_t blocks_ent_bits;

	/*
	 * PRNG of the fuzz offsets, seeded from the random number generator
	 * of the operating system - without a seed, blocks get no offset
	 */
	struct xoshiro_state fuzz_prng;
	bool fuzz_seeded;

	/* Did the input hash absorb any data since it was emptied? */
	bool hash_has_data;

	/*
	 * Entropy that may still be credited to the data the input hash
	 * absorbed without credit (esdm_pool_add_entropy()): at most one
	 * block per insert of such data
	 */
	uint32_t creditable_bits;

	/* Oversampling the input hash and the blocks were filled with */
	uint32_t osr_bits;

	/* Serialize all operations on the pool */
	mutex_w_t lock;

	/* Entropy the pool delivers, published for esdm_aux_avail_entropy() */
	atomic_int avail_bits;

	/* Was lock above initialized? Never reset - the lock is not destroyed */
	bool lock_initialized;
};

static struct esdm_aux_pool esdm_aux_pool = { 0 };

/* Maximum age of a block in seconds */
static _Atomic uint32_t esdm_aux_block_max_age = ESDM_AUX_BLOCK_MAX_AGE;

/********************************** Helper ***********************************/

/*
 * Oversampling of the input hash in bits: what a block is given on top of the
 * entropy it is credited with
 */
static uint32_t esdm_aux_osr(void)
{
#ifdef ESDM_AUX_INPUT_HAS_FULL_ENTROPY
	return 0;
#else
	return esdm_compress_osr();
#endif
}

/*
 * Internal: the maximum age is a property of the build (aux-block-max-age).
 * The setter exists for the tests, which cannot wait for the default.
 */
void esdm_aux_block_max_age_set(uint32_t seconds)
{
	atomic_store(&esdm_aux_block_max_age, seconds ? seconds : 1);
}

/*
 * Time in full seconds, counting a suspended system - false without a clock
 */
static bool esdm_aux_now(uint64_t *now_s)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_BOOTTIME, &ts))
		return false;

	*now_s = (uint64_t)ts.tv_sec;
	return true;
}

/*
 * Entropy in bits the input hash can still be credited with: a block and the
 * oversampling, less what it holds. 0 if it is full or does not exist.
 */
static uint32_t esdm_aux_hash_room(const struct esdm_aux_pool *pool)
{
	uint32_t capacity = ESDM_AUX_BLOCK_BITS + pool->osr_bits;

	if (!pool->hash)
		return 0;
	return capacity - min_uint32(pool->hash_ent_bits, capacity);
}

/*
 * Entropy in bits of the block the input hash would be closed into now: what
 * it holds less the oversampling, at most one block
 */
static uint32_t esdm_aux_hash_yield(const struct esdm_aux_pool *pool)
{
	uint32_t bits = pool->hash_ent_bits;

	bits = (bits > pool->osr_bits) ? bits - pool->osr_bits : 0;
	return min_uint32(bits, ESDM_AUX_BLOCK_BITS);
}

/* Publish the entropy the pool delivers. The caller holds the lock. */
static void esdm_aux_update_avail(struct esdm_aux_pool *pool)
{
	uint32_t bits = pool->blocks_ent_bits + esdm_aux_hash_yield(pool);

	atomic_store(&pool->avail_bits,
		     (int)min_uint32(bits,
				     ESDM_AUX_BLOCKS * ESDM_AUX_BLOCK_BITS));
}

/* Release the input hash */
static void esdm_aux_hash_free(struct esdm_aux_pool *pool)
{
	if (pool->hash) {
		pool->hash_cb->hash_desc_zero(pool->hash);
		pool->hash_cb->hash_dealloc(pool->hash);
		pool->hash = NULL;
	}
}

/*
 * Empty the input hash and initialize it for a new message: it is ready for
 * data whenever it exists. A hash that cannot be initialized is released -
 * the pool then has no input hash, credits no data and fails its self test.
 */
static void esdm_aux_hash_reset(struct esdm_aux_pool *pool)
{
	pool->hash_ent_bits = 0;
	pool->hash_time_s = 0;
	pool->hash_has_data = false;
	pool->creditable_bits = 0;

	if (!pool->hash)
		return;

	pool->hash_cb->hash_desc_zero(pool->hash);
	if (pool->hash_cb->hash_init(pool->hash)) {
		esdm_logger(LOGGER_ERR, LOGGER_C_ES,
			    "Aux pool: the input hash cannot be initialized\n");
		esdm_aux_hash_free(pool);
	}
}

/*
 * Absorb data into the input hash. On a failure of the hash, the input hash
 * is emptied: what it held is lost with its credit.
 */
static int esdm_aux_hash_update(struct esdm_aux_pool *pool, const uint8_t *in,
				size_t inlen)
{
	int ret = pool->hash_cb->hash_update(pool->hash, in, inlen);

	if (ret)
		esdm_aux_hash_reset(pool);
	else
		pool->hash_has_data = true;
	return ret;
}

/* Remove the block @idx, keeping the order of the others */
static void esdm_aux_block_remove(struct esdm_aux_pool *pool, uint32_t idx)
{
	struct esdm_aux_block *block = &pool->blocks[idx];

	pool->blocks_ent_bits -= block->ent_bits;
	pool->blocks_used--;
	if (idx < pool->blocks_used)
		memmove(block, block + 1,
			(pool->blocks_used - idx) * sizeof(*block));
	memset_secure(&pool->blocks[pool->blocks_used], 0, sizeof(*block));
}

/* Wipe all blocks */
static void esdm_aux_blocks_wipe(struct esdm_aux_pool *pool)
{
	memset_secure(pool->blocks, 0, sizeof(pool->blocks));
	pool->blocks_used = 0;
	pool->blocks_ent_bits = 0;
}

/* Withdraw all credit: wipe the blocks and empty the input hash */
static void esdm_aux_drop_credit(struct esdm_aux_pool *pool)
{
	esdm_aux_blocks_wipe(pool);
	esdm_aux_hash_reset(pool);
}

/*
 * Insert data without credit. They go two ways, each led by a string of its
 * own, so that the XDRBG and the input hash absorb different messages:
 *
 * - into the XDRBG, where they stir every later output of the pool;
 * - into the input hash, where they wait without credit. If they are
 *   credited later (esdm_pool_add_entropy()), they are where credited data
 *   are, and reach the output the same way. The credit is limited to one
 *   block per insert of such data.
 */
static int esdm_aux_stir(struct esdm_aux_pool *pool, const uint8_t *in,
			 size_t inlen)
{
	static const uint8_t domain_xdrbg[] = ESDM_AUX_DOMAIN_XDRBG;
	static const uint8_t domain_hash[] = ESDM_AUX_DOMAIN_HASH;
	int ret;

	/* Without data: only makes sure that the XDRBG has a state */
	if (!inlen)
		return esdm_xdrbg_insert(&pool->xdrbg, in, 0);

	ret = esdm_xdrbg_insert(&pool->xdrbg, domain_xdrbg,
				sizeof(domain_xdrbg) - 1);
	if (!ret)
		ret = esdm_xdrbg_insert(&pool->xdrbg, in, inlen);
	if (ret || !pool->hash)
		return ret;

	ret = esdm_aux_hash_update(pool, domain_hash, sizeof(domain_hash) - 1);
	if (!ret)
		ret = esdm_aux_hash_update(pool, in, inlen);
	if (!ret)
		pool->creditable_bits = ESDM_AUX_BLOCK_BITS;
	return ret;
}

/*
 * The oversampling was switched on after entropy was collected (force_fips
 * at runtime): what was collected before was counted without the extra 64
 * bits, so its credit is withdrawn.
 */
static void esdm_aux_drop_undersampled_entropy(struct esdm_aux_pool *pool)
{
	uint32_t osr_bits = esdm_aux_osr();

	if (osr_bits > pool->osr_bits)
		esdm_aux_drop_credit(pool);
	pool->osr_bits = osr_bits;
}

/* Remove every block whose retirement time has come */
static void esdm_aux_drop_old_blocks(struct esdm_aux_pool *pool,
				     uint64_t now_s)
{
	uint32_t i = 0;

	while (i < pool->blocks_used) {
		if (pool->blocks[i].retire_s > now_s) {
			i++;
			continue;
		}

		esdm_logger(LOGGER_DEBUG, LOGGER_C_ES,
			    "Aux pool: block retired by its age\n");
		/* The next block moves to index i */
		esdm_aux_block_remove(pool, i);
	}
}

/* Empty the input hash if its first data is older than the maximum age */
static void esdm_aux_drop_old_input_hash(struct esdm_aux_pool *pool,
					 uint64_t now_s)
{
	uint64_t max_age_s = atomic_load(&esdm_aux_block_max_age);

	if (pool->hash_ent_bits && pool->hash_time_s + max_age_s <= now_s)
		esdm_aux_hash_reset(pool);
}

/*
 * Drop the entropy the pool must not deliver any more. Every operation on
 * the pool calls this first, with the lock held.
 *
 * @now_s: set to the current time in seconds, for the caller to use.
 */
static void esdm_aux_drop_outdated_entropy(struct esdm_aux_pool *pool,
					   uint64_t *now_s)
{
	esdm_aux_drop_undersampled_entropy(pool);

	/* Without a clock no age is known: treat everything as too old */
	if (!esdm_aux_now(now_s)) {
		*now_s = 0;
		esdm_aux_drop_credit(pool);
		return;
	}

	esdm_aux_drop_old_blocks(pool, *now_s);
	esdm_aux_drop_old_input_hash(pool, *now_s);
}

/*
 * Time at which a block closed now is retired: the maximum age after the
 * first data of the input hash, less the fuzz. The fuzz only shortens the
 * life of a block, so no block is older than the maximum age. It is no
 * secret, so a PRNG that is not a cryptographic one suffices.
 */
static uint64_t esdm_aux_block_retire_time(struct esdm_aux_pool *pool)
{
	uint64_t max_age_s = atomic_load(&esdm_aux_block_max_age);
	uint64_t fuzz_s = 0;

	if (pool->fuzz_seeded)
		fuzz_s = xoshiro_generate_interval(
			&pool->fuzz_prng, 0,
			max_age_s / ESDM_AUX_FUZZ_DIVISOR + 1);

	return pool->hash_time_s + max_age_s - fuzz_s;
}

/*
 * Close the input hash: its digest becomes the newest block, and the input
 * hash starts empty. The block is as long as the entropy it is credited with.
 *
 * @return false if there is nothing to close or no block is free - the input
 * hash is unchanged then - or if the hash failed, which empties it.
 */
static bool esdm_aux_hash_close(struct esdm_aux_pool *pool)
{
	uint8_t digest[ESDM_MAX_DIGESTSIZE];
	uint32_t ent_bits = esdm_aux_hash_yield(pool);
	struct esdm_aux_block *block;

	if (!pool->hash || !ent_bits || pool->blocks_used >= ESDM_AUX_BLOCKS)
		return false;

	if (pool->hash_cb->hash_final(pool->hash, digest)) {
		/* The data of the input hash are lost, their credit as well */
		memset_secure(digest, 0, sizeof(digest));
		esdm_aux_hash_reset(pool);
		return false;
	}

	block = &pool->blocks[pool->blocks_used];
	block->len = (uint16_t)((ent_bits + 7) >> 3);
	block->off = 0;
	block->ent_bits = (uint16_t)ent_bits;
	block->retire_s = esdm_aux_block_retire_time(pool);
	memcpy(block->data, digest, block->len);
	memset_secure(digest, 0, sizeof(digest));

	pool->blocks_used++;
	pool->blocks_ent_bits += ent_bits;

	esdm_aux_hash_reset(pool);
	return true;
}

/*
 * Take up to @len bytes from the blocks, oldest first, and wipe them there.
 * When the blocks are empty, the input hash is closed early to get one more.
 *
 * @return the bytes written to @out; @ent_bits is set to their entropy.
 */
static uint32_t esdm_aux_blocks_take(struct esdm_aux_pool *pool, uint8_t *out,
				     uint32_t len, uint32_t *ent_bits)
{
	struct esdm_aux_block *oldest = &pool->blocks[0];
	uint32_t taken = 0;

	*ent_bits = 0;

	while (taken < len) {
		uint32_t bytes, bits;

		if (!pool->blocks_used && !esdm_aux_hash_close(pool))
			break;

		bytes = min_uint32(len - taken,
				   (uint32_t)(oldest->len - oldest->off));
		bits = min_uint32(oldest->ent_bits, bytes << 3);

		memcpy(out + taken, oldest->data + oldest->off, bytes);
		memset_secure(oldest->data + oldest->off, 0, bytes);
		taken += bytes;
		*ent_bits += bits;

		oldest->off = (uint16_t)(oldest->off + bytes);
		oldest->ent_bits = (uint16_t)(oldest->ent_bits - bits);
		pool->blocks_ent_bits -= bits;

		/* Used up: the next block becomes the oldest */
		if (oldest->off >= oldest->len)
			esdm_aux_block_remove(pool, 0);
	}

	return taken;
}

/*
 * Entropy in bits the auxiliary pool delivers.
 *
 * The value is the one published by the last operation on the pool. Blocks
 * may have grown too old since, so the reader retires them itself - if it
 * gets the lock without waiting. If it does not, an operation is running
 * that publishes a current value when it ends. The reader thus never waits
 * for the lock, and callers may hold locks of their own.
 */
static uint32_t esdm_aux_avail_entropy(uint32_t __unused u)
{
	struct esdm_aux_pool *pool = &esdm_aux_pool;
	uint64_t now_s;

	if (pool->lock_initialized && !mutex_w_trylock(&pool->lock)) {
		esdm_aux_drop_outdated_entropy(pool, &now_s);
		esdm_aux_update_avail(pool);
		mutex_w_unlock(&pool->lock);
	}

	return atomic_read_u32(&pool->avail_bits);
}

DSO_PUBLIC
uint32_t esdm_get_aux_ent(void)
{
	return esdm_aux_avail_entropy(0);
}

static uint32_t esdm_aux_max_entropy(void)
{
	return ESDM_AUX_BLOCKS * ESDM_AUX_BLOCK_BITS;
}

static void esdm_set_wakeup_bits(void)
{
	esdm_write_wakeup_bits = esdm_aux_max_entropy();
}

/*
 * Allocate the input hash: the hash of the ESDM. A block is the first 64
 * bytes of its digest, so a hash with a shorter digest is refused, as is one
 * whose digest does not fit the buffer it is finalized into.
 */
static int esdm_aux_hash_alloc(struct esdm_aux_pool *pool)
{
	const struct esdm_hash_cb *hash_cb = esdm_default_hash_cb;
	uint32_t digestsize;
	int ret;

	if (pool->hash)
		return 0;

	if (!hash_cb->hash_alloc)
		return -EOPNOTSUPP;
	ret = hash_cb->hash_alloc(&pool->hash);
	if (ret) {
		pool->hash = NULL;
		return ret;
	}
	pool->hash_cb = hash_cb;

	digestsize = hash_cb->hash_digestsize(pool->hash);
	if (digestsize < ESDM_AUX_BLOCK_SIZE ||
	    digestsize > ESDM_MAX_DIGESTSIZE) {
		esdm_logger(
			LOGGER_ERR, LOGGER_C_ES,
			"Aux pool: the hash %s has a digest of %u bytes, %u bytes are needed\n",
			hash_cb->hash_name(), digestsize, ESDM_AUX_BLOCK_SIZE);
		hash_cb->hash_dealloc(pool->hash);
		pool->hash = NULL;
		return -EOPNOTSUPP;
	}

	return 0;
}

static int esdm_aux_init(void)
{
	struct esdm_aux_pool *pool = &esdm_aux_pool;
	int ret = 0, fuzz_ret = 0;

	/* Sanity check for at least one block */
	BUILD_BUG_ON(ESDM_AUX_BLOCKS <= 0);

	/* A digest of the input hash fits the buffer it is finalized into */
	BUILD_BUG_ON(ESDM_AUX_BLOCK_SIZE > ESDM_MAX_DIGESTSIZE);

	/*
	 * Allow this to be called multiple times: it is also the reinit
	 * callback (esdm_es_mgr_reinitialize()), where the pool still carries
	 * the previous round's contexts and a live lock. Release the XOF
	 * context rather than overwriting the pointer, which leaks it on every
	 * esdm_reinit(), and touch the lock only once, as re-running
	 * mutex_w_init() on an initialized mutex is undefined. The lock
	 * outlives esdm_aux_fini(), so an init after a fini takes the same
	 * path with the contexts already NULL.
	 */
	if (!pool->lock_initialized) {
		CKINT(mutex_w_init(&pool->lock, 0, 0));
		pool->lock_initialized = true;
	}

	/*
	 * Replace the contexts and reset the pool under its lock as a whole: a
	 * concurrent esdm_pool_insert_aux() must neither see a context
	 * released or not yet allocated nor have the entropy it credits in
	 * between wiped out.
	 */
	mutex_w_lock(&pool->lock);
	if (pool->xdrbg.xof)
		esdm_xdrbg_zero_free(&pool->xdrbg);
	ret = esdm_xdrbg_alloc(&pool->xdrbg);
	if (!ret)
		ret = esdm_aux_hash_alloc(pool);
	esdm_aux_drop_credit(pool);
	pool->osr_bits = esdm_aux_osr();
	if (!pool->fuzz_seeded) {
		fuzz_ret = xoshiro_init(&pool->fuzz_prng);
		pool->fuzz_seeded = !fuzz_ret;
	}
	esdm_aux_update_avail(pool);
	mutex_w_unlock(&pool->lock);
	CKINT(ret);

	if (fuzz_ret)
		esdm_logger(
			LOGGER_WARN, LOGGER_C_ES,
			"no seed for the fuzz of the block retirement available (%d) - the blocks of the aux pool are retired at their maximum age\n",
			fuzz_ret);

	esdm_set_wakeup_bits();

	/*
	 * Announce that the aux pool needs entropy - after startup, the aux
	 * pool is empty and should wake up any waiters right away.
	 */
	esdm_shm_status_set_need_entropy();

	esdm_logger(LOGGER_VERBOSE, LOGGER_C_ANY,
		    "Aux ES XDRBG and input hash allocated\n");

out:
	return ret;
}

static void esdm_aux_fini(void)
{
	struct esdm_aux_pool *pool = &esdm_aux_pool;

	/* Release the contexts under the lock - see esdm_aux_init() */
	if (pool->lock_initialized)
		mutex_w_lock(&pool->lock);
	esdm_xdrbg_zero_free(&pool->xdrbg);
	esdm_aux_drop_credit(pool);
	esdm_aux_hash_free(pool);
	esdm_aux_update_avail(pool);
	if (pool->lock_initialized)
		mutex_w_unlock(&pool->lock);

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
		    "Aux ES XDRBG and input hash deallocated\n");
}

/* Obtain the size of a block and of the state of the XDRBG in bits */
DSO_PUBLIC
uint32_t esdm_get_digestsize(void)
{
	BUILD_BUG_ON(ESDM_XDRBG_V_SIZE != ESDM_AUX_BLOCK_SIZE);

	return ESDM_XDRBG_V_SIZE << 3;
}

/********************************** XDRBG *************************************/

/* The additional input alpha of the pool: its name and the index 0 */
static void esdm_aux_alpha(uint8_t alpha[ESDM_AUX_XDRBG_ALPHA_LEN])
{
	BUILD_BUG_ON(ESDM_AUX_XDRBG_ALPHA_LEN > ESDM_XDRBG_MAX_ALPHA);

	memcpy(alpha, ESDM_AUX_XDRBG_ALPHA, sizeof(ESDM_AUX_XDRBG_ALPHA) - 1);
	alpha[ESDM_AUX_XDRBG_ALPHA_LEN - 2] = 0;
	alpha[ESDM_AUX_XDRBG_ALPHA_LEN - 1] = 0;
}

/******************************** Insert data *********************************/

/*
 * Add data with @ent_bits bits of entropy to the input hash, and close it
 * into a block if it is full then. The caller made sure there is room.
 */
static int esdm_aux_hash_add(struct esdm_aux_pool *pool, const uint8_t *in,
			     size_t inlen, uint32_t ent_bits, uint64_t now_s)
{
	int ret = esdm_aux_hash_update(pool, in, inlen);

	if (ret)
		return ret;

	/* The age of the future block counts from its first data */
	if (!pool->hash_ent_bits)
		pool->hash_time_s = now_s;
	pool->hash_ent_bits += min_uint32(ent_bits, esdm_aux_hash_room(pool));

	if (!esdm_aux_hash_room(pool))
		esdm_aux_hash_close(pool);
	return 0;
}

/*
 * Insert data whose entropy is less than its length. Where in the data the
 * entropy sits is unknown, so the data is not split: it goes into the input
 * hash as a whole, and is credited with as much of its entropy as the input
 * hash has room for. The rest of its entropy is not credited. The input hash
 * is not closed early to make room: a block made on an insert is always a
 * full one, so that the pool can fill up to what it reports as its size.
 *
 * @absorbed: @inlen, or 0 if the input hash is full and no block is free.
 */
static int esdm_aux_insert_whole(struct esdm_aux_pool *pool, const uint8_t *in,
				 size_t inlen, uint32_t ent_bits,
				 uint64_t now_s, size_t *absorbed)
{
	int ret;

	*absorbed = 0;

	/* Full since an earlier insert that found no free block */
	if (!esdm_aux_hash_room(pool))
		esdm_aux_hash_close(pool);
	if (!esdm_aux_hash_room(pool))
		return 0;

	ret = esdm_aux_hash_add(pool, in, inlen, ent_bits, now_s);
	if (!ret)
		*absorbed = inlen;
	return ret;
}

/*
 * Insert data with full entropy, 8 bits per byte. Every part of it has full
 * entropy too, so the data is split: the input hash takes as many bytes as it
 * has room for, is closed into a block, takes the next bytes, and so on.
 *
 * @absorbed: bytes that went into the input hash - less than @inlen once the
 * input hash is full and no block is free.
 */
static int esdm_aux_insert_full_entropy(struct esdm_aux_pool *pool,
					const uint8_t *in, size_t inlen,
					uint64_t now_s, size_t *absorbed)
{
	*absorbed = 0;

	while (*absorbed < inlen) {
		uint32_t room_bits;
		size_t bytes;
		int ret;

		/* Full since an earlier insert that found no free block */
		if (!esdm_aux_hash_room(pool))
			esdm_aux_hash_close(pool);
		room_bits = esdm_aux_hash_room(pool);
		if (!room_bits)
			break;

		bytes = min_size((room_bits + 7) >> 3, inlen - *absorbed);
		ret = esdm_aux_hash_add(pool, in + *absorbed, bytes,
					(uint32_t)(bytes << 3), now_s);
		if (ret)
			return ret;
		*absorbed += bytes;
	}

	return 0;
}

DSO_PUBLIC
int esdm_pool_insert_aux(const uint8_t *inbuf, size_t inbuflen,
			 uint32_t entropy_bits)
{
	struct esdm_aux_pool *pool = &esdm_aux_pool;
	uint64_t now_s;
	size_t absorbed = 0;
	bool full_entropy;
	int ret = 0, hash_ret;

	/*
	 * There can never be more entropy than the size of the input buffer.
	 * Guard against overflow for large inbuflen values.
	 */
	if (inbuflen <= (UINT32_MAX >> 3))
		entropy_bits =
			min_uint32(entropy_bits, (uint32_t)(inbuflen << 3));
	full_entropy = entropy_bits && inbuflen <= (UINT32_MAX >> 3) &&
		       entropy_bits == (uint32_t)(inbuflen << 3);

	mutex_w_lock(&pool->lock);

	/*
	 * Shortcut: data without entropy stirs the XDRBG. Nobody is notified,
	 * as no entropy is added and the entropy level stays - unless the
	 * input hash fails: it is emptied then and loses its credit.
	 */
	if (!entropy_bits) {
		ret = esdm_aux_stir(pool, inbuf, inbuflen);
		if (ret)
			esdm_aux_update_avail(pool);
		mutex_w_unlock(&pool->lock);
		if (ret)
			esdm_shm_status_set_need_entropy();
		return ret;
	}

	esdm_aux_drop_outdated_entropy(pool, &now_s);

	if (full_entropy)
		hash_ret = esdm_aux_insert_full_entropy(pool, inbuf, inbuflen,
							now_s, &absorbed);
	else
		hash_ret = esdm_aux_insert_whole(pool, inbuf, inbuflen,
						 entropy_bits, now_s,
						 &absorbed);

	/*
	 * What the input hash and the blocks have no room for is not lost: it
	 * stirs the XDRBG, without credit.
	 */
	if (absorbed < inbuflen)
		ret = esdm_aux_stir(pool, inbuf + absorbed,
				    inbuflen - absorbed);

	/* A failed hash lost what the input hash held: report it */
	if (!ret)
		ret = hash_ret;

	esdm_aux_update_avail(pool);
	mutex_w_unlock(&pool->lock);

	esdm_logger(
		LOGGER_DEBUG, LOGGER_C_ES,
		"Aux pool: %zu bytes of data with %u bits of entropy inserted, %zu bytes of them into the input hash\n",
		inbuflen, entropy_bits, absorbed);

	/*
	 * As the DRNG is newly seeded, maybe the need entropy flag can be
	 * unset?
	 */
	esdm_shm_status_set_need_entropy();

	/* notify others about newly added entropy */
	if (!ret)
		esdm_es_add_entropy();

	return ret;
}

/*
 * Credit @entropy_bits bits of entropy to the data the pool holds without
 * credit. These data are in the input hash, see esdm_aux_stir(): the credit
 * of the input hash is raised, and the data reach the output as data
 * inserted with entropy do, with the oversampling.
 *
 * The credit is limited: all credits given since the last insert of data
 * without credit add up to one block at most, and no more than the input
 * hash has room for.
 *
 * @return false if nothing can be credited: the input hash holds no data
 * without credit, the limit is used up, or the input hash is full and no
 * block is free. The caller holds the lock.
 */
static bool esdm_aux_credit(struct esdm_aux_pool *pool, uint32_t entropy_bits,
			    uint64_t now_s)
{
	/* Full since an earlier insert that found no free block */
	if (!esdm_aux_hash_room(pool))
		esdm_aux_hash_close(pool);

	entropy_bits = min_uint32(entropy_bits, pool->creditable_bits);
	entropy_bits = min_uint32(entropy_bits, esdm_aux_hash_room(pool));
	if (!entropy_bits)
		return false;

	/* The age of the future block counts from its first credit */
	if (!pool->hash_ent_bits)
		pool->hash_time_s = now_s;
	pool->hash_ent_bits += entropy_bits;
	pool->creditable_bits -= entropy_bits;

	if (!esdm_aux_hash_room(pool))
		esdm_aux_hash_close(pool);
	return true;
}

/* Set entropy content in user-space controllable aux pool */
DSO_PUBLIC
void esdm_pool_set_entropy(uint32_t entropy_bits)
{
	struct esdm_aux_pool *pool = &esdm_aux_pool;
	uint64_t now_s;

	/*
	 * All credit is withdrawn: the blocks are wiped. The input hash keeps
	 * its data, which do no harm, and loses its credit: all it holds is
	 * data without credit then. A level other than zero is given to these
	 * data - none if the input hash holds no data.
	 */
	mutex_w_lock(&pool->lock);
	esdm_aux_drop_outdated_entropy(pool, &now_s);
	esdm_aux_blocks_wipe(pool);
	pool->hash_ent_bits = 0;
	pool->hash_time_s = 0;
	pool->creditable_bits = pool->hash_has_data ? ESDM_AUX_BLOCK_BITS : 0;
	if (entropy_bits)
		esdm_aux_credit(pool, entropy_bits, now_s);
	esdm_aux_update_avail(pool);
	mutex_w_unlock(&pool->lock);

	/*
	 * As the DRNG is newly seeded, maybe the need entropy flag can be
	 * unset?
	 */
	esdm_shm_status_set_need_entropy();

	/* notify others about newly added entropy */
	esdm_es_add_entropy();
}

/* Credit entropy to the data in the user-space controllable aux pool */
DSO_PUBLIC
void esdm_pool_add_entropy(uint32_t entropy_bits)
{
	struct esdm_aux_pool *pool = &esdm_aux_pool;
	uint64_t now_s;
	bool credited;

	/* Nothing changes, so nobody is to be notified either */
	if (!entropy_bits)
		return;

	/*
	 * The credit is for the data the pool holds without credit, which
	 * wait in the input hash. An input hash that was emptied since - by
	 * esdm_reinit(), or when it was closed into a block - holds none: the
	 * data the caller means are gone or credited already. Data that were
	 * credited with one block already take no more either.
	 */
	mutex_w_lock(&pool->lock);
	esdm_aux_drop_outdated_entropy(pool, &now_s);
	credited = esdm_aux_credit(pool, entropy_bits, now_s);
	esdm_aux_update_avail(pool);
	mutex_w_unlock(&pool->lock);

	if (!credited) {
		esdm_logger(
			LOGGER_WARN, LOGGER_C_ES,
			"Aux pool holds no data without credit, %u bits of entropy not credited\n",
			entropy_bits);

		/* Outdated entropy may have been dropped on the way */
		esdm_shm_status_set_need_entropy();
		return;
	}

	/*
	 * As the DRNG is newly seeded, maybe the need entropy flag can be
	 * unset?
	 */
	esdm_shm_status_set_need_entropy();

	/* notify others about newly added entropy */
	esdm_es_add_entropy();
}

static void esdm_aux_reset(void)
{
	esdm_pool_set_entropy(0);
}

/************************* Get data from entropy pool *************************/

/*
 * Generate the output of the pool for the seed buffer. The caller holds the
 * lock of the pool.
 *
 * The output is generated in chunks of at most 256 bits, the security
 * strength of the XDRBG: FIPS 140-3 IG D.K resolution 5 allows a DRBG that
 * serves as conditioning component no more output per reseed. Per chunk:
 *
 * 1. take as many bytes from the blocks as the chunk is long,
 * 2. insert them into the XDRBG,
 * 3. let the XDRBG reseed with all it was given and generate the chunk.
 *
 * The chunk is credited with the entropy of the bytes of step 1. With the
 * blocks depleted, step 1 delivers fewer bytes or none, and the chunk is
 * generated all the same, with less or no credit: the XDRBG also holds data
 * that were inserted without entropy - the personalization string of the
 * system, for one - which shall stir the DRNG.
 *
 * @outbuf: buffer of @requested_bits bits for the output
 * @requested_bits: amount of entropy and of output requested
 * @return: entropy of the output in bits. 0 with a wiped @outbuf if the
 *	    XDRBG failed; the bits taken from the blocks until then are lost.
 */
static uint32_t esdm_aux_get_pool(struct esdm_aux_pool *pool, uint8_t *outbuf,
				  uint32_t requested_bits)
{
	uint8_t alpha[ESDM_AUX_XDRBG_ALPHA_LEN];
	uint8_t seed[ESDM_XDRBG_SECURITY_STRENGTH_BITS >> 3];
	uint32_t out_bytes, done, chunk_bytes, seed_bytes, seed_ent_bits;
	uint32_t returned_ent_bits = 0;
	int ret;

	/* Cap to maximum entropy that can ever be generated with the XDRBG */
	esdm_cap_requested(esdm_get_digestsize(), requested_bits);

	/*
	 * Never more than fits into the caller's output buffer (struct
	 * entropy_es::e is ESDM_DRNG_INIT_SEED_SIZE_BYTES).
	 */
	requested_bits =
		min_uint32(requested_bits, ESDM_DRNG_INIT_SEED_SIZE_BITS);
	out_bytes = requested_bits >> 3;

	esdm_aux_alpha(alpha);

	for (done = 0; done < out_bytes; done += chunk_bytes) {
		chunk_bytes = min_uint32(out_bytes - done, sizeof(seed));

		/* Step 1 */
		seed_bytes = esdm_aux_blocks_take(pool, seed, chunk_bytes,
						  &seed_ent_bits);

		/*
		 * Step 2 - also with no bytes: it then only makes sure that
		 * an XDRBG without a state has one to generate from
		 */
		ret = esdm_xdrbg_insert(&pool->xdrbg, seed, seed_bytes);
		memset_secure(seed, 0, sizeof(seed));

		/* Step 3 */
		if (!ret)
			ret = esdm_xdrbg_extract(&pool->xdrbg, alpha,
						 sizeof(alpha), outbuf + done,
						 chunk_bytes);

		if (ret) {
			/*
			 * The XOF failed and the XDRBG discarded its state:
			 * no part of this output is delivered, and the bits
			 * taken from the blocks for it are lost. The blocks
			 * that remain and the input hash are not touched by
			 * the failure and keep their credit.
			 */
			memset_secure(outbuf, 0, out_bytes);
			return 0;
		}

		esdm_logger(
			LOGGER_DEBUG, LOGGER_C_ES,
			"obtained %u bits of entropy from the blocks of the aux pool, %u bits remaining\n",
			seed_ent_bits, pool->blocks_ent_bits);

		returned_ent_bits += seed_ent_bits;
	}

	return returned_ent_bits;
}

static void esdm_aux_get_backtrack(struct entropy_es *eb_es,
				   uint32_t requested_bits)
{
	struct esdm_aux_pool *pool = &esdm_aux_pool;
	uint64_t now_s;

	mutex_w_lock(&pool->lock);
	esdm_aux_drop_outdated_entropy(pool, &now_s);
	eb_es->e_bits = esdm_aux_get_pool(pool, eb_es->e, requested_bits);
	esdm_aux_update_avail(pool);
	mutex_w_unlock(&pool->lock);
}

static void esdm_aux_es_state_json(char *buf, size_t buflen)
{
	struct json_object *obj = json_object_new_object();
	char drbg[64];

	if (obj) {
		snprintf(drbg, sizeof(drbg), "XDRBG-256 with %s",
			 esdm_default_xof_cb->xof_name());
		json_object_object_add(obj, "drbg_for_operating_entropy_pool",
				       json_object_new_string(drbg));
		json_object_object_add(
			obj, "available_entropy",
			json_object_new_int64(esdm_aux_avail_entropy(0)));
		json_object_object_add(
			obj, "maximum_entropy",
			json_object_new_int64(esdm_aux_max_entropy()));
		json_object_object_add(
			obj, "input_hash",
			json_object_new_string(
				esdm_default_hash_cb->hash_name()));
		json_object_object_add(obj, "blocks",
				       json_object_new_int64(ESDM_AUX_BLOCKS));
		json_object_object_add(
			obj, "block_max_age",
			json_object_new_int64(
				atomic_load(&esdm_aux_block_max_age)));
		json_object_object_add(
			obj, "write_wakeup_threshold",
			json_object_new_int64(esdm_write_wakeup_bits));
		json_object_object_add(
			obj, "digestsize",
			json_object_new_int64(esdm_get_digestsize()));
	}

	esdm_es_state_write(obj, buf, buflen);
}

static bool esdm_aux_active(void)
{
	return true;
}

/*
 * The auxiliary pool holds no noise source of its own: what it is, is the
 * conditioning component every other source is compressed into - whose
 * known-answer tests are part of the self test of the crypto, see
 * esdm_xdrbg_selftest() and the one of the hash.
 */
static int esdm_aux_selftest(void)
{
	struct esdm_aux_pool *pool = &esdm_aux_pool;
	bool has_ctx;

	BUILD_BUG_ON((ESDM_XDRBG_V_SIZE << 3) <
		     ESDM_DRNG_SECURITY_STRENGTH_BITS);

	/*
	 * Under the lock, briefly: esdm_aux_init() in esdm_reinit() replaces
	 * the contexts under it, NULL in between.
	 */
	if (pool->lock_initialized)
		mutex_w_lock(&pool->lock);
	has_ctx = pool->xdrbg.xof && pool->hash;
	if (pool->lock_initialized)
		mutex_w_unlock(&pool->lock);

	if (!has_ctx) {
		esdm_logger(LOGGER_ERR, LOGGER_C_ES,
			    "Auxiliary ES: no XDRBG or no input hash\n");
		return -EFAULT;
	}

	return 0;
}

/*
 * Round of the ES monitor: entropy becomes outdated by the passing of time,
 * without an operation on the pool. The need for entropy is evaluated here,
 * which drops outdated entropy (esdm_aux_avail_entropy()) and publishes the
 * need, so that writers learn of it within one interval of the monitor.
 * Without the monitor - libesdm without esdm_init_monitor() - outdated
 * entropy is dropped and published by the next operation on the pool.
 */
static int esdm_aux_monitor(void)
{
	esdm_shm_status_set_need_entropy();
	return 0;
}

struct esdm_es_cb esdm_es_aux = {
	.name = "Auxiliary",
	.init = esdm_aux_init,
	.fini = esdm_aux_fini,
	.monitor_es = esdm_aux_monitor,
	.get_ent = esdm_aux_get_backtrack,
	.curr_entropy = esdm_aux_avail_entropy,
	.max_entropy = esdm_aux_max_entropy,
	.state_json = esdm_aux_es_state_json,
	.reset = esdm_aux_reset,
	.active = esdm_aux_active,
	.selftest = esdm_aux_selftest,
};
