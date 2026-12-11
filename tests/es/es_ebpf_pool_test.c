/*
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

/*
 * Test of the conditioning pool of the eBPF entropy sources: the XDRBG-256 it
 * is, its behaviour across an XOF failure, and the credit of the events a
 * health test failure or a reset finds waiting in the ring buffer.
 *
 * An extraction whose XDRBG fails loses what the pool absorbed, and the
 * entropy credited for it. It must not lose the source: the pool once stayed
 * uninitialized after such a failure, every later insert was refused, and the
 * source never credited anything again until it was reset or reinitialized.
 *
 * The pool needs neither the eBPF programs nor privileges, but its functions
 * are internal to the glue, so the glue is compiled into the test. A source
 * that is not loaded fetches nothing from a ring buffer, which leaves the
 * credited events entirely to the test.
 */

/* The unit under test */
#include "es_ebpf/esdm_es_ebpf.c"

#include "build_bug_on.h"
#include "common_test.h"

enum ebpf_pool_fail {
	ebpf_pool_fail_none,
	/* The extraction fails, initializing the pool anew succeeds */
	ebpf_pool_fail_final,
	/* Initializing the pool anew fails as well */
	ebpf_pool_fail_all,
	/* Absorbing data fails, and only that */
	ebpf_pool_fail_update,
};

static enum ebpf_pool_fail ebpf_pool_fail = ebpf_pool_fail_none;
static struct esdm_xof_cb ebpf_pool_xof_cb;
static const struct esdm_xof_cb *ebpf_pool_xof_real;

static int ebpf_pool_xof_init(void *xof)
{
	if (ebpf_pool_fail == ebpf_pool_fail_all)
		return -EFAULT;
	return ebpf_pool_xof_real->xof_init(xof);
}

static int ebpf_pool_xof_final(void *xof, uint8_t *out, size_t outlen)
{
	if (ebpf_pool_fail == ebpf_pool_fail_final ||
	    ebpf_pool_fail == ebpf_pool_fail_all)
		return -EFAULT;
	return ebpf_pool_xof_real->xof_final(xof, out, outlen);
}

static int ebpf_pool_xof_update(void *xof, const uint8_t *in, size_t inlen)
{
	if (ebpf_pool_fail == ebpf_pool_fail_update)
		return -EFAULT;
	return ebpf_pool_xof_real->xof_update(xof, in, inlen);
}

/* Hand the pool a record of @events deltas, as the ring buffer does */
static void ebpf_pool_events_gen(struct esdm_ebpf_es *es, uint32_t reset_gen,
				 uint32_t events)
{
	struct esdm_ebpf_event_rec rec;

	memset(&rec, 0, sizeof(rec));
	rec.type = esdm_ebpf_rec_event;
	rec.reset_gen = reset_gen;
	rec.events = events;
	esdm_ebpf_handle_events(es, &rec, ESDM_EBPF_EVENT_REC_LEN(events));
}

static void ebpf_pool_events(struct esdm_ebpf_es *es, uint32_t events)
{
	ebpf_pool_events_gen(es, es->reset_gen, events);
}

static uint32_t ebpf_pool_rate_bits = ESDM_DRNG_SECURITY_STRENGTH_BITS;

static uint32_t ebpf_pool_rate(void)
{
	return ebpf_pool_rate_bits;
}

/* Credit the pool with more than one output block costs */
static void ebpf_pool_credit(struct esdm_ebpf_es *es)
{
	es->credited_events = esdm_ebpf_events_per_block(es) * 2;
}

static uint32_t ebpf_pool_extract(struct esdm_ebpf_es *es)
{
	struct entropy_es eb_es;

	memset(&eb_es, 0, sizeof(eb_es));
	esdm_ebpf_get_ent(es, &eb_es, ESDM_DRNG_SECURITY_STRENGTH_BITS);

	return eb_es.e_bits;
}

/* Insert 64 bytes of seed at once, or in chunks */
static int ebpf_pool_insert_seed(struct esdm_ebpf_es *es, const uint8_t *seed,
				 bool chunked)
{
	static const size_t chunks[] = { 1, 7, 56 };
	size_t i;
	int ret;

	if (!chunked)
		return esdm_xdrbg_insert(&es->pool, seed, 64);

	for (i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
		ret = esdm_xdrbg_insert(&es->pool, seed, chunks[i]);
		if (ret)
			return ret;
		seed += chunks[i];
	}

	return 0;
}

/*
 * The pool is the XDRBG-256 as specified, with "ESDM eBPF pool" and the name
 * of the source as alpha: instantiated from the bytes 0x00 ... 0x3f, it
 * delivers the output of the XDRBG, reseeded from 0x40 ... 0x7f the output
 * after the reseed - the known answers are computed independently of the
 * ESDM. The same with each seed inserted in chunks, into the pool zeroized.
 */
static void ebpf_pool_xdrbg(struct esdm_ebpf_es *es, bool chunked)
{
	static const uint8_t exp_instantiate[] = {
		0x9c, 0x30, 0xda, 0xfc, 0xd9, 0xf0, 0xf6, 0xc0,
		0xa7, 0xc1, 0x79, 0x6e, 0x3c, 0xf0, 0x51, 0xd6,
		0xfe, 0xd5, 0x29, 0x5c, 0xc4, 0x5a, 0xe8, 0xf6,
		0x85, 0x76, 0xc7, 0xd5, 0x7c, 0xe0, 0x8e, 0xbe,
	};
	static const uint8_t exp_reseed[] = {
		0x72, 0xaf, 0x87, 0x13, 0x96, 0x4f, 0xeb, 0x91,
		0xd3, 0xee, 0xdd, 0x24, 0x83, 0xed, 0x0e, 0x46,
		0x5a, 0x6d, 0xbb, 0x3b, 0x69, 0x1f, 0x19, 0xdd,
		0xd2, 0xe6, 0xd3, 0xe7, 0xe3, 0xde, 0x0f, 0xb6,
	};
	struct entropy_es eb_es;
	uint8_t seed[128];
	unsigned int i;

	BUILD_BUG_ON(sizeof(exp_instantiate) !=
		     ESDM_DRNG_SECURITY_STRENGTH_BYTES);

	for (i = 0; i < sizeof(seed); i++)
		seed[i] = (uint8_t)i;

	if (chunked)
		esdm_xdrbg_zero(&es->pool);

	CHECK_EQ(ebpf_pool_insert_seed(es, seed, chunked), 0);
	memset(&eb_es, 0, sizeof(eb_es));
	esdm_ebpf_get_ent(es, &eb_es, ESDM_DRNG_SECURITY_STRENGTH_BITS);
	CHECK(!memcmp(eb_es.e, exp_instantiate, sizeof(exp_instantiate)),
	      "the instantiated pool does not deliver XDRBG-256 output (seed %s)",
	      chunked ? "in chunks" : "at once");

	CHECK_EQ(ebpf_pool_insert_seed(es, seed + 64, chunked), 0);
	memset(&eb_es, 0, sizeof(eb_es));
	esdm_ebpf_get_ent(es, &eb_es, ESDM_DRNG_SECURITY_STRENGTH_BITS);
	CHECK(!memcmp(eb_es.e, exp_reseed, sizeof(exp_reseed)),
	      "the reseeded pool does not deliver XDRBG-256 output (seed %s)",
	      chunked ? "in chunks" : "at once");
}

/* Security strength of the XDRBG-256 of the pool in bits */
#define EBPF_POOL_STRENGTH_BITS 256
/* Records handed to the pool: the events of more than two output blocks */
#define EBPF_POOL_STRENGTH_RECORDS                                             \
	(4 * EBPF_POOL_STRENGTH_BITS / ESDM_EBPF_BATCH_EVENTS)

/*
 * No generate operation of the XDRBG-256 of the pool emits or is credited
 * with more than its security strength of 256 bits (FIPS 140-3 IG D.K
 * resolutions 5 and 19). The seeding requests more - 384 bits for the initial
 * seed of a build with the SP800-90C oversampling: the pool then generates a
 * second block after a reseed of its own, so its output is that of an
 * XDRBG-256 operated in blocks of at most 256 bits. The pool collects what
 * one block costs and no more, and the source reports what its blocks
 * deliver: one for the events of the pool, a second one for as many events
 * waiting in the ring buffer. The source of the test is not loaded and
 * fetches nothing for the second block, which is credited with nothing.
 */
static void ebpf_pool_strength(struct esdm_ebpf_es *es)
{
	static const uint8_t deltas[ESDM_EBPF_BATCH_EVENTS * sizeof(__u64)];
	const size_t reqlen = ESDM_DRNG_INIT_SEED_SIZE_BYTES;
	uint8_t alpha[ESDM_XDRBG_MAX_ALPHA],
		exp[ESDM_DRNG_INIT_SEED_SIZE_BYTES];
	uint32_t osr = esdm_compress_osr();
	struct esdm_xdrbg ref = { 0 };
	struct entropy_es eb_es;
	size_t alphalen, off, len;
	unsigned int i;

	esdm_xdrbg_zero(&es->pool);
	es->credited_events = 0;
	for (i = 0; i < EBPF_POOL_STRENGTH_RECORDS; i++)
		ebpf_pool_events(es, ESDM_EBPF_BATCH_EVENTS);
	CHECK_EQ(esdm_ebpf_collected_entropy(es),
		 EBPF_POOL_STRENGTH_BITS + osr);

	/* A source that is loaded reports; nothing is fetched meanwhile */
	es->loaded = true;
	CHECK_EQ(esdm_ebpf_avail_entropy(es), EBPF_POOL_STRENGTH_BITS);
	es->pending_events = es->credited_events;
	CHECK_EQ(esdm_ebpf_avail_entropy(es), 2 * EBPF_POOL_STRENGTH_BITS);
	es->pending_events = 0;
	es->loaded = false;

	memset(&eb_es, 0, sizeof(eb_es));
	esdm_ebpf_get_ent(es, &eb_es, ESDM_DRNG_INIT_SEED_SIZE_BITS);
	CHECK(eb_es.e_bits <= EBPF_POOL_STRENGTH_BITS,
	      "the block of the events of the pool is credited with %u of %u bits requested, more than the security strength of %u bits of the XDRBG-256",
	      eb_es.e_bits, (uint32_t)ESDM_DRNG_INIT_SEED_SIZE_BITS,
	      EBPF_POOL_STRENGTH_BITS);
	CHECK_EQ(eb_es.e_bits, EBPF_POOL_STRENGTH_BITS);
	CHECK_EQ(es->credited_events, 0);

	/* The same deltas, generated from in blocks of at most 256 bits */
	alphalen = esdm_ebpf_pool_alpha(es, alpha);
	CHECK_EQ(esdm_xdrbg_alloc(&ref), 0);
	for (i = 0; i < EBPF_POOL_STRENGTH_RECORDS; i++)
		CHECK_EQ(esdm_xdrbg_insert(&ref, deltas, sizeof(deltas)), 0);
	for (off = 0; off < reqlen; off += len) {
		len = min_size(reqlen - off, EBPF_POOL_STRENGTH_BITS >> 3);
		CHECK_EQ(esdm_xdrbg_seed(&ref, NULL, 0, alpha, alphalen), 0);
		CHECK_EQ(esdm_xdrbg_generate(&ref, alpha, alphalen, exp + off,
					     len),
			 0);
	}
	CHECK(!memcmp(eb_es.e, exp, reqlen),
	      "the output is not that of XDRBG-256 generating at most %u bits per reseed",
	      EBPF_POOL_STRENGTH_BITS);
	esdm_xdrbg_zero_free(&ref);
}

/* CPUs of the source whose events are voided */
#define EBPF_POOL_VOID_CPUS 2

/*
 * A status read: the per-CPU state as the programs report it, evaluated as
 * esdm_ebpf_update_status() does once it has read the map the test lacks.
 */
static void ebpf_pool_status(struct esdm_ebpf_es *es, uint64_t events,
			     uint32_t failures)
{
	unsigned int i;

	for (i = 0; i < es->nr_cpus; i++)
		es->cpu_state[i].reset_gen = es->reset_gen;
	es->cpu_state[0].events = events;
	es->cpu_state[0].health_failures = failures;
	es->cpu_state[0].health_test = esdm_ebpf_health_test_rct;
	esdm_ebpf_eval_state(es);
}

/*
 * A health test failure and a reset invalidate what the source collected, and
 * that includes the events waiting in the ring buffer: they were once credited
 * when the next fetch brought them in. A reset also starts the failure count
 * over - it once kept the old one, and missed a failure of the new generation
 * that did not exceed it - and leaves the pending events exact: they once
 * stayed short by the backlog of every reset.
 */
static void ebpf_pool_void(struct esdm_ebpf_es *es)
{
	const uint32_t batch = ESDM_EBPF_BATCH_EVENTS;
	uint64_t deposited;
	unsigned int i;

	es->nr_cpus = EBPF_POOL_VOID_CPUS;
	es->cpu_state_sz = sizeof(*es->cpu_state) * es->nr_cpus;
	es->cpu_state = calloc(es->nr_cpus, sizeof(*es->cpu_state));
	CHECK(es->cpu_state, "no memory for the per-CPU state");
	if (!es->cpu_state)
		return;

	/* As loaded; the test fetches nothing through the ring buffer */
	CHECK_EQ(esdm_xdrbg_seed_init(&es->pool), 0);
	es->credited_events = 0;
	es->consumed_events = 0;
	es->reset_gen = 1;
	es->loaded = true;

	/* Four batches deposited, the first of them fetched */
	deposited = 4 * batch;
	ebpf_pool_events(es, batch);
	ebpf_pool_status(es, deposited, 0);
	CHECK_EQ(es->credited_events, batch);
	CHECK_EQ(es->pending_events, 3 * batch);

	/* A failure voids the one in the pool and the three waiting */
	ebpf_pool_status(es, deposited, 1);
	CHECK_EQ(es->health_failures, 1);
	CHECK_EQ(es->credited_events, 0);
	CHECK_EQ(es->pending_events, 0);
	CHECK_EQ(esdm_ebpf_avail_entropy(es), 0);

	for (i = 0; i < 3; i++)
		ebpf_pool_events(es, batch);
	ebpf_pool_status(es, deposited, 1);
	CHECK_EQ(es->credited_events, 0);
	CHECK_EQ(esdm_ebpf_avail_entropy(es), 0);

	/*
	 * And a batch per CPU more: one the programs had put into the ring
	 * buffer, but not counted yet when the failure was read.
	 */
	deposited += EBPF_POOL_VOID_CPUS * batch;
	ebpf_pool_status(es, deposited, 1);
	CHECK_EQ(es->pending_events, 0);
	for (i = 0; i < EBPF_POOL_VOID_CPUS; i++)
		ebpf_pool_events(es, batch);
	CHECK_EQ(es->credited_events, 0);

	/* What is deposited beyond that is entropy again */
	deposited += 4 * batch;
	ebpf_pool_status(es, deposited, 1);
	CHECK_EQ(es->pending_events, 4 * batch);
	CHECK(esdm_ebpf_avail_entropy(es),
	      "no entropy reported for the events deposited after a failure");
	ebpf_pool_events(es, batch);
	CHECK_EQ(es->credited_events, batch);

	/* A reset voids the batch in the pool and the three waiting */
	esdm_ebpf_pool_reset(es);
	CHECK_EQ(es->reset_gen, 2);
	CHECK_EQ(es->credited_events, 0);
	CHECK_EQ(es->pending_events, 0);
	CHECK_EQ(esdm_ebpf_avail_entropy(es), 0);
	for (i = 0; i < 3; i++)
		ebpf_pool_events_gen(es, 1, batch);
	CHECK_EQ(es->credited_events, 0);

	/* What is deposited since is pending, all of it, and credited */
	deposited += 2 * batch;
	ebpf_pool_status(es, deposited, 0);
	CHECK_EQ(es->pending_events, 2 * batch);
	for (i = 0; i < 2; i++)
		ebpf_pool_events(es, batch);
	CHECK_EQ(es->credited_events, 2 * batch);

	/* Two failures, then a reset: the count starts over */
	ebpf_pool_status(es, deposited, 2);
	CHECK_EQ(es->health_failures, 2);
	CHECK_EQ(es->credited_events, 0);
	esdm_ebpf_pool_reset(es);

	/*
	 * So the first failure of the new generation is one, also when the
	 * first status read after the reset already reports it.
	 */
	deposited += batch;
	ebpf_pool_events(es, batch);
	CHECK_EQ(es->credited_events, batch);
	ebpf_pool_status(es, deposited, 1);
	CHECK_EQ(es->health_failures, 1);
	CHECK_EQ(es->credited_events, 0);

	es->loaded = false;
	free(es->cpu_state);
	es->cpu_state = NULL;
	es->cpu_state_sz = 0;
	es->nr_cpus = 0;
}

int main(void)
{
	struct esdm_ebpf_es es = {
		.name = "test",
		.entropy_rate = ebpf_pool_rate,
		.osr = 1,
	};
	static const uint8_t data[64] = { 0x5a };

	esdm_logger_set_verbosity(LOGGER_DEBUG);

	ebpf_pool_xof_real = esdm_default_xof_cb;
	ebpf_pool_xof_cb = *ebpf_pool_xof_real;
	ebpf_pool_xof_cb.xof_init = ebpf_pool_xof_init;
	ebpf_pool_xof_cb.xof_final = ebpf_pool_xof_final;
	ebpf_pool_xof_cb.xof_update = ebpf_pool_xof_update;
	esdm_default_xof_cb = &ebpf_pool_xof_cb;

	/* As esdm_ebpf_init_es() sets the pool up */
	CHECK_EQ(esdm_xdrbg_alloc(&es.pool), 0);
	CHECK_EQ(esdm_xdrbg_seed_init(&es.pool), 0);

	ebpf_pool_xdrbg(&es, false);
	ebpf_pool_xdrbg(&es, true);

	/* Without the SP800-90C oversampling, and with it where it is built */
	esdm_config_force_fips_set(esdm_config_force_fips_disabled);
	ebpf_pool_strength(&es);
	esdm_config_force_fips_set(esdm_config_force_sp80090c_enabled);
	ebpf_pool_strength(&es);
	esdm_config_force_fips_set(esdm_config_force_fips_unset);

	ebpf_pool_credit(&es);
	CHECK(ebpf_pool_extract(&es), "a credited pool delivered no entropy");

	/* The extraction fails: what the pool held is lost, the pool is not */
	ebpf_pool_credit(&es);
	ebpf_pool_fail = ebpf_pool_fail_final;
	CHECK_EQ(ebpf_pool_extract(&es), 0);
	ebpf_pool_fail = ebpf_pool_fail_none;
	CHECK_EQ(es.credited_events, 0);
	CHECK(esdm_xdrbg_seed_initialized(&es.pool),
	      "the pool was not initialized anew after a failed extraction");
	CHECK_EQ(esdm_xdrbg_insert(&es.pool, data, sizeof(data)), 0);

	ebpf_pool_credit(&es);
	CHECK(ebpf_pool_extract(&es),
	      "no entropy delivered after a failed extraction");

	/*
	 * Initializing the pool anew fails as well: the next extraction tries
	 * again, and so does the next insert.
	 */
	ebpf_pool_credit(&es);
	ebpf_pool_fail = ebpf_pool_fail_all;
	CHECK_EQ(ebpf_pool_extract(&es), 0);
	CHECK(!esdm_xdrbg_seed_initialized(&es.pool),
	      "a pool that failed to initialize is in use");
	CHECK(esdm_xdrbg_insert(&es.pool, data, sizeof(data)),
	      "a pool that cannot initialize took data");
	ebpf_pool_fail = ebpf_pool_fail_none;

	ebpf_pool_credit(&es);
	CHECK(ebpf_pool_extract(&es),
	      "no entropy delivered once the pool can initialize again");

	ebpf_pool_fail = ebpf_pool_fail_all;
	CHECK_EQ(ebpf_pool_extract(&es), 0);
	ebpf_pool_fail = ebpf_pool_fail_none;
	CHECK_EQ(esdm_xdrbg_insert(&es.pool, data, sizeof(data)), 0);
	CHECK(esdm_xdrbg_seed_initialized(&es.pool),
	      "an insert did not initialize the pool anew");

	/* A failing insert takes the credit of what the pool absorbed along */
	ebpf_pool_credit(&es);
	ebpf_pool_fail = ebpf_pool_fail_update;
	ebpf_pool_events(&es, 4);
	ebpf_pool_fail = ebpf_pool_fail_none;
	CHECK_EQ(es.credited_events, 0);
	CHECK_EQ(ebpf_pool_extract(&es), 0);

	/* Uncredited, the events still stir: an extraction fetches them */
	ebpf_pool_rate_bits = 0;
	CHECK(esdm_ebpf_events_per_block(&es),
	      "an uncredited source fetches no events");
	ebpf_pool_events(&es, 4);
	CHECK_EQ(es.credited_events, 4);
	CHECK_EQ(esdm_ebpf_collected_entropy(&es), 0);
	CHECK_EQ(ebpf_pool_extract(&es), 0);
	ebpf_pool_rate_bits = ESDM_DRNG_SECURITY_STRENGTH_BITS;

	ebpf_pool_void(&es);

	esdm_xdrbg_zero_free(&es.pool);
	esdm_default_xof_cb = ebpf_pool_xof_real;

	return common_test_result("es_ebpf_pool");
}
