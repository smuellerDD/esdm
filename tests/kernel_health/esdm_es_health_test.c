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
 * The SP800-90B health tests of the kernel module esdm_es on time stamp
 * sequences with known results.
 *
 * The unit under test is kernel/esdm_es/esdm_health.c itself, compiled for
 * user space against shim/esdm_kernel_shim.h with the oversampling rate
 * ESDM_ES_OSR this file is compiled with. The test drives it through the
 * interface the module uses - esdm_health_test() per time stamp,
 * esdm_sp80090b_startup_complete_es() for the gate of the output,
 * esdm_health_state() for the state the IOCTLs ESDM_IRQ_HEALTH and
 * ESDM_SCHED_HEALTH report - and observes what the health tests do beyond
 * their verdict through what they call: esdm_reset_state() and the messages
 * for the kernel log.
 *
 * Expected values, none of them taken from esdm_health.c:
 *
 * - RCT, SP800-90B section 4.4.1: C = 1 + ceil(-log2(alpha) / H). With
 *   H = 1 / ESDM_ES_OSR and -log2(alpha) = CONFIG_ESDM_RCT_CUTOFF = 30
 *   (CONFIG_ESDM_RCT_CUTOFF_PERMANENT = 60 for the permanent failure) of
 *   kernel/shared/esdm_health_cutoffs.h, C - 1 = 30 * ESDM_ES_OSR time stamps
 *   in a row that the stuck test rejects fail the test.
 * - APT, SP800-90B section 4.4.2: window W = 512 (non-binary), cutoff
 *   ESDM_APT_CUTOFFS[min(ESDM_ES_OSR, 15) - 1] of the same header, which
 *   test_cutoff_table() recalculates from the formula the header states.
 * - Start-up test, SP800-90B section 4.3 requirement 4: 1024 samples.
 * - The handling of failures: doc/typst/chapters/kernel-es-assessment.typ,
 *   sections sec:90b-43-2 and sec:90b-43-4.
 *
 * Every time stamp also goes through the health tests of the eBPF entropy
 * sources (esdm/es_ebpf/esdm_es_ebpf_health.bpf.h, tested on its own by
 * tests/es/es_ebpf_health_seq_test.c), configured with the same cutoffs: the
 * two implementations must agree on the verdict, the number of failures and
 * the state of the start-up test after each of them, up to and including a
 * permanent failure. After it they differ by design: the kernel module drops
 * every further time stamp of the entropy source and its start-up test does
 * not pass again, while the eBPF program goes on testing and reports the
 * failure in a flag, on which the ESDM server stops crediting the source.
 *
 * Each case runs in a process of its own, as the state of the health tests
 * is static to esdm_health.c and starts as the module has it when loaded.
 */

#include <math.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/cdefs.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * The headers of the kernel module, on top of the shim. esdm_es_mgr.h takes
 * its types from what is included before it.
 */
#include "esdm_health.h"
#include "esdm_es_mgr.h"

#include "common_test.h"

#include "es_ebpf/esdm_es_ebpf_shared.h"

#ifndef __always_inline
#define __always_inline inline __attribute__((__always_inline__))
#endif

/* The read-only data of the eBPF programs */
static struct esdm_ebpf_config esdm_ebpf_cfg;

#include "es_ebpf/esdm_es_ebpf_health.bpf.h"

/******************************* Expected values ******************************/

/* SP800-90B section 4.4.2: window size for non-binary data */
#define TEST_APT_WINDOW 512
/* SP800-90B section 4.3 requirement 4 */
#define TEST_STARTUP_SAMPLES 1024
/*
 * After a failure: the window it fell into does not count, the start-up
 * test follows it (sec:90b-43-2, esdm_sp80090b_startup_restart())
 */
#define TEST_RESTART_SAMPLES (TEST_APT_WINDOW + TEST_STARTUP_SAMPLES)

/* The Makefile of the module allows 1 to 25 */
_Static_assert(ESDM_ES_OSR >= 1 && ESDM_ES_OSR <= 25, "ESDM_ES_OSR");

/* -log2(alpha) for alpha = 2^-30 and 2^-60, sec:90b-43-3 */
_Static_assert(CONFIG_ESDM_RCT_CUTOFF == 30, "RCT alpha");
_Static_assert(CONFIG_ESDM_RCT_CUTOFF_PERMANENT == 60, "RCT alpha");

/*
 * Stuck time stamps in a row that fail the RCT: C - 1 of SP800-90B section
 * 4.4.1, the repetitions after the first value
 */
#define TEST_RCT (CONFIG_ESDM_RCT_CUTOFF * ESDM_ES_OSR)
#define TEST_RCT_PERM (CONFIG_ESDM_RCT_CUTOFF_PERMANENT * ESDM_ES_OSR)

static const unsigned int test_apt_cutoffs[] = ESDM_APT_CUTOFFS;
static const unsigned int test_apt_cutoffs_perm[] = ESDM_APT_CUTOFFS_PERMANENT;

#define TEST_APT_IDX ((ESDM_ES_OSR > 15 ? 15 : ESDM_ES_OSR) - 1)
/* Values equal to the first one of a window, itself included, that fail */
#define TEST_APT (test_apt_cutoffs[TEST_APT_IDX])
#define TEST_APT_PERM (test_apt_cutoffs_perm[TEST_APT_IDX])

/* The values the assessment states, sec:90b-43-3 and sec:90b-44 */
_Static_assert(CONFIG_ESDM_APT_CUTOFF_1 == 325, "APT cutoff, H = 1");
_Static_assert(CONFIG_ESDM_APT_CUTOFF_3 == 459, "APT cutoff, H = 1/3");
_Static_assert(CONFIG_ESDM_APT_CUTOFF_PERMANENT_3 == 479, "APT cutoff");
_Static_assert(CONFIG_ESDM_APT_CUTOFF_15 == TEST_APT_WINDOW, "APT cutoff");

/************************* What esdm_health.c calls ***************************/

int fips_enabled = 1;

static bool test_panic_param;

bool esdm_enforce_panic_on_permanent_health_failure(void)
{
	return test_panic_param;
}

/* What the health tests did to one entropy source */
struct test_seen {
	unsigned int resets; /* esdm_reset_state() */
	unsigned int startup_done; /* messages, by kind */
	unsigned int startup_failure;
	unsigned int runtime_failure;
	unsigned int permanent_failure;
	unsigned int panic;
};

static struct test_seen seen[esdm_int_es_last];
static unsigned int seen_disabled_warning, seen_unknown;
/* esdm_health_disable() was called */
static bool test_disabled_tests;

void esdm_reset_state(enum esdm_internal_es es)
{
	seen[es].resets++;
}

void esdm_shim_msg(enum esdm_shim_msg level, const char *fmt, ...)
{
	static const char es_str[] = "internal entropy source ";
	char msg[256];
	const char *p;
	unsigned long es;
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	if (level == esdm_shim_msg_warn &&
	    strstr(msg, "NOT SP800-90B compliant")) {
		seen_disabled_warning++;
		return;
	}

	p = strstr(msg, es_str);
	es = p ? strtoul(p + strlen(es_str), NULL, 10) : esdm_int_es_last;
	if (es >= esdm_int_es_last) {
		seen_unknown++;
		fprintf(stderr, "unexpected message: %s", msg);
		return;
	}

	if (level == esdm_shim_msg_panic)
		seen[es].panic++;
	else if (level == esdm_shim_msg_info &&
		 strstr(msg, "startup health tests") &&
		 strstr(msg, "completed"))
		seen[es].startup_done++;
	else if (level == esdm_shim_msg_err &&
		 strstr(msg, "permanent health test failure"))
		seen[es].permanent_failure++;
	else if (level == esdm_shim_msg_err &&
		 strstr(msg, "runtime health test failure"))
		seen[es].runtime_failure++;
	else if (level == esdm_shim_msg_err &&
		 strstr(msg, "startup test failure"))
		seen[es].startup_failure++;
	else {
		seen_unknown++;
		fprintf(stderr, "unexpected message: %s", msg);
	}
}

/****************************** Time stamps ***********************************/

/* The same time stamps through the health tests of the eBPF programs */
static struct esdm_ebpf_percpu_state ebpf[esdm_int_es_last];
static bool ebpf_compare = true;

/* The verdict on a stuck time stamp with fips=1, see test_stuck() */
static enum esdm_health_res stuck_res = esdm_health_fail_drop;
/*
 * The verdict on a time stamp of a healthy source: esdm_health_fail_drop
 * after a permanent failure, see test_permanent()
 */
static enum esdm_health_res good_res = esdm_health_pass;

static uint64_t last_ts[esdm_int_es_last];

static void test_init(void)
{
	enum esdm_internal_es es;

	esdm_ebpf_cfg.health_enabled = 1;
	/* As esdm_ebpf_health_cutoffs() of esdm/es_ebpf/esdm_es_ebpf.c */
	esdm_ebpf_cfg.rct_cutoff = TEST_RCT;
	esdm_ebpf_cfg.rct_cutoff_permanent = TEST_RCT_PERM;
	esdm_ebpf_cfg.apt_cutoff = TEST_APT;
	esdm_ebpf_cfg.apt_cutoff_permanent = TEST_APT_PERM;

	for (es = 0; es < esdm_int_es_last; es++)
		esdm_ebpf_health_reset(&ebpf[es]);
}

static unsigned int test_failures(enum esdm_internal_es es)
{
	return seen[es].startup_failure + seen[es].runtime_failure +
	       seen[es].permanent_failure + seen[es].panic;
}

/*
 * The state reported to the ESDM (esdm_es_ioctl.h) against what the messages
 * and the gate of the output say: every failure that was logged is counted,
 * a permanent failure stays, the tests are disabled without fips=1 and after
 * esdm_health_disable(), and a start-up test that has not passed is the one
 * after a failure once a failure was counted.
 */
static void check_state(enum esdm_internal_es es)
{
	u32 failures = U32_MAX, exp;
	u32 state = esdm_health_state(es, &failures);

	if (seen[es].permanent_failure || seen[es].panic)
		exp = ESDM_ES_HEALTH_PERMANENT_FAILURE;
	else if (!fips_enabled || test_disabled_tests)
		exp = ESDM_ES_HEALTH_DISABLED;
	else if (esdm_sp80090b_startup_complete_es(es))
		exp = ESDM_ES_HEALTH_OPERATIONAL;
	else if (test_failures(es))
		exp = ESDM_ES_HEALTH_FAILURE;
	else
		exp = ESDM_ES_HEALTH_STARTUP;

	CHECK_EQ(state, exp);
	CHECK_EQ(failures, test_failures(es));
}

static enum esdm_health_res feed(enum esdm_internal_es es, uint64_t ts)
{
	/* The comparison ends with the permanent failure, see above */
	bool permanent = seen[es].permanent_failure || seen[es].panic;
	enum esdm_health_res res = esdm_health_test(ts, es);

	last_ts[es] = ts;
	check_state(es);

	if (ebpf_compare && !permanent) {
		uint32_t ebpf_stuck = esdm_ebpf_health_test(&ebpf[es], ts);

		CHECK_EQ(ebpf_stuck, res != esdm_health_pass);
		CHECK_EQ(ebpf[es].startup_done,
			 esdm_sp80090b_startup_complete_es(es));
		CHECK_EQ(ebpf[es].health_failures, test_failures(es));
		CHECK_EQ(ebpf[es].permanent_failure,
			 seen[es].permanent_failure || seen[es].panic);
	}

	return res;
}

/* xorshift64*, Vigna 2016, with a fixed seed: the same sequence in each run */
static uint64_t prng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t prng(void)
{
	prng_state ^= prng_state >> 12;
	prng_state ^= prng_state << 25;
	prng_state ^= prng_state >> 27;

	return prng_state * 0x2545f4914f6cdd1dULL;
}

/* The four bits of a time stamp the APT looks at: any, or any but one */
#define NIB_ANY (-1)
#define NIB_NOT(nib) (-2 - (int)(nib))

/*
 * @n time stamps of a healthy source: the upper bits advance by a random
 * step of up to 40 bits, so that no derivative is zero, the four low bits
 * are @nib. Every one of them must pass the stuck test, unless the entropy
 * source failed permanently before (good_res).
 */
static void feed_good(enum esdm_internal_es es, unsigned int n, int nib)
{
	static uint64_t upper;

	while (n--) {
		uint64_t low;

		if (nib >= 0)
			low = (uint64_t)nib;
		else if (nib == NIB_ANY)
			low = prng() & 15;
		else
			low = ((uint64_t)(-2 - nib) + 1 + prng() % 15) & 15;

		upper += 1 + (prng() >> 24);
		CHECK_EQ(feed(es, upper << 4 | low), good_res);
	}
}

/*
 * A time stamp one after the last: the first of a linear sequence, whose
 * second derivative is not zero yet
 */
static void feed_ramp_start(enum esdm_internal_es es)
{
	CHECK_EQ(feed(es, last_ts[es] + 1), esdm_health_pass);
}

/*
 * @n further time stamps of the linear sequence, all stuck by their second
 * derivative. Their four low bits cycle, so that one of 16 of them matches
 * the base of the APT: the RCT is the test that fails on them.
 */
static void feed_ramp(enum esdm_internal_es es, unsigned int n)
{
	while (n--)
		CHECK_EQ(feed(es, last_ts[es] + 1), stuck_res);
}

/* The start-up test on healthy time stamps */
static void feed_startup(enum esdm_internal_es es)
{
	feed_good(es, TEST_STARTUP_SAMPLES, NIB_ANY);
}

static void expect_at(int line, enum esdm_internal_es es, bool complete,
		      struct test_seen exp)
{
	CHECK(esdm_sp80090b_startup_complete_es(es) == complete,
	      "line %d: start-up test %scomplete", line,
	      complete ? "not " : "");
	/* Compliant: the tests run, i.e. with fips=1, and start-up has passed */
	CHECK(esdm_sp80090b_compliant(es) == (complete && fips_enabled),
	      "line %d: SP800-90B compliance", line);
	CHECK(!memcmp(&seen[es], &exp, sizeof(exp)),
	      "line %d: resets %u/%u, startup done %u/%u, startup failures %u/%u, runtime failures %u/%u, permanent failures %u/%u, panics %u/%u (got/expected)",
	      line, seen[es].resets, exp.resets, seen[es].startup_done,
	      exp.startup_done, seen[es].startup_failure, exp.startup_failure,
	      seen[es].runtime_failure, exp.runtime_failure,
	      seen[es].permanent_failure, exp.permanent_failure, seen[es].panic,
	      exp.panic);
}

/* The state of the start-up test and everything seen so far */
#define EXPECT(es, complete, ...)                                              \
	expect_at(__LINE__, es, complete, (struct test_seen){ __VA_ARGS__ })

/* Multiples of the APT window in (@after, @upto] */
static unsigned int windows_ending(unsigned int after, unsigned int upto)
{
	return upto / TEST_APT_WINDOW - after / TEST_APT_WINDOW;
}

/********************************** Cases *************************************/

/*
 * SP800-90B section 4.3 requirement 4: the start-up test passes with sample
 * 1024 of a healthy source and not before; nothing is reset or reported
 * afterwards.
 */
static void test_startup(enum esdm_internal_es es)
{
	EXPECT(es, false, 0);
	feed_good(es, TEST_STARTUP_SAMPLES - 1, NIB_ANY);
	EXPECT(es, false, 0);
	feed_good(es, 1, NIB_ANY);
	EXPECT(es, true, .startup_done = 1);
	feed_good(es, 5 * TEST_APT_WINDOW, NIB_ANY);
	EXPECT(es, true, .startup_done = 1);
}

/*
 * The stuck test rejects a time stamp whose first, second or third discrete
 * derivative is zero, and it does so without fips=1 as well, where neither
 * the RCT nor the APT nor the start-up test runs (sec:90b-43-1). The verdict
 * is then esdm_health_fail_use instead of esdm_health_fail_drop; the caller,
 * esdm_time_process_common(), adds neither to the ring.
 */
static void test_stuck(enum esdm_internal_es es)
{
	uint64_t base;
	unsigned int i;

	if (!fips_enabled)
		EXPECT(es, true, 0);
	feed_good(es, 8, NIB_ANY);

	/* First derivative: the same value again */
	for (i = 0; i < 3; i++)
		CHECK_EQ(feed(es, last_ts[es]), stuck_res);
	feed_good(es, 8, NIB_ANY);

	/* Second derivative: a linear sequence, from its third value on */
	base = last_ts[es];
	CHECK_EQ(feed(es, base + 1000), esdm_health_pass);
	CHECK_EQ(feed(es, base + 2000), stuck_res);
	CHECK_EQ(feed(es, base + 3000), stuck_res);
	feed_good(es, 8, NIB_ANY);

	/* Third derivative: a quadratic sequence, from its fourth value on */
	base = last_ts[es];
	CHECK_EQ(feed(es, base + 1000 * 1), esdm_health_pass);
	CHECK_EQ(feed(es, base + 1000 * 4), esdm_health_pass);
	CHECK_EQ(feed(es, base + 1000 * 9), stuck_res);
	CHECK_EQ(feed(es, base + 1000 * 16), stuck_res);
	CHECK_EQ(feed(es, base + 1000 * 25), stuck_res);

	/* A cubic sequence passes */
	base = last_ts[es];
	for (i = 1; i <= 8; i++)
		CHECK_EQ(feed(es, base + 1000 * i * i * i), esdm_health_pass);

	if (!fips_enabled) {
		/* Neither test fails, however long the source is stuck */
		for (i = 0; i < TEST_RCT_PERM + 2 * TEST_APT_WINDOW; i++)
			CHECK_EQ(feed(es, last_ts[es]), stuck_res);
		EXPECT(es, true, 0);
	}
}

static void test_stuck_no_fips(enum esdm_internal_es es)
{
	fips_enabled = 0;
	ebpf_compare = false;
	stuck_res = esdm_health_fail_use;
	test_stuck(es);
}

/*
 * A source stuck at one value from its first time stamp on. The first value
 * passes - nothing precedes it -, every further one is rejected. The RCT
 * fails with identical value C = TEST_RCT + 1, the APT with the identical
 * value TEST_APT of its first window, whichever comes first: the RCT up to an
 * oversampling rate of 17.
 *
 * From an oversampling rate of 18 on, the RCT does not fail on this source
 * at all: the APT fails permanently with value 512 of the first window,
 * before the 30 * ESDM_ES_OSR repetitions are reached, and the permanent
 * failure ends the testing of the entropy source. sec:90b-45 states that the
 * RCT fails with certainty; it is a test that does, and earlier.
 */
static void test_constant(enum esdm_internal_es es)
{
	unsigned int rct = TEST_RCT + 1, apt = TEST_APT;
	unsigned int first = rct < apt ? rct : apt, i;

	CHECK_EQ(feed(es, 0x1234567), esdm_health_pass);
	for (i = 2; i < first; i++)
		CHECK_EQ(feed(es, 0x1234567), esdm_health_fail_drop);
	EXPECT(es, false, 0);

	CHECK_EQ(feed(es, 0x1234567), esdm_health_fail_drop);
	CHECK_EQ(test_failures(es), 1);
	CHECK_EQ(seen[es].resets, 1);
	CHECK(!esdm_sp80090b_startup_complete_es(es), "output not gated");
	CHECK_EQ(ebpf[es].health_test, rct < apt ? esdm_ebpf_health_test_rct :
						   esdm_ebpf_health_test_apt);

	if (rct < apt)
		return;

	EXPECT(es, false, .resets = 1, .permanent_failure = 1);
	for (i = 0; i < TEST_APT_WINDOW; i++)
		CHECK_EQ(feed(es, 0x1234567), esdm_health_fail_drop);
	EXPECT(es, false, .resets = 1, .permanent_failure = 1);
}

/*
 * The RCT during the start-up test, up to the permanent failure. Sample 6 is
 * the first stuck one, so that stuck time stamp s is sample 5 + s.
 *
 * Intermittent failure with s = TEST_RCT and not before, and with every
 * further stuck time stamp, as the count goes on. Permanent failure with
 * s = TEST_RCT_PERM.
 *
 * The entropy source is reset with the first failure, and not with the
 * further ones of the same APT window. A window that ends within the failure
 * resets twice: at its end, and with the first failure of the next window.
 * The APT counts a time stamp before the RCT does, so that both resets
 * happen with the last time stamp of the window.
 */
static unsigned int rct_startup_permanent(enum esdm_internal_es es,
					  bool do_panic)
{
	unsigned int first = 5 + TEST_RCT, perm = 5 + TEST_RCT_PERM, resets;

	/* Not at the end of a window, where the order of the tests matters */
	CHECK(first % TEST_APT_WINDOW && perm % TEST_APT_WINDOW,
	      "failure at the end of an APT window");
	/* The start-up test has not passed before the failure */
	CHECK(first < TEST_STARTUP_SAMPLES, "failure after the start-up test");

	feed_good(es, 4, NIB_ANY);
	feed_ramp_start(es);
	feed_ramp(es, TEST_RCT - 1);
	EXPECT(es, false, 0);

	feed_ramp(es, 1);
	EXPECT(es, false, .resets = 1, .startup_failure = 1);

	feed_ramp(es, TEST_RCT_PERM - TEST_RCT - 1);
	EXPECT(es, false, .resets = 1 + 2 * windows_ending(first, perm - 1),
	       .startup_failure = TEST_RCT_PERM - TEST_RCT);

	feed_ramp(es, 1);
	resets = 1 + 2 * windows_ending(first, perm);
	EXPECT(es, false, .resets = resets,
	       .startup_failure = TEST_RCT_PERM - TEST_RCT,
	       .permanent_failure = !do_panic, .panic = do_panic);

	return resets;
}

/*
 * After a permanent failure the entropy source delivers nothing until the
 * module is loaded again (SP800-90B section 4.3 requirement 2, sec:90b-43-2),
 * with and without the module parameter
 * esdm_panic_on_permanent_health_failure: every further time stamp of the
 * entropy source is dropped, whether stuck or healthy, however many follow,
 * so that the start-up test does not pass again. Nothing is reset, counted or
 * reported any more. The other entropy source is not affected.
 *
 * @seen_es what the health tests did up to and including the failure
 */
static void test_permanent(enum esdm_internal_es es, struct test_seen seen_es)
{
	enum esdm_internal_es other =
		es == esdm_int_es_irq ? esdm_int_es_sched : esdm_int_es_irq;
	unsigned int i;

	CHECK(seen_es.permanent_failure == 1, "no permanent failure");
	CHECK(!memcmp(&seen[es], &seen_es, sizeof(seen_es)),
	      "state at the permanent failure");

	/* The source stays in the failure: the tests do not count again */
	for (i = 0; i < TEST_RCT_PERM + TEST_APT_WINDOW; i++)
		CHECK_EQ(feed(es, last_ts[es]), esdm_health_fail_drop);
	EXPECT(other, false, 0);

	/* The source operates correctly again: more than a start-up test */
	good_res = esdm_health_fail_drop;
	feed_good(es, 2 * TEST_RESTART_SAMPLES, NIB_ANY);
	good_res = esdm_health_pass;

	CHECK(!esdm_sp80090b_startup_complete_es(es), "output not gated");
	CHECK(!esdm_sp80090b_compliant(es), "SP800-90B compliance");
	CHECK(!memcmp(&seen[es], &seen_es, sizeof(seen_es)),
	      "events processed after a permanent failure");

	feed_startup(other);
	EXPECT(other, true, .startup_done = 1);
	CHECK(!esdm_sp80090b_startup_complete_es(es), "output not gated");
}

/* A permanent failure of the RCT is sticky */
static void test_rct_permanent_sticky(enum esdm_internal_es es)
{
	unsigned int resets = rct_startup_permanent(es, false);

	test_permanent(es, (struct test_seen){
				   .resets = resets,
				   .startup_failure = TEST_RCT_PERM - TEST_RCT,
				   .permanent_failure = 1,
			   });
}

/*
 * With esdm_panic_on_permanent_health_failure, a permanent failure panics
 * the kernel instead. Until the panic - which the shim returns from -, every
 * time stamp of every entropy source is dropped, no test runs and the
 * start-up test of the failed entropy source does not pass again.
 */
static void test_rct_permanent_panic(enum esdm_internal_es es)
{
	enum esdm_internal_es other =
		es == esdm_int_es_irq ? esdm_int_es_sched : esdm_int_es_irq;
	struct test_seen seen_es, seen_other;
	unsigned int i;

	test_panic_param = true;
	feed_startup(other);
	rct_startup_permanent(es, true);

	ebpf_compare = false;
	seen_es = seen[es];
	seen_other = seen[other];
	for (i = 0; i < 2 * TEST_RESTART_SAMPLES; i++) {
		CHECK_EQ(feed(es, prng()), esdm_health_fail_drop);
		CHECK_EQ(feed(other, prng()), esdm_health_fail_drop);
	}
	CHECK(!esdm_sp80090b_startup_complete_es(es), "output not gated");
	CHECK(!memcmp(&seen[es], &seen_es, sizeof(seen_es)),
	      "events processed");
	CHECK(!memcmp(&seen[other], &seen_other, sizeof(seen_other)),
	      "events processed");
	CHECK_EQ(seen[other].panic, 0);
}

/*
 * The RCT at runtime: a time stamp that passes resets its count, an
 * intermittent failure gates the output, resets the entropy source and
 * restarts the start-up test.
 *
 * The failure is sample 102 + 2 * TEST_RCT after the start-up test. The APT
 * window it falls into does not count: the start-up test passes with its
 * remaining samples and 1024 further ones, and not before. The end of that
 * window resets the entropy source a second time.
 */
static void test_rct_runtime(enum esdm_internal_es es)
{
	unsigned int in_window = (102 + 2 * TEST_RCT) % TEST_APT_WINDOW;
	unsigned int needed =
		TEST_APT_WINDOW - in_window + TEST_STARTUP_SAMPLES;

	feed_startup(es);
	feed_good(es, 100, NIB_ANY);

	/* One below the cutoff, twice, with one time stamp between */
	feed_ramp_start(es);
	feed_ramp(es, TEST_RCT - 1);
	feed_good(es, 1, NIB_ANY);
	feed_ramp_start(es);
	feed_ramp(es, TEST_RCT - 1);
	EXPECT(es, true, .startup_done = 1);

	feed_ramp(es, 1);
	EXPECT(es, false, .resets = 1, .startup_done = 1, .runtime_failure = 1);

	feed_good(es, needed - 1, NIB_ANY);
	EXPECT(es, false, .resets = 2, .startup_done = 1, .runtime_failure = 1);
	feed_good(es, 1, NIB_ANY);
	EXPECT(es, true, .resets = 2, .startup_done = 2, .runtime_failure = 1);
}

/* One APT window with @equal values equal to its first one, itself included */
static void feed_apt_window(enum esdm_internal_es es, unsigned int nib,
			    unsigned int equal)
{
	feed_good(es, equal, (int)nib);
	feed_good(es, TEST_APT_WINDOW - equal, NIB_NOT(nib));
}

/*
 * The APT at runtime. None of the time stamps is stuck, so that the RCT does
 * not count. A window with TEST_APT - 1 values equal to its first one
 * passes. The next one fails with value TEST_APT: intermittently, then with
 * every further such value, and permanently with value TEST_APT_PERM. From
 * an oversampling rate of 15 on both cutoffs are the window size and the
 * first failure is the permanent one.
 *
 * The health tests do not reject the time stamps the APT fails on
 * (esdm_health_pass, checked by feed_good()): the reset and the gate of the
 * output keep them from being used.
 *
 * The permanent failure is sticky, see test_permanent().
 */
static void test_apt_runtime(enum esdm_internal_es es)
{
	bool intermittent = TEST_APT < TEST_APT_PERM;
	unsigned int further = intermittent ? TEST_APT_PERM - TEST_APT - 1 : 0;

	feed_startup(es);
	feed_apt_window(es, 3, TEST_APT - 1);
	EXPECT(es, true, .startup_done = 1);

	feed_good(es, TEST_APT - 1, 9);
	EXPECT(es, true, .startup_done = 1);

	if (intermittent) {
		feed_good(es, 1, 9);
		EXPECT(es, false, .resets = 1, .startup_done = 1,
		       .runtime_failure = 1);

		/* Now failures of the restarted start-up test */
		feed_good(es, further, 9);
		EXPECT(es, false, .resets = 1, .startup_done = 1,
		       .runtime_failure = 1, .startup_failure = further);
	}

	feed_good(es, 1, 9);
	EXPECT(es, false, .resets = 1, .startup_done = 1,
	       .runtime_failure = intermittent, .startup_failure = further,
	       .permanent_failure = 1);

	test_permanent(es, (struct test_seen){
				   .resets = 1,
				   .startup_done = 1,
				   .runtime_failure = intermittent,
				   .startup_failure = further,
				   .permanent_failure = 1,
			   });
}

/*
 * An intermittent failure of the APT at runtime: the rest of the window it
 * fell into does not count, its end resets the entropy source a second time
 * and the start-up test passes 1024 samples later.
 */
static void test_apt_runtime_intermittent(enum esdm_internal_es es)
{
	if (TEST_APT == TEST_APT_PERM)
		return;

	feed_startup(es);
	feed_good(es, TEST_APT, 0);
	EXPECT(es, false, .resets = 1, .startup_done = 1, .runtime_failure = 1);
	feed_good(es, TEST_APT_WINDOW - TEST_APT, NIB_NOT(0));
	EXPECT(es, false, .resets = 2, .startup_done = 1, .runtime_failure = 1);

	feed_good(es, TEST_STARTUP_SAMPLES - 1, NIB_ANY);
	EXPECT(es, false, .resets = 2, .startup_done = 1, .runtime_failure = 1);
	feed_good(es, 1, NIB_ANY);
	EXPECT(es, true, .resets = 2, .startup_done = 2, .runtime_failure = 1);
}

/*
 * The APT during the start-up test: a first window one value below the
 * cutoff counts for the start-up test, which passes with sample 1024.
 */
static void test_apt_startup_pass(enum esdm_internal_es es)
{
	feed_apt_window(es, 15, TEST_APT - 1);
	feed_good(es, TEST_APT_WINDOW - 1, NIB_ANY);
	EXPECT(es, false, 0);
	feed_good(es, 1, NIB_ANY);
	EXPECT(es, true, .startup_done = 1);
}

/*
 * The APT during the start-up test: a first window at the cutoff fails it
 * and does not count. The start-up test passes with the 1024 samples that
 * follow the window. From an oversampling rate of 15 on the failure is the
 * permanent one, which is sticky, see test_permanent().
 */
static void test_apt_startup_fail(enum esdm_internal_es es)
{
	feed_good(es, TEST_APT - 1, 6);
	EXPECT(es, false, 0);
	feed_good(es, 1, 6);

	if (TEST_APT == TEST_APT_PERM) {
		test_permanent(es,
			       (struct test_seen){ .resets = 1,
						   .permanent_failure = 1 });
		return;
	}

	EXPECT(es, false, .resets = 1, .startup_failure = 1);
	feed_good(es, TEST_APT_WINDOW - TEST_APT, NIB_NOT(6));
	EXPECT(es, false, .resets = 2, .startup_failure = 1);

	feed_good(es, TEST_STARTUP_SAMPLES - 1, NIB_ANY);
	EXPECT(es, false, .resets = 2, .startup_failure = 1);
	feed_good(es, 1, NIB_ANY);
	EXPECT(es, true, .resets = 2, .startup_done = 1, .startup_failure = 1);
}

/*
 * The APT compares with the first value of its window and starts anew with
 * each window (SP800-90B section 4.4.2):
 *
 * - 511 equal values that differ from the first one of the window pass.
 * - TEST_APT - 1 values equal to the first one at the end of a window and
 *   TEST_APT - 1 of them at the start of the next pass.
 *
 * Neither window fails the start-up test, which passes with sample 1024.
 */
static void test_apt_window(enum esdm_internal_es es)
{
	feed_good(es, 1, 4);
	feed_good(es, TEST_APT_WINDOW - 1, 11);
	EXPECT(es, false, 0);

	feed_good(es, 1, 11);
	feed_good(es, TEST_APT_WINDOW - (TEST_APT - 1), NIB_NOT(11));
	feed_good(es, TEST_APT - 2, 11);
	EXPECT(es, true, .startup_done = 1);

	feed_apt_window(es, 11, TEST_APT - 1);
	EXPECT(es, true, .startup_done = 1);
}

/*
 * The entropy sources are tested apart: the failure of one neither fails nor
 * delays the start-up test of the other.
 */
static void test_independent(enum esdm_internal_es es)
{
	enum esdm_internal_es other =
		es == esdm_int_es_irq ? esdm_int_es_sched : esdm_int_es_irq;
	unsigned int i;

	CHECK_EQ(feed(other, 42), esdm_health_pass);
	for (i = 1; i < TEST_STARTUP_SAMPLES; i++) {
		feed_good(es, 1, NIB_ANY);
		CHECK_EQ(feed(other, 42), esdm_health_fail_drop);
	}
	EXPECT(es, false, 0);
	feed_good(es, 1, NIB_ANY);
	EXPECT(es, true, .startup_done = 1);

	CHECK(!esdm_sp80090b_startup_complete_es(other), "output not gated");
	CHECK(seen[other].resets, "failed entropy source not reset");
	CHECK(test_failures(other), "failure not reported");
	CHECK_EQ(seen[other].startup_done, 0);
}

/*
 * The state the module reports to the ESDM with ESDM_IRQ_HEALTH and
 * ESDM_SCHED_HEALTH, through the states of an entropy source: the start-up
 * test, operation, a failure at runtime with the start-up test it restarts,
 * operation again with the failure still counted, and the permanent failure,
 * which stays. check_state() asserts the state after every time stamp of
 * every case; this case states the sequence.
 */
static void test_health_state(enum esdm_internal_es es)
{
	u32 failures;

	CHECK_EQ(esdm_health_state(es, &failures), ESDM_ES_HEALTH_STARTUP);
	CHECK_EQ(failures, 0);
	feed_good(es, TEST_STARTUP_SAMPLES - 1, NIB_ANY);
	CHECK_EQ(esdm_health_state(es, &failures), ESDM_ES_HEALTH_STARTUP);
	feed_good(es, 1, NIB_ANY);
	CHECK_EQ(esdm_health_state(es, &failures), ESDM_ES_HEALTH_OPERATIONAL);
	CHECK_EQ(failures, 0);

	/* The RCT at its cutoff */
	feed_ramp_start(es);
	feed_ramp(es, TEST_RCT);
	CHECK_EQ(esdm_health_state(es, &failures), ESDM_ES_HEALTH_FAILURE);
	CHECK_EQ(failures, 1);

	feed_good(es, TEST_RESTART_SAMPLES, NIB_ANY);
	CHECK_EQ(esdm_health_state(es, &failures), ESDM_ES_HEALTH_OPERATIONAL);
	CHECK_EQ(failures, 1);

	/* Up to its permanent cutoff: a failure with every time stamp */
	feed_ramp_start(es);
	feed_ramp(es, TEST_RCT_PERM);
	CHECK_EQ(esdm_health_state(es, &failures),
		 ESDM_ES_HEALTH_PERMANENT_FAILURE);
	CHECK_EQ(failures, 1 + TEST_RCT_PERM - TEST_RCT + 1);

	good_res = esdm_health_fail_drop;
	feed_good(es, TEST_RESTART_SAMPLES, NIB_ANY);
	CHECK_EQ(esdm_health_state(es, &failures),
		 ESDM_ES_HEALTH_PERMANENT_FAILURE);
	CHECK_EQ(failures, 1 + TEST_RCT_PERM - TEST_RCT + 1);
}

/*
 * esdm_health_disable(), which the module calls for a timer found too coarse:
 * no test runs any more, the stuck test included, and the start-up test
 * counts as passed. With fips=1 the kernel log is told that the module is not
 * SP800-90B compliant, and esdm_sp80090b_compliant() says so.
 */
static void test_disabled(enum esdm_internal_es es)
{
	unsigned int i;

	ebpf_compare = false;
	esdm_health_disable();
	test_disabled_tests = true;
	CHECK_EQ(seen_disabled_warning, 1);

	CHECK(esdm_sp80090b_startup_complete_es(es), "output gated");
	CHECK(!esdm_sp80090b_compliant(es), "compliant without health tests");
	for (i = 0; i < TEST_RCT_PERM + 2 * TEST_APT_WINDOW; i++)
		CHECK_EQ(feed(es, 42), esdm_health_pass);
	CHECK(!memcmp(&seen[es], &(struct test_seen){ 0 }, sizeof(seen[es])),
	      "health tests ran");
}

/*
 * The stuck test of the kernel module takes its derivatives in 32 bits
 * (esdm_delta()): time stamps that differ by a multiple of 2^32 are stuck.
 * The eBPF programs take them in 64 bits and pass these time stamps. This is
 * the behavior of the code as it is; no document states either of them.
 */
static void test_stuck_32bit(enum esdm_internal_es es)
{
	uint64_t base;
	uint32_t ebpf_stuck;

	feed_good(es, 8, NIB_ANY);
	base = last_ts[es];

	ebpf_compare = false;
	CHECK_EQ(feed(es, base + (1ULL << 32)), esdm_health_fail_drop);
	ebpf_stuck = esdm_ebpf_health_test(&ebpf[es], base + (1ULL << 32));
	CHECK_EQ(ebpf_stuck, 0);
}

/*
 * The APT cutoffs of kernel/shared/esdm_health_cutoffs.h from the formula it
 * states: C = 2 + qbinom(1 - alpha, 511, 2^(-1/osr)) in the notation of R,
 * capped at the window size (FIPS 140-3 IG D.K resolution 16). qbinom is the
 * smallest k with P(X <= k) >= 1 - alpha, i.e. with P(X > k) <= alpha: the
 * upper tail is summed from k = 511 downwards, which resolves alpha = 2^-60
 * as well.
 */
static unsigned int apt_cutoff(unsigned int osr, int alpha_log2)
{
	const unsigned int n = TEST_APT_WINDOW - 1;
	long double log_p = -logl(2) / osr, log_q = logl(-expm1l(log_p));
	long double alpha = ldexpl(1, alpha_log2), tail = 0;
	unsigned int k;

	for (k = n; k > 0; k--) {
		tail += expl(lgammal(n + 1) - lgammal(k + 1) -
			     lgammal(n - k + 1) + k * log_p + (n - k) * log_q);
		if (tail > alpha)
			break;
	}

	return k + 2 > TEST_APT_WINDOW ? TEST_APT_WINDOW : k + 2;
}

static void test_cutoff_table(void)
{
	unsigned int osr;

	CHECK_EQ(sizeof(test_apt_cutoffs) / sizeof(test_apt_cutoffs[0]),
		 ESDM_APT_CUTOFFS_NUM);
	CHECK_EQ(sizeof(test_apt_cutoffs_perm) /
			 sizeof(test_apt_cutoffs_perm[0]),
		 ESDM_APT_CUTOFFS_NUM);

	for (osr = 1; osr <= ESDM_APT_CUTOFFS_NUM; osr++) {
		CHECK_EQ(test_apt_cutoffs[osr - 1], apt_cutoff(osr, -30));
		CHECK_EQ(test_apt_cutoffs_perm[osr - 1], apt_cutoff(osr, -60));
	}
}

/********************************** Runner ************************************/

static const struct test_case {
	const char *name;
	void (*run)(enum esdm_internal_es es);
} test_cases[] = {
	{ "start-up test", test_startup },
	{ "stuck test", test_stuck },
	{ "stuck test without fips=1", test_stuck_no_fips },
	{ "stuck test in 32 bits", test_stuck_32bit },
	{ "constant time stamp", test_constant },
	{ "RCT permanent failure, sticky", test_rct_permanent_sticky },
	{ "RCT permanent failure, panic", test_rct_permanent_panic },
	{ "RCT at runtime", test_rct_runtime },
	{ "APT at runtime", test_apt_runtime },
	{ "APT at runtime, intermittent", test_apt_runtime_intermittent },
	{ "APT during start-up, pass", test_apt_startup_pass },
	{ "APT during start-up, fail", test_apt_startup_fail },
	{ "APT window", test_apt_window },
	{ "independent entropy sources", test_independent },
	{ "state reported to the ESDM", test_health_state },
	{ "health tests disabled", test_disabled },
};

/* @return 0 if the case passed */
static int test_run(const struct test_case *tc, enum esdm_internal_es es)
{
	int status;
	pid_t pid;

	fflush(NULL);
	pid = fork();
	if (pid < 0)
		return 1;

	if (!pid) {
		test_init();
		tc->run(es);
		esdm_health_exit();
		CHECK_EQ(seen_unknown, 0);
		if (common_test_failures)
			fprintf(stderr, "FAIL: %s, entropy source %u\n",
				tc->name, (unsigned int)es);
		fflush(NULL);
		_exit(common_test_failures ? 1 : 0);
	}

	if (waitpid(pid, &status, 0) != pid)
		return 1;

	return !WIFEXITED(status) || WEXITSTATUS(status);
}

int main(void)
{
	enum esdm_internal_es es;
	size_t i;

	test_cutoff_table();

	for (i = 0; i < sizeof(test_cases) / sizeof(test_cases[0]); i++) {
		for (es = 0; es < esdm_int_es_last; es++)
			CHECK(!test_run(&test_cases[i], es), "%s",
			      test_cases[i].name);
	}

	printf("esdm_es health tests, oversampling rate %u: RCT %u/%u, APT %u/%u\n",
	       (unsigned int)ESDM_ES_OSR, TEST_RCT, TEST_RCT_PERM, TEST_APT,
	       TEST_APT_PERM);

	return common_test_result("esdm_es_health");
}
