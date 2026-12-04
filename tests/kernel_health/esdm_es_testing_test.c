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
 * The raw entropy interface of the kernel module esdm_es: the runs of
 * consecutive values it hands out.
 *
 * The unit under test is kernel/esdm_es/esdm_testing.c itself, compiled for
 * user space against shim/esdm_kernel_shim_testing.h, once as the module with
 * the interrupt entropy source has it (TEST_SCHED undefined: a reader sleeps
 * on a wait queue) and once as the one with the scheduler entropy source has
 * it (a reader polls). The test reads the debugfs file of the raw data through
 * its file operations, as read(2) does, and plays the entropy source: event n
 * offers the value n to the interface, as esdm_time_process_common() offers
 * the delta of an event, and counts as processed by the entropy source when
 * the interface does not record it.
 *
 * Expected, SP800-90B section 3.1.1: item 1 admits a data set concatenated
 * of sets of at least 1000 consecutive samples, item 3 asks for 1000
 * consecutive samples after a restart. A run - the values between two
 * resets of the ring - therefore holds ESDM_TESTING_RINGBUFFER_SIZE = 1024
 * consecutive values where the reader asks for as many, and a read of
 * 1000 values, the unit of esdm-getrawentropy, is one run. The values of a
 * run are consecutive also when more events arrive than the ring holds
 * before the reader copies them.
 *
 * Each case runs in a process of its own, as the state of the interface is
 * static to esdm_testing.c and starts as the module has it when loaded.
 */

#include <stdarg.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

/* The headers of the kernel module, on top of the shim */
#include <linux/atomic.h>

#include "esdm_testing.h"

#include "common_test.h"

/* The ring of esdm_testing.c, which keeps the constant to itself */
#define TEST_RING 1024
/* What esdm-getrawentropy reads at once: RAWENTROPY_SAMPLES values */
#define TEST_TOOL_SAMPLES 1000

#ifdef TEST_SCHED
#define TEST_FILE "esdm_raw_sched_hires"
#define TEST_STORE esdm_raw_sched_hires_entropy_store
#define TEST_BOOT_PARAM esdm_shim_param_boot_raw_sched_hires_test
#else
#define TEST_FILE "esdm_raw_hires"
#define TEST_STORE esdm_raw_hires_entropy_store
#define TEST_BOOT_PARAM esdm_shim_param_boot_raw_hires_test
#endif

extern unsigned int *TEST_BOOT_PARAM;

/************************* What esdm_testing.c calls **************************/

static const struct file_operations *test_fops;
static unsigned int seen_enable, seen_disable, seen_unknown;

/* Events: the number of the last one, and how many were not recorded */
static uint64_t test_events, test_processed;
/* Events that arrive per wait of the reader, and between two runs */
static unsigned int test_burst = 1, test_gap;
/* Waits of the reader, bounded: a reader that never finds its data */
static unsigned int test_waits;
#define TEST_MAX_WAITS (64 * TEST_RING)

static void test_event(void)
{
	if (!TEST_STORE(++test_events))
		test_processed++;
}

void esdm_shim_wait(void)
{
	unsigned int i;

	test_waits++;
	for (i = 0; i < test_burst; i++)
		test_event();
}

/* A reader that waits without end is interrupted, which fails its case */
bool esdm_shim_signal_pending(void)
{
	return test_waits > TEST_MAX_WAITS;
}

int esdm_shim_locked_down(void)
{
	return 0;
}

u64 esdm_shim_random_get_entropy(void)
{
	return test_events;
}

void esdm_shim_debugfs_file(const char *name,
			    const struct file_operations *fops)
{
	if (!strcmp(name, TEST_FILE))
		test_fops = fops;
}

void esdm_shim_msg(enum esdm_shim_msg level, const char *fmt, ...)
{
	char msg[256];
	unsigned int i;
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	if (level == esdm_shim_msg_warn &&
	    strstr(msg, "Enabling data collection")) {
		seen_enable++;
	} else if (level == esdm_shim_msg_warn &&
		   strstr(msg, "Disabling data collection")) {
		seen_disable++;
		/* The events until the reader asks for the next run */
		for (i = 0; i < test_gap; i++)
			test_event();
	} else if (level != esdm_shim_msg_info) {
		seen_unknown++;
		fprintf(stderr, "unexpected message: %s", msg);
	}
}

/******************************** Reading *************************************/

static uint64_t test_buf[4 * TEST_RING];

/* read(2) of @bytes from the debugfs file, @return the values read */
static size_t test_read(size_t bytes)
{
	loff_t pos = 0;
	ssize_t ret;

	CHECK(bytes <= sizeof(test_buf), "read too large");
	memset(test_buf, 0xff, sizeof(test_buf));
	ret = test_fops->read(NULL, (char *)test_buf, bytes, &pos);
	CHECK(ret >= 0, "read failed: %zd", ret);
	if (ret < 0)
		return 0;
	CHECK_EQ((size_t)ret % sizeof(uint64_t), 0);
	CHECK_EQ(pos, ret);

	return (size_t)ret / sizeof(uint64_t);
}

/*
 * The runs of consecutive values in the @n values read.
 *
 * @shortest [out] length of the shortest run but the last one, which the
 *		   end of the read cuts off; @n if there is one run
 * @return number of runs
 */
static unsigned int test_runs(size_t n, size_t *shortest)
{
	unsigned int runs = n ? 1 : 0;
	size_t i, start = 0;

	*shortest = n;
	for (i = 1; i < n; i++) {
		if (test_buf[i] == test_buf[i - 1] + 1)
			continue;
		if (i - start < *shortest)
			*shortest = i - start;
		start = i;
		runs++;
	}

	return runs;
}

/* A read of @values values: @runs runs, none but the last below @shortest */
static void expect_read(size_t values, unsigned int runs, size_t shortest)
{
	size_t n = test_read(values * sizeof(uint64_t)), min;

	CHECK_EQ(n, values);
	CHECK_EQ(test_runs(n, &min), runs);
	CHECK(min >= shortest, "shortest run: %zu values, expected %zu", min,
	      shortest);
	/* One collection per run, announced in the kernel log */
	CHECK_EQ(seen_enable, runs);
	CHECK_EQ(seen_disable, runs);
}

/********************************** Cases *************************************/

/*
 * esdm-getrawentropy reads 1000 values at once: they are one run, the
 * 1000 consecutive samples of SP800-90B section 3.1.1. The events while the
 * interface does not collect are processed by the entropy source.
 */
static void test_tool_read(void)
{
	test_gap = 3;
	expect_read(TEST_TOOL_SAMPLES, 1, TEST_TOOL_SAMPLES);
	CHECK_EQ(test_buf[0], 1);
	CHECK_EQ(test_events, TEST_TOOL_SAMPLES + test_gap);
	CHECK_EQ(test_processed, test_gap);

	seen_enable = seen_disable = 0;
	expect_read(TEST_TOOL_SAMPLES, 1, TEST_TOOL_SAMPLES);
	CHECK_EQ(test_buf[0], TEST_TOOL_SAMPLES + test_gap + 1);
}

/* A run holds as many values as the ring */
static void test_ring_read(void)
{
	expect_read(TEST_RING, 1, TEST_RING);
}

/*
 * A read of more than a run is a concatenation of runs of the ring size,
 * with the events between them missing.
 */
static void test_long_read(void)
{
	test_gap = 5;
	expect_read(3 * TEST_RING + 100, 4, TEST_RING);
	CHECK_EQ(test_buf[TEST_RING], TEST_RING + test_gap + 1);
}

/* A read of less than a run, and one that is no multiple of a value */
static void test_short_read(void)
{
	expect_read(100, 1, 100);

	CHECK_EQ(test_read(3 * sizeof(uint64_t) + 5), 3);
	CHECK_EQ(test_runs(3, &(size_t){ 0 }), 1);
}

/*
 * More events than the ring holds arrive before the reader copies them: the
 * run is the first values since the collection began, without a gap. The
 * ring neither overwrites values not copied yet nor leaves the reader
 * waiting, and the entropy source processes what does not fit.
 */
static void test_burst_read(void)
{
	test_burst = 3 * TEST_RING - 100;
	expect_read(TEST_RING, 1, TEST_RING);
	CHECK_EQ(test_buf[0], 1);
	CHECK_EQ(test_waits, 1);
	CHECK_EQ(test_processed, test_burst - TEST_RING);

	/* The ring exactly full */
	test_burst = TEST_RING;
	test_waits = 0;
	seen_enable = seen_disable = 0;
	expect_read(TEST_RING, 1, TEST_RING);
	CHECK_EQ(test_waits, 1);
}

/*
 * The restart test: with the module parameter set when the module is loaded,
 * the interface records the first events until the ring is full. A read
 * hands out these, the 1000 consecutive samples after a restart of SP800-90B
 * section 3.1.1 item 3, without enabling the collection.
 */
static void test_boot_read(void)
{
	unsigned int i;

	*TEST_BOOT_PARAM = 1;
	for (i = 0; i < 2 * TEST_RING; i++)
		test_event();
	CHECK_EQ(test_processed, TEST_RING);
	CHECK_EQ(*TEST_BOOT_PARAM, 2);

	CHECK_EQ(test_read(TEST_TOOL_SAMPLES * sizeof(uint64_t)),
		 TEST_TOOL_SAMPLES);
	CHECK_EQ(test_runs(TEST_TOOL_SAMPLES, &(size_t){ 0 }), 1);
	CHECK_EQ(test_buf[0], 1);
	CHECK_EQ(seen_enable, 0);
	CHECK_EQ(test_waits, 0);
}

/********************************** Runner ************************************/

static const struct test_case {
	const char *name;
	void (*run)(void);
} test_cases[] = {
	{ "read of esdm-getrawentropy", test_tool_read },
	{ "read of the ring size", test_ring_read },
	{ "read of several runs", test_long_read },
	{ "short read", test_short_read },
	{ "burst of events", test_burst_read },
	{ "boot time data", test_boot_read },
};

/* @return 0 if the case passed */
static int test_run(const struct test_case *tc)
{
	int status;
	pid_t pid;

	fflush(NULL);
	pid = fork();
	if (pid < 0)
		return 1;

	if (!pid) {
		CHECK_EQ(esdm_test_init(), 0);
		CHECK(test_fops && test_fops->read, "no debugfs file");
		if (test_fops && test_fops->read)
			tc->run();
		esdm_test_exit();
		CHECK_EQ(seen_unknown, 0);
		CHECK(test_waits <= TEST_MAX_WAITS,
		      "reader waited without end");
		if (common_test_failures)
			fprintf(stderr, "FAIL: %s\n", tc->name);
		fflush(NULL);
		_exit(common_test_failures ? 1 : 0);
	}

	if (waitpid(pid, &status, 0) != pid)
		return 1;

	return !WIFEXITED(status) || WEXITSTATUS(status);
}

int main(void)
{
	unsigned int failed = 0;
	size_t i;

	for (i = 0; i < sizeof(test_cases) / sizeof(test_cases[0]); i++)
		failed += !!test_run(&test_cases[i]);
	CHECK_EQ(failed, 0);

	return common_test_result("esdm_es_testing " TEST_FILE);
}
