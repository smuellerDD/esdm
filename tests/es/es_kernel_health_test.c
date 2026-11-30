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
 * What the ESDM does with the state of the health tests that the kernel
 * module esdm_es reports for its interrupt and its scheduler entropy source
 * (ESDM_IRQ_HEALTH, ESDM_SCHED_HEALTH of esdm_es_ioctl.h), without the
 * module: esdm/esdm_es_kernel_health.c, which both entropy sources use.
 *
 * - A module without the IOCTL: the descriptor of a device that knows no
 *   such IOCTL stands for it. The state stays unknown, the IOCTL is not
 *   issued again and the status is the one the module rendered, unchanged.
 * - The status: the members health_state, health_test_failures and
 *   permanent_failure are added to the JSON object of the module, the latter
 *   two as the eBPF entropy sources name them.
 * - The log: a failure, a permanent failure and failures the entropy source
 *   recovered from are logged as errors once, not with every report.
 *
 * With /dev/esdm_es present and accessible, the state of both entropy
 * sources is read from the module as well; without it, that part is left
 * out and the test still counts.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "esdm_es_kernel_health.h"
#include "esdm_logger.h"

#include "common_test.h"

static const char kernel_json[] =
	"{\"drbg_for_operating_entropy_pool\":\"XDRBG\",\"available_entropy\":0,\"standards_compliance\":\"\",\"high_resolution_timer\":true}";

static char log_path[] = "/tmp/esdm_es_kernel_health_test_XXXXXX";

/* Lines of the log that contain @what */
static unsigned int logged(const char *what)
{
	FILE *f = fopen(log_path, "r");
	char line[1024];
	unsigned int n = 0;

	fflush(NULL);
	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f))
		n += !!strstr(line, what);
	fclose(f);

	return n;
}

#define LOG_FAILURE "health test failure reported"
#define LOG_PERMANENT "permanent health test failure reported"
#define LOG_RECOVERED "health test failures reported"
#define LOG_UNSUPPORTED "does not report the state"

/* A module that does not have the IOCTL */
static void test_unsupported(void)
{
	struct esdm_kernel_health health;
	char buf[1024];
	uint32_t words[ESDM_ES_HEALTH_WORDS];
	int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);

	CHECK(fd >= 0, "open of /dev/null");
	if (fd < 0)
		return;

	/* What this descriptor answers, as an older module does */
	CHECK(ioctl(fd, ESDM_IRQ_HEALTH, words) < 0 && errno == ENOTTY,
	      "the IOCTL is known to /dev/null");

	esdm_kernel_health_reset(&health);
	esdm_kernel_health_poll(&health, fd, ESDM_IRQ_HEALTH, "Test");
	CHECK(!health.known, "state known");
	CHECK(health.unsupported, "IOCTL not marked as unsupported");
	CHECK_EQ(logged(LOG_UNSUPPORTED), 1);

	/* Not issued, and not logged, again */
	esdm_kernel_health_poll(&health, fd, ESDM_IRQ_HEALTH, "Test");
	esdm_kernel_health_poll(&health, fd, ESDM_SCHED_HEALTH, "Test");
	CHECK(!health.known, "state known");
	CHECK_EQ(logged(LOG_UNSUPPORTED), 1);

	/* The status of the module as it is */
	esdm_kernel_health_state_json(&health, kernel_json, buf, sizeof(buf));
	CHECK_STR_EQ(buf, kernel_json);

	/* A new descriptor is asked again */
	esdm_kernel_health_reset(&health);
	esdm_kernel_health_poll(&health, fd, ESDM_SCHED_HEALTH, "Test");
	CHECK_EQ(logged(LOG_UNSUPPORTED), 2);

	/* No descriptor: nothing is asked */
	esdm_kernel_health_reset(&health);
	esdm_kernel_health_poll(&health, -1, ESDM_IRQ_HEALTH, "Test");
	CHECK(!health.known && !health.unsupported, "state without module");

	close(fd);
	CHECK_EQ(logged(LOG_FAILURE) + logged(LOG_PERMANENT) +
			 logged(LOG_RECOVERED),
		 0);
}

static void expect_json(uint32_t state, uint32_t failures, const char *name,
			bool permanent)
{
	struct esdm_kernel_health health;
	struct json_object *obj, *val;
	char buf[1024];

	esdm_kernel_health_reset(&health);
	esdm_kernel_health_update(&health, state, failures, "Test");
	esdm_kernel_health_state_json(&health, kernel_json, buf, sizeof(buf));

	obj = json_tokener_parse(buf);
	CHECK(obj && json_object_is_type(obj, json_type_object),
	      "status is no JSON object: %s", buf);
	if (!obj)
		return;

	CHECK(json_object_object_get_ex(obj, "health_state", &val) &&
		      !strcmp(json_object_get_string(val), name),
	      "health_state of state %u: %s", state, buf);
	CHECK(json_object_object_get_ex(obj, "health_test_failures", &val) &&
		      json_object_get_int64(val) == failures,
	      "health_test_failures of state %u: %s", state, buf);
	CHECK(json_object_object_get_ex(obj, "permanent_failure", &val) &&
		      json_object_is_type(val, json_type_boolean) &&
		      json_object_get_boolean(val) == permanent,
	      "permanent_failure of state %u: %s", state, buf);

	/* The members of the module are kept */
	CHECK(json_object_object_get_ex(obj, "drbg_for_operating_entropy_pool",
					&val) &&
		      !strcmp(json_object_get_string(val), "XDRBG"),
	      "member of the module lost: %s", buf);
	CHECK(json_object_object_get_ex(obj, "high_resolution_timer", &val) &&
		      json_object_get_boolean(val),
	      "member of the module lost: %s", buf);
	CHECK_EQ(json_object_object_length(obj), 4 + 3);

	json_object_put(obj);
}

/* The status the ESDM shows */
static void test_status(void)
{
	struct esdm_kernel_health health;
	char buf[1024], small[40];

	expect_json(ESDM_ES_HEALTH_DISABLED, 0, "health tests disabled", false);
	expect_json(ESDM_ES_HEALTH_STARTUP, 0, "start-up test", false);
	expect_json(ESDM_ES_HEALTH_OPERATIONAL, 0, "operational", false);
	expect_json(ESDM_ES_HEALTH_OPERATIONAL, 7, "operational", false);
	expect_json(ESDM_ES_HEALTH_FAILURE, 3, "intermittent failure", false);
	expect_json(ESDM_ES_HEALTH_PERMANENT_FAILURE, 4000000000U,
		    "permanent failure", true);
	/* A state of a newer module */
	expect_json(77, 1, "unknown", false);

	/* What is no JSON object is handed on as it is */
	esdm_kernel_health_reset(&health);
	esdm_kernel_health_update(&health, ESDM_ES_HEALTH_OPERATIONAL, 0,
				  "Test");
	esdm_kernel_health_state_json(&health, "no JSON", buf, sizeof(buf));
	CHECK_STR_EQ(buf, "no JSON");
	esdm_kernel_health_state_json(&health, "[1,2]", buf, sizeof(buf));
	CHECK_STR_EQ(buf, "[1,2]");

	/* A buffer the members do not fit into holds what it can */
	esdm_kernel_health_state_json(&health, "{\"a\":1}", small,
				      sizeof(small));
	CHECK_STR_EQ(small, "{\"a\":1}");
}

/* Every change is logged once */
static void test_log(void)
{
	struct esdm_kernel_health health;
	unsigned int failure = logged(LOG_FAILURE),
		     permanent = logged(LOG_PERMANENT),
		     recovered = logged(LOG_RECOVERED);

#define EXPECT_LOG(f, p, r)                                                    \
	do {                                                                   \
		CHECK_EQ(logged(LOG_FAILURE) - failure, (f) + (p));            \
		CHECK_EQ(logged(LOG_PERMANENT) - permanent, p);                \
		CHECK_EQ(logged(LOG_RECOVERED) - recovered, r);                \
	} while (0)
#define UPDATE(state, failures)                                                \
	esdm_kernel_health_update(&health, ESDM_ES_HEALTH_##state, failures,   \
				  "Test")

	esdm_kernel_health_reset(&health);
	CHECK(UPDATE(STARTUP, 0), "first report is no change");
	CHECK(health.known, "state unknown");
	CHECK(!UPDATE(STARTUP, 0), "same report is a change");
	CHECK(UPDATE(OPERATIONAL, 0), "no change");
	EXPECT_LOG(0, 0, 0);

	/* A failure: once, however long it lasts and counts */
	CHECK(UPDATE(FAILURE, 1), "no change");
	EXPECT_LOG(1, 0, 0);
	CHECK(UPDATE(FAILURE, 5), "no change");
	CHECK(!UPDATE(FAILURE, 5), "same report is a change");
	CHECK(UPDATE(FAILURE, 90), "no change");
	EXPECT_LOG(1, 0, 0);
	CHECK(UPDATE(OPERATIONAL, 91), "no change");
	CHECK(!UPDATE(OPERATIONAL, 91), "same report is a change");
	EXPECT_LOG(1, 0, 0);

	/* A second one */
	CHECK(UPDATE(FAILURE, 92), "no change");
	EXPECT_LOG(2, 0, 0);
	CHECK(UPDATE(OPERATIONAL, 92), "no change");

	/* Failures between two reports, of which only the count tells */
	CHECK(UPDATE(OPERATIONAL, 95), "no change");
	EXPECT_LOG(2, 0, 1);
	CHECK(!UPDATE(OPERATIONAL, 95), "same report is a change");
	EXPECT_LOG(2, 0, 1);

	/* The permanent failure: once, and it stays */
	CHECK(UPDATE(PERMANENT_FAILURE, 200), "no change");
	EXPECT_LOG(2, 1, 1);
	CHECK(!UPDATE(PERMANENT_FAILURE, 200), "same report is a change");
	CHECK(UPDATE(PERMANENT_FAILURE, 201), "no change");
	EXPECT_LOG(2, 1, 1);
	CHECK_EQ(health.state, ESDM_ES_HEALTH_PERMANENT_FAILURE);
	CHECK_EQ(health.failures, 201);

	/* An ESDM started after the failures */
	failure = logged(LOG_FAILURE);
	permanent = logged(LOG_PERMANENT);
	recovered = logged(LOG_RECOVERED);
	esdm_kernel_health_reset(&health);
	CHECK(UPDATE(OPERATIONAL, 3), "no change");
	EXPECT_LOG(0, 0, 1);
	esdm_kernel_health_reset(&health);
	CHECK(UPDATE(FAILURE, 3), "no change");
	EXPECT_LOG(1, 0, 1);
	esdm_kernel_health_reset(&health);
	CHECK(UPDATE(PERMANENT_FAILURE, 3), "no change");
	EXPECT_LOG(1, 1, 1);
#undef UPDATE
#undef EXPECT_LOG
}

/* The module, where the machine has it */
static void test_module(void)
{
	static const struct {
		const char *name;
		unsigned long cmd;
	} es[] = { { "Interrupt", ESDM_IRQ_HEALTH },
		   { "Scheduler", ESDM_SCHED_HEALTH } };
	int fd = open("/dev/esdm_es", O_RDONLY | O_CLOEXEC);
	size_t i;

	if (fd < 0) {
		printf("ES kernel health: /dev/esdm_es not accessible, state of the module not read\n");
		return;
	}

	for (i = 0; i < sizeof(es) / sizeof(es[0]); i++) {
		struct esdm_kernel_health health;

		esdm_kernel_health_reset(&health);
		esdm_kernel_health_poll(&health, fd, es[i].cmd, es[i].name);
		/* A module without the IOCTL or the source is no failure */
		if (!health.known) {
			printf("ES kernel health: %s ES reports no state\n",
			       es[i].name);
			continue;
		}
		CHECK(esdm_kernel_health_state_name(health.state) != NULL,
		      "%s ES: state %u", es[i].name, health.state);
		printf("ES kernel health: %s ES: %s, %u failures\n", es[i].name,
		       esdm_kernel_health_state_name(health.state),
		       health.failures);
	}

	close(fd);
}

int main(void)
{
	int fd = mkstemp(log_path);

	if (fd < 0) {
		perror("mkstemp");
		return 1;
	}
	close(fd);

	esdm_logger_set_verbosity(LOGGER_VERBOSE);
	CHECK_EQ(esdm_logger_set_file(log_path), 0);

	test_unsupported();
	test_status();
	test_log();
	test_module();

	unlink(log_path);

	return common_test_result("es_kernel_health");
}
