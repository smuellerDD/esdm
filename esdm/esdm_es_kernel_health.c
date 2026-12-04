/*
 * Health state of the entropy sources of the kernel module esdm_es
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
#include <json-c/json.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>

#include "esdm_es_kernel_health.h"
#include "esdm_es_mgr_cb.h"
#include "esdm_logger.h"

void esdm_kernel_health_reset(struct esdm_kernel_health *health)
{
	memset(health, 0, sizeof(*health));
}

const char *esdm_kernel_health_state_name(uint32_t state)
{
	switch (state) {
	case ESDM_ES_HEALTH_DISABLED:
		return "health tests disabled";
	case ESDM_ES_HEALTH_STARTUP:
		return "start-up test";
	case ESDM_ES_HEALTH_OPERATIONAL:
		return "operational";
	case ESDM_ES_HEALTH_FAILURE:
		return "intermittent failure";
	case ESDM_ES_HEALTH_PERMANENT_FAILURE:
		return "permanent failure";
	default:
		return NULL;
	}
}

bool esdm_kernel_health_update(struct esdm_kernel_health *health,
			       uint32_t state, uint32_t failures,
			       const char *name)
{
	bool known = health->known;
	uint32_t old_state = health->state, old_failures = health->failures;

	health->known = true;
	health->state = state;
	health->failures = failures;

	if (known && old_state == state && old_failures == failures)
		return false;

	if (state == ESDM_ES_HEALTH_PERMANENT_FAILURE) {
		/* It stays: reported once, whatever the count does */
		if (!known || old_state != state)
			esdm_logger(
				LOGGER_ERR, LOGGER_C_ES,
				"%s ES: SP800-90B permanent health test failure reported by the kernel - the entropy source delivers no entropy until the kernel module is loaded again\n",
				name);
	} else if (state == ESDM_ES_HEALTH_FAILURE) {
		/*
		 * Reported when the failure begins: the count goes on with
		 * every further sample that fails, which is no news.
		 */
		if (!known || old_state != state)
			esdm_logger(
				LOGGER_ERR, LOGGER_C_ES,
				"%s ES: SP800-90B health test failure reported by the kernel - the entropy source delivers no entropy until its start-up health tests completed again\n",
				name);
	} else if (failures != (known ? old_failures : 0) &&
		   (!known || old_state != ESDM_ES_HEALTH_FAILURE)) {
		/*
		 * The count alone tells of failures the entropy source
		 * recovered from before this report, or before the first one.
		 */
		esdm_logger(
			LOGGER_ERR, LOGGER_C_ES,
			"%s ES: SP800-90B health test failures reported by the kernel, %u since the kernel module was loaded - the entropy source recovered from them\n",
			name, failures);
	} else if (state == ESDM_ES_HEALTH_OPERATIONAL) {
		esdm_logger(
			LOGGER_VERBOSE, LOGGER_C_ES,
			"%s ES: SP800-90B start-up health tests completed\n",
			name);
	} else {
		const char *state_name = esdm_kernel_health_state_name(state);

		esdm_logger(
			LOGGER_VERBOSE, LOGGER_C_ES,
			"%s ES: SP800-90B health state reported by the kernel: %s\n",
			name, state_name ? state_name : "unknown");
	}

	return true;
}

void esdm_kernel_health_poll(struct esdm_kernel_health *health, int fd,
			     unsigned long ioctl_cmd, const char *name)
{
	uint32_t words[ESDM_ES_HEALTH_WORDS] = { 0 };

	if (fd < 0 || health->unsupported)
		return;

	if (ioctl(fd, ioctl_cmd, words) < 0) {
		/*
		 * ENOTTY: a module older than the IOCTL, with which the ESDM
		 * works as it did before the IOCTL existed. Every other
		 * error is treated alike, as none tells a state.
		 */
		esdm_logger(
			LOGGER_VERBOSE, LOGGER_C_ES,
			"%s ES: the kernel module does not report the state of its health tests (%s)\n",
			name, strerror(errno));
		health->known = false;
		health->unsupported = true;
		return;
	}

	esdm_kernel_health_update(health, words[0], words[1], name);
}

void esdm_kernel_health_state_json(const struct esdm_kernel_health *health,
				   const char *kernel_json, char *buf,
				   size_t buflen)
{
	struct json_object *obj = NULL;
	const char *state_name;

	if (health->known)
		obj = json_tokener_parse(kernel_json);

	if (!obj || !json_object_is_type(obj, json_type_object)) {
		json_object_put(obj);
		snprintf(buf, buflen, "%s", kernel_json);
		return;
	}

	state_name = esdm_kernel_health_state_name(health->state);
	json_object_object_add(obj, "health_state",
			       json_object_new_string(state_name ? state_name :
								   "unknown"));
	json_object_object_add(obj, "health_test_failures",
			       json_object_new_int64(health->failures));
	json_object_object_add(
		obj, "permanent_failure",
		json_object_new_boolean(health->state ==
					ESDM_ES_HEALTH_PERMANENT_FAILURE));

	esdm_es_state_write(obj, buf, buflen);

	/* Too long for the buffer: the state of the module at least */
	if (buflen && !buf[0])
		snprintf(buf, buflen, "%s", kernel_json);
}
