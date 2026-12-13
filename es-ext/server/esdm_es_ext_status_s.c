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

#include <stdint.h>
#include <string.h>

#include "config.h"
#include "esdm_es_ext_json.h"
#include "esdm_es_ext_proto.h"
#include "esdm_es_ext_server.h"
#include "helper.h"

/* The self test verdict: 1 for none yet, 0 or a negative errno */
static const char *esdm_es_ext_server_selftest_name(int selftest)
{
	if (selftest > 0)
		return "none";
	return selftest ? "failed" : "passed";
}

/* The status of the source, NULL for none or one that is no valid status */
static struct json_object *
esdm_es_ext_server_plugin_status(struct esdm_es_ext_server *server)
{
	char text[ESDM_ES_EXT_STATUS_MAX + 1] = { 0 };

	if (!server->plugin->status_json ||
	    esdm_es_ext_errno(server->plugin->status_json(server->ctx, text,
							  sizeof(text))))
		return NULL;

	return esdm_es_ext_json_object(text, strnlen(text, sizeof(text)),
				       ESDM_ES_EXT_STATUS_MAX,
				       ESDM_ES_EXT_STATUS_MAX_DEPTH);
}

/*
 * Answer STATUS for at most @length bytes into @data: the fields of the
 * server and the status of the source, which is left out (null) if both do
 * not fit - half a JSON object is none.
 */
static int esdm_es_ext_server_status(struct esdm_es_ext_server *server,
				     uint8_t *data, uint32_t length,
				     size_t *datalen)
{
	struct json_object *root = json_object_new_object();
	struct json_object *obj = json_object_new_object();
	uint32_t rate = esdm_es_ext_server_rate(server);
	unsigned int i, clients = 0;
	const char *text;
	size_t len;
	int ret = -EMSGSIZE;

	if (!root || !obj) {
		json_object_put(root);
		json_object_put(obj);
		return -ENOMEM;
	}

	for (i = 0; i < ESDM_ES_EXT_MAX_CLIENTS; i++)
		clients += server->clients[i] >= 0;

	json_object_object_add(obj, "version", json_object_new_string(VERSION));
	json_object_object_add(obj, "plugin_api",
			       json_object_new_int64(server->plugin->version));
	json_object_object_add(
		obj, "name",
		server->name[0] ? json_object_new_string(server->name) : NULL);
	json_object_object_add(obj, "entropy_rate",
			       rate != ESDM_ES_EXT_PROTO_RATE_NONE ?
				       json_object_new_int64(rate) :
				       NULL);
	json_object_object_add(obj, "clients", json_object_new_int64(clients));
	json_object_object_add(obj, "client_slots",
			       json_object_new_int64(ESDM_ES_EXT_MAX_CLIENTS));
	json_object_object_add(
		obj, "requests",
		json_object_new_int64((int64_t)server->requests));
	json_object_object_add(
		obj, "selftest",
		json_object_new_string(
			esdm_es_ext_server_selftest_name(server->selftest)));
	json_object_object_add(
		obj, "uptime_seconds",
		json_object_new_int64(
			(int64_t)((esdm_monotonic_now_ns() - server->started) /
				  1000000000ULL)));
	json_object_object_add(root, "server", obj);
	json_object_object_add(root, "plugin",
			       esdm_es_ext_server_plugin_status(server));

	for (i = 0; i < 2 && ret; i++) {
		text = json_object_to_json_string_ext(
			root, JSON_C_TO_STRING_PLAIN |
				      JSON_C_TO_STRING_NOSLASHESCAPE);
		len = text ? strlen(text) : SIZE_MAX;
		if (len <= length) {
			memcpy(data, text, len);
			*datalen = len;
			ret = 0;
		}
		json_object_object_add(root, "plugin", NULL);
	}

	json_object_put(root);
	return ret;
}

void esdm_es_ext_status(EsdmEsExt__EntropySource_Service *service,
			const EsdmEsExt__StatusRequest *request,
			EsdmEsExt__StatusResponse_Closure closure,
			void *closure_data)
{
	struct esdm_es_ext_server *server = esdm_es_ext_service_server(service);
	EsdmEsExt__StatusResponse response = ESDM_ES_EXT__STATUS_RESPONSE__INIT;
	uint8_t json[ESDM_ES_EXT_PROTO_STATUS_MAX];

	server->error = esdm_es_ext_server_status(server, json,
						  request->max_length,
						  &response.json.len);
	response.json.data = json;
	closure(server->error ? NULL : &response, closure_data);
}
