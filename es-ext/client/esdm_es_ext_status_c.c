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

#include <string.h>

#include "esdm_es_ext_client.h"

struct esdm_es_ext_status_call {
	struct esdm_es_ext_client *client;
	uint8_t *json;
	uint32_t max_length;
	size_t *len;
};

static void esdm_es_ext_status_done(const EsdmEsExt__StatusResponse *response,
				    void *data)
{
	struct esdm_es_ext_status_call *call = data;

	if (!response)
		return;

	if (response->json.len < 1 || response->json.len > call->max_length) {
		call->client->ret = -EPROTO;
		return;
	}
	memcpy(call->json, response->json.data, response->json.len);
	*call->len = response->json.len;
}

int esdm_es_ext_call_status(struct esdm_es_ext_client *client, uint8_t *json,
			    uint32_t max_length, size_t *len)
{
	EsdmEsExt__StatusRequest request = ESDM_ES_EXT__STATUS_REQUEST__INIT;
	struct esdm_es_ext_status_call call = {
		.client = client,
		.json = json,
		.max_length = max_length,
		.len = len,
	};

	request.max_length = max_length;
	esdm_es_ext__entropy_source__status(&client->service, &request,
					    esdm_es_ext_status_done, &call);
	return client->ret;
}
