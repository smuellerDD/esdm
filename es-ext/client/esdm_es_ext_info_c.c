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

struct esdm_es_ext_info_call {
	struct esdm_es_ext_client *client;
	char *name;
	size_t *namelen;
	uint32_t *entropy_rate;
};

static void esdm_es_ext_info_done(const EsdmEsExt__InfoResponse *response,
				  void *data)
{
	struct esdm_es_ext_info_call *call = data;

	if (!response)
		return;

	if (response->name.len > ESDM_ES_EXT_NAME_MAX) {
		call->client->ret = -EPROTO;
		return;
	}
	if (response->name.len)
		memcpy(call->name, response->name.data, response->name.len);
	*call->namelen = response->name.len;
	*call->entropy_rate = response->entropy_rate;
}

int esdm_es_ext_call_info(struct esdm_es_ext_client *client,
			  char name[ESDM_ES_EXT_NAME_MAX], size_t *namelen,
			  uint32_t *entropy_rate)
{
	EsdmEsExt__InfoRequest request = ESDM_ES_EXT__INFO_REQUEST__INIT;
	struct esdm_es_ext_info_call call = {
		.client = client,
		.name = name,
		.namelen = namelen,
		.entropy_rate = entropy_rate,
	};

	esdm_es_ext__entropy_source__info(&client->service, &request,
					  esdm_es_ext_info_done, &call);
	return client->ret;
}
