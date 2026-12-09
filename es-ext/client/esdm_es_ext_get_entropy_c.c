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

struct esdm_es_ext_get_entropy_call {
	struct esdm_es_ext_client *client;
	uint8_t *data;
	uint32_t length;
	uint32_t *entropy_bits;
};

static void
esdm_es_ext_get_entropy_done(const EsdmEsExt__GetEntropyResponse *response,
			     void *data)
{
	struct esdm_es_ext_get_entropy_call *call = data;

	if (!response)
		return;

	/* The bytes asked for, at most 8 bits of entropy each */
	if (response->data.len != call->length ||
	    response->entropy_bits > (uint64_t)call->length * 8) {
		call->client->ret = -EPROTO;
		return;
	}
	memcpy(call->data, response->data.data, call->length);
	*call->entropy_bits = response->entropy_bits;
}

int esdm_es_ext_call_get_entropy(struct esdm_es_ext_client *client,
				 uint8_t *data, uint32_t length,
				 uint32_t *entropy_bits)
{
	EsdmEsExt__GetEntropyRequest request =
		ESDM_ES_EXT__GET_ENTROPY_REQUEST__INIT;
	struct esdm_es_ext_get_entropy_call call = {
		.client = client,
		.data = data,
		.length = length,
		.entropy_bits = entropy_bits,
	};

	request.length = length;
	esdm_es_ext__entropy_source__get_entropy(
		&client->service, &request, esdm_es_ext_get_entropy_done,
		&call);
	return client->ret;
}
