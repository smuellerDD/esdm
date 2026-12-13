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
 * What the harnesses of the external entropy source protocol share: requests
 * by their number in the oneof of a Request, and a response taken as the ESDM
 * takes it - by its client, esdm_es_ext_client.h, answered from memory in
 * place of a socket. Sources of the harness: es_ext_client_src.
 */

#ifndef _ES_EXT_FUZZ_H
#define _ES_EXT_FUZZ_H

#include "esdm_es_ext_client.h"

#define FUZZ_ES_EXT_GET_ENTROPY ESDM_ES_EXT__REQUEST__REQUEST_GET_ENTROPY
#define FUZZ_ES_EXT_SELFTEST ESDM_ES_EXT__REQUEST__REQUEST_SELFTEST
#define FUZZ_ES_EXT_STATUS ESDM_ES_EXT__REQUEST__REQUEST_STATUS
#define FUZZ_ES_EXT_INFO ESDM_ES_EXT__REQUEST__REQUEST_INFO

/*
 * What a response holds for the ESDM. fuzz_es_ext_rsp_take() sets the status
 * and what the method of the request returns, nothing else.
 *
 * @data: GET_ENTROPY: the data; STATUS: the JSON object
 * @name: INFO: the name declared, not NUL terminated
 */
struct fuzz_es_ext_rsp {
	int32_t status;
	uint32_t entropy_bits;
	uint8_t data[ESDM_ES_EXT_PROTO_MAX_RSP_DATA];
	size_t datalen;
	uint32_t rate;
	char name[ESDM_ES_EXT_NAME_MAX];
	size_t namelen;
};

/* Encode a request of @type for @length: its size, 0 for none */
static inline size_t fuzz_es_ext_req_pack(uint8_t *out, size_t outlen,
					  uint16_t type, uint32_t length)
{
	EsdmEsExt__GetEntropyRequest get =
		ESDM_ES_EXT__GET_ENTROPY_REQUEST__INIT;
	EsdmEsExt__SelftestRequest selftest =
		ESDM_ES_EXT__SELFTEST_REQUEST__INIT;
	EsdmEsExt__StatusRequest status = ESDM_ES_EXT__STATUS_REQUEST__INIT;
	EsdmEsExt__InfoRequest info = ESDM_ES_EXT__INFO_REQUEST__INIT;
	const ProtobufCMessage *input;

	get.length = status.max_length = length;
	if (type == FUZZ_ES_EXT_GET_ENTROPY)
		input = &get.base;
	else if (type == FUZZ_ES_EXT_SELFTEST)
		input = &selftest.base;
	else if (type == FUZZ_ES_EXT_STATUS)
		input = &status.base;
	else if (type == FUZZ_ES_EXT_INFO)
		input = &info.base;
	else
		return 0;
	return esdm_es_ext_proto_call_pack(out, outlen, input);
}

/* @return 0 with the type and the length of a valid request, or -EPROTO */
static inline int fuzz_es_ext_req_parse(const uint8_t *in, size_t len,
					uint16_t *type, uint32_t *length)
{
	_Alignas(16) uint8_t buf[ESDM_ES_EXT_PROTO_REQ_MEM];
	struct esdm_es_ext_proto_mem mem = { .buf = buf, .len = sizeof(buf) };
	const EsdmEsExt__Request *msg =
		esdm_es_ext_proto_req_parse(&mem, in, len);

	if (!msg)
		return -EPROTO;
	*type = (uint16_t)msg->request_case;
	*length = *type == FUZZ_ES_EXT_GET_ENTROPY ? msg->get_entropy->length :
		  *type == FUZZ_ES_EXT_STATUS ? msg->status->max_length :
						0;
	return 0;
}

/* The client and the message its call is answered with */
struct fuzz_es_ext_client {
	struct esdm_es_ext_client client;
	const uint8_t *in;
	size_t len;
};

/* esdm_es_ext_client_invoke() once the answer is there */
static inline void fuzz_es_ext_invoke(ProtobufCService *service,
				      unsigned int method,
				      const ProtobufCMessage *input,
				      ProtobufCClosure closure,
				      void *closure_data)
{
	struct fuzz_es_ext_client *c = (struct fuzz_es_ext_client *)service;
	_Alignas(16) uint8_t buf[ESDM_ES_EXT_PROTO_RSP_MEM];
	struct esdm_es_ext_proto_mem mem = { .buf = buf, .len = sizeof(buf) };
	const ProtobufCMessage *answer = NULL;

	(void)input;
	c->client.ret = esdm_es_ext_proto_answer_parse(
		&mem, c->in, c->len,
		service->descriptor->methods[method].output, &answer,
		&c->client.error);
	closure(answer, closure_data);
}

/*
 * Take the response of @len bytes at @in to a request of @type for @length
 * bytes into @rsp, as the ESDM does.
 *
 * @return 0, or -EPROTO for what is no valid response to the request
 */
static inline int fuzz_es_ext_rsp_take(const uint8_t *in, size_t len,
				       uint16_t type, uint32_t length,
				       struct fuzz_es_ext_rsp *rsp)
{
	struct fuzz_es_ext_client c = { .client = ESDM_ES_EXT_CLIENT_INIT,
					.in = in,
					.len = len };
	int ret = -EPROTO;

	c.client.service.invoke = fuzz_es_ext_invoke;
	if (type == FUZZ_ES_EXT_GET_ENTROPY && length <= sizeof(rsp->data)) {
		ret = esdm_es_ext_call_get_entropy(&c.client, rsp->data,
						   length, &rsp->entropy_bits);
		if (!ret && !c.client.error)
			rsp->datalen = length;
	} else if (type == FUZZ_ES_EXT_SELFTEST) {
		ret = esdm_es_ext_call_selftest(&c.client);
	} else if (type == FUZZ_ES_EXT_STATUS && length <= sizeof(rsp->data)) {
		ret = esdm_es_ext_call_status(&c.client, rsp->data, length,
					      &rsp->datalen);
	} else if (type == FUZZ_ES_EXT_INFO) {
		ret = esdm_es_ext_call_info(&c.client, rsp->name,
					    &rsp->namelen, &rsp->rate);
	}
	if (!ret)
		rsp->status = c.client.error;
	return ret;
}

#endif /* _ES_EXT_FUZZ_H */
