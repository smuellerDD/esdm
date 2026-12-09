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
 * The messages of the external entropy source protocol, as es_ext.proto and
 * esdm_es_ext.h document them, and everything either side has to refuse: the
 * envelopes of esdm_es_ext_proto.h, and the client of esdm_es_ext_client.h,
 * which holds an answer to its request, against a scripted provider.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common_test.h"
#include "esdm_es_ext_client.h"

/* The requests, numbered as in the oneof of a Request */
#define GET ESDM_ES_EXT__REQUEST__REQUEST_GET_ENTROPY
#define SELF ESDM_ES_EXT__REQUEST__REQUEST_SELFTEST
#define STAT ESDM_ES_EXT__REQUEST__REQUEST_STATUS
#define INFO ESDM_ES_EXT__REQUEST__REQUEST_INFO
/* For test_req() and test_rsp(): no message at all, an error for an answer */
#define NONE 0
#define ERR 0xff

/* The data and the name of test_rsp(): not what test_call() starts with */
static uint8_t test_bytes[ESDM_ES_EXT_PROTO_MAX_RSP_DATA + 1];

/* A request of @version, whatever its values: its size */
static size_t test_req(uint8_t *out, uint32_t version, uint16_t type,
		       uint32_t length)
{
	EsdmEsExt__Request msg = ESDM_ES_EXT__REQUEST__INIT;
	EsdmEsExt__GetEntropyRequest get =
		ESDM_ES_EXT__GET_ENTROPY_REQUEST__INIT;
	EsdmEsExt__SelftestRequest selftest =
		ESDM_ES_EXT__SELFTEST_REQUEST__INIT;
	EsdmEsExt__StatusRequest status = ESDM_ES_EXT__STATUS_REQUEST__INIT;
	EsdmEsExt__InfoRequest info = ESDM_ES_EXT__INFO_REQUEST__INIT;

	msg.version = version;
	if (type == GET) {
		get.length = length;
		msg.request_case = ESDM_ES_EXT__REQUEST__REQUEST_GET_ENTROPY;
		msg.get_entropy = &get;
	} else if (type == SELF) {
		msg.request_case = ESDM_ES_EXT__REQUEST__REQUEST_SELFTEST;
		msg.selftest = &selftest;
	} else if (type == STAT) {
		status.max_length = length;
		msg.request_case = ESDM_ES_EXT__REQUEST__REQUEST_STATUS;
		msg.status = &status;
	} else if (type == INFO) {
		msg.request_case = ESDM_ES_EXT__REQUEST__REQUEST_INFO;
		msg.info = &info;
	}
	return esdm_es_ext__request__pack(&msg, out);
}

/* 0 with the type and the length of a valid request, -EPROTO otherwise */
static int test_req_parse(const uint8_t *in, size_t len, uint16_t *type,
			  uint32_t *length)
{
	_Alignas(16) uint8_t buf[ESDM_ES_EXT_PROTO_REQ_MEM];
	struct esdm_es_ext_proto_mem mem = { .buf = buf, .len = sizeof(buf) };
	const EsdmEsExt__Request *msg =
		esdm_es_ext_proto_req_parse(&mem, in, len);

	if (!msg)
		return -EPROTO;
	*type = (uint16_t)msg->request_case;
	*length = *type == GET	? msg->get_entropy->length :
		  *type == STAT ? msg->status->max_length :
				  0;
	return 0;
}

static void test_request(void)
{
	/* version 1, get_entropy of 2 bytes: length 48 */
	static const uint8_t expected[] = { 0x08, 1, 0x12, 2, 0x08, 48 };
	/* The length of the request cut short inside of a whole message */
	static const uint8_t cut[] = { 0x08, 1, 0x12, 1, 0x08 };
	/* Field 6: the request of a later protocol, and none of this one */
	static const uint8_t later[] = { 0x08, 1, 0x32, 0 };
	/* Unknown fields next to the request and in it are skipped */
	static const uint8_t unknown[] = { 0x08, 1,    0x12, 4, 0x08,
					   48,	 0x38, 7,    0x38, 7 };
	static const struct {
		uint16_t type;
		uint32_t length;
		int ret;
	} cases[] = {
		{ GET, 1, 0 },
		{ GET, ESDM_ES_EXT_PROTO_MAX_DATA, 0 },
		{ GET, 0, -EPROTO },
		{ GET, ESDM_ES_EXT_PROTO_MAX_DATA + 1, -EPROTO },
		{ GET, UINT32_MAX, -EPROTO },
		{ SELF, 0, 0 },
		{ STAT, 1, 0 },
		{ STAT, ESDM_ES_EXT_PROTO_STATUS_MAX, 0 },
		{ STAT, 0, -EPROTO },
		{ STAT, ESDM_ES_EXT_PROTO_STATUS_MAX + 1, -EPROTO },
		{ INFO, 0, 0 },
		{ NONE, 0, -EPROTO },
	};
	EsdmEsExt__GetEntropyRequest get =
		ESDM_ES_EXT__GET_ENTROPY_REQUEST__INIT;
	EsdmEsExt__GetEntropyResponse answer =
		ESDM_ES_EXT__GET_ENTROPY_RESPONSE__INIT;
	EsdmEsExt__Request envelope = ESDM_ES_EXT__REQUEST__INIT;
	uint8_t req[ESDM_ES_EXT_PROTO_REQ_MAX + 1] = { 0 };
	_Alignas(16) uint8_t small[8];
	struct esdm_es_ext_proto_mem mem = { .buf = small,
					     .len = sizeof(small) };
	/* Read by the checks even after a failed parse */
	uint32_t length = 0;
	uint16_t type = 0;
	unsigned int i;
	size_t len;
	int ret;

	get.length = 48;
	len = esdm_es_ext_proto_call_pack(req, ESDM_ES_EXT_PROTO_REQ_MAX,
					  &get.base);
	CHECK_EQ(len, sizeof(expected));
	CHECK_MEM_EQ(req, expected, sizeof(expected));
	CHECK_EQ(test_req_parse(req, len, &type, &length), 0);
	CHECK(type == GET && length == 48, "the request is not decoded");
	CHECK_EQ(esdm_es_ext_proto_call_pack(req, len - 1, &get.base), 0);

	/* The largest request fits, memory too small for one is refused */
	len = test_req(req, UINT32_MAX, STAT, UINT32_MAX);
	CHECK(len <= ESDM_ES_EXT_PROTO_REQ_MAX, "a request of %zu bytes", len);
	len = test_req(req, ESDM_ES_EXT_PROTO_VERSION, GET, 48);
	CHECK(!esdm_es_ext_proto_req_parse(&mem, req, len),
	      "a request is unpacked into no memory");

	/* The messages of no method */
	CHECK_EQ(esdm_es_ext_proto_call_pack(req, sizeof(req), &answer.base),
		 0);
	CHECK_EQ(esdm_es_ext_proto_call_pack(req, sizeof(req), &envelope.base),
		 0);

	/* Cut short, and a zero byte after it - no tag of any field */
	CHECK_EQ(test_req_parse(req, len - 1, &type, &length), -EPROTO);
	req[len] = 0;
	CHECK_EQ(test_req_parse(req, len + 1, &type, &length), -EPROTO);
	CHECK_EQ(test_req_parse(cut, sizeof(cut), &type, &length), -EPROTO);
	CHECK_EQ(test_req_parse(req, 0, &type, &length), -EPROTO);

	CHECK_EQ(test_req_parse(later, sizeof(later), &type, &length),
		 -EPROTO);
	type = 0;
	CHECK_EQ(test_req_parse(unknown, sizeof(unknown), &type, &length), 0);
	CHECK(type == GET && length == 48, "unknown fields are not skipped");

	/* Another version, and none */
	len = test_req(req, 2, GET, 48);
	CHECK_EQ(test_req_parse(req, len, &type, &length), -EPROTO);
	len = test_req(req, 0, GET, 48);
	CHECK_EQ(test_req_parse(req, len, &type, &length), -EPROTO);

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		len = test_req(req, ESDM_ES_EXT_PROTO_VERSION, cases[i].type,
			       cases[i].length);
		ret = test_req_parse(req, len, &type, &length);
		CHECK(ret == cases[i].ret &&
			      (ret || (type == cases[i].type &&
				       length == cases[i].length)),
		      "request %u: %d", i, ret);
	}
}

/*
 * A response of @version, whatever its values: its size. @type is the message
 * it answers with - ERR for @status, NONE for none.
 */
static size_t test_rsp(uint8_t *out, uint32_t version, uint16_t type,
		       int32_t status, uint32_t bits, size_t datalen,
		       size_t namelen)
{
	EsdmEsExt__Response msg = ESDM_ES_EXT__RESPONSE__INIT;
	EsdmEsExt__GetEntropyResponse get =
		ESDM_ES_EXT__GET_ENTROPY_RESPONSE__INIT;
	EsdmEsExt__SelftestResponse selftest =
		ESDM_ES_EXT__SELFTEST_RESPONSE__INIT;
	EsdmEsExt__StatusResponse stat = ESDM_ES_EXT__STATUS_RESPONSE__INIT;
	EsdmEsExt__InfoResponse info = ESDM_ES_EXT__INFO_RESPONSE__INIT;

	msg.version = version;
	if (type == ERR) {
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_ERROR;
		msg.error = status;
	} else if (type == GET) {
		get.data.data = test_bytes;
		get.data.len = datalen;
		get.entropy_bits = bits;
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_GET_ENTROPY;
		msg.get_entropy = &get;
	} else if (type == SELF) {
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_SELFTEST;
		msg.selftest = &selftest;
	} else if (type == STAT) {
		stat.json.data = test_bytes;
		stat.json.len = datalen;
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_STATUS;
		msg.status = &stat;
	} else if (type == INFO) {
		info.name.data = test_bytes;
		info.name.len = namelen;
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_INFO;
		msg.info = &info;
	}
	return esdm_es_ext__response__pack(&msg, out);
}

/* The message the method of the request @type returns */
static const ProtobufCMessageDescriptor *test_output(uint16_t type)
{
	return type == GET  ? &esdm_es_ext__get_entropy_response__descriptor :
	       type == SELF ? &esdm_es_ext__selftest_response__descriptor :
	       type == STAT ? &esdm_es_ext__status_response__descriptor :
			      &esdm_es_ext__info_response__descriptor;
}

/*
 * The response at @in as the answer to a request of @type, unpacked into
 * memory of the test: its verdict, a rejected one leaving nothing
 */
static int test_rsp_parse(const uint8_t *in, size_t len, uint16_t type,
			  const ProtobufCMessage **answer, int32_t *error)
{
	static _Alignas(16) uint8_t buf[ESDM_ES_EXT_PROTO_RSP_MEM];
	struct esdm_es_ext_proto_mem mem = { .buf = buf, .len = sizeof(buf) };
	int ret;

	*answer = (const ProtobufCMessage *)buf;
	*error = 1;
	ret = esdm_es_ext_proto_answer_parse(&mem, in, len, test_output(type),
					     answer, error);
	CHECK(ret ? !*answer && !*error :
		    !*answer != !*error && *error <= 0 &&
			    (!*answer ||
			     (*answer)->descriptor == test_output(type)),
	      "verdict %d with a message %p and the error %d", ret,
	      (const void *)*answer, *error);
	return ret;
}

/*
 * The answer @rsp to @req of @length: @status, @bits, data and name. @parse
 * is the verdict of the header, which knows no request, @ret the one of the
 * client.
 */
static const struct test_case {
	uint16_t req, rsp;
	uint32_t length;
	int32_t status;
	uint32_t bits;
	size_t datalen, namelen;
	int parse, ret;
} test_cases[] = {
	/* The data asked for, at most 8 bits of entropy per byte */
	{ GET, GET, 32, 0, 256, 32, 0, 0, 0 },
	{ GET, GET, 32, 0, 0, 32, 0, 0, 0 },
	{ GET, GET, 32, 0, 257, 32, 0, 0, -EPROTO },
	{ GET, GET, 32, 0, 0, 31, 0, 0, -EPROTO },
	{ GET, GET, 32, 0, 0, 33, 0, 0, -EPROTO },
	{ GET, GET, 32, 0, 0, 0, 0, 0, -EPROTO },
	{ GET, GET, ESDM_ES_EXT_PROTO_MAX_DATA, 0,
	  ESDM_ES_EXT_PROTO_MAX_DATA * 8, ESDM_ES_EXT_PROTO_MAX_DATA, 0, 0, 0 },
	/* An errno, whatever was asked for */
	{ GET, ERR, 32, -EIO, 0, 0, 0, 0, 0 },
	{ SELF, ERR, 0, -1, 0, 0, 0, 0, 0 },
	{ SELF, ERR, 0, -ESDM_ES_EXT_PROTO_MAX_ERRNO, 0, 0, 0, 0, 0 },
	{ STAT, ERR, 100, -EOPNOTSUPP, 0, 0, 0, 0, 0 },
	{ INFO, ERR, 0, -EIO, 0, 0, 0, 0, 0 },
	/* An error that is no errno */
	{ SELF, ERR, 0, -ESDM_ES_EXT_PROTO_MAX_ERRNO - 1, 0, 0, 0, -EPROTO,
	  -EPROTO },
	{ SELF, ERR, 0, INT32_MIN, 0, 0, 0, -EPROTO, -EPROTO },
	{ SELF, ERR, 0, 5, 0, 0, 0, -EPROTO, -EPROTO },
	{ SELF, ERR, 0, 0, 0, 0, 0, -EPROTO, -EPROTO },
	{ GET, ERR, 32, 0, 0, 0, 0, -EPROTO, -EPROTO },
	/* The answer to another request, in itself a valid one */
	{ GET, SELF, 32, 0, 0, 0, 0, -EPROTO, -EPROTO },
	{ GET, STAT, 32, 0, 0, 32, 0, -EPROTO, -EPROTO },
	{ SELF, GET, 0, 0, 0, 0, 0, -EPROTO, -EPROTO },
	{ SELF, INFO, 0, 0, 0, 0, 0, -EPROTO, -EPROTO },
	{ STAT, GET, 32, 0, 0, 32, 0, -EPROTO, -EPROTO },
	{ STAT, INFO, 100, 0, 0, 0, 4, -EPROTO, -EPROTO },
	{ INFO, STAT, 0, 0, 0, 4, 0, -EPROTO, -EPROTO },
	{ INFO, SELF, 0, 0, 0, 0, 0, -EPROTO, -EPROTO },
	/* No answer */
	{ GET, NONE, 32, 0, 0, 0, 0, -EPROTO, -EPROTO },
	{ SELF, NONE, 0, 0, 0, 0, 0, -EPROTO, -EPROTO },
	{ STAT, NONE, 100, 0, 0, 0, 0, -EPROTO, -EPROTO },
	{ INFO, NONE, 0, 0, 0, 0, 0, -EPROTO, -EPROTO },
	/* A self test passed */
	{ SELF, SELF, 0, 0, 0, 0, 0, 0, 0 },
	/* 1 to length bytes of status */
	{ STAT, STAT, 100, 0, 0, 1, 0, 0, 0 },
	{ STAT, STAT, 100, 0, 0, 100, 0, 0, 0 },
	{ STAT, STAT, 100, 0, 0, 0, 0, 0, -EPROTO },
	{ STAT, STAT, 100, 0, 0, 101, 0, 0, -EPROTO },
	{ STAT, STAT, ESDM_ES_EXT_PROTO_STATUS_MAX, 0, 0,
	  ESDM_ES_EXT_PROTO_STATUS_MAX, 0, 0, 0 },
	{ STAT, STAT, ESDM_ES_EXT_PROTO_STATUS_MAX, 0, 0,
	  ESDM_ES_EXT_PROTO_STATUS_MAX + 1, 0, 0, -EPROTO },
	/* Up to ESDM_ES_EXT_NAME_MAX bytes of name */
	{ INFO, INFO, 0, 0, 0, 0, 0, 0, 0 },
	{ INFO, INFO, 0, 0, 0, 0, ESDM_ES_EXT_NAME_MAX, 0, 0 },
	{ INFO, INFO, 0, 0, 0, 0, ESDM_ES_EXT_NAME_MAX + 1, 0, -EPROTO },
};
#define TEST_CASES (sizeof(test_cases) / sizeof(test_cases[0]))

static void test_response(void)
{
	/* version 1, info of 13 bytes: no rate (5 byte varint), name "noise" */
	static const uint8_t expected[] = { 0x08, 1,	0x32, 13,   0x08, 0xff,
					    0xff, 0xff, 0xff, 0x0f, 0x12, 5,
					    'n',  'o',	'i',  's',  'e' };
	/* A status of 2 bytes, cut short inside of a whole message */
	static const uint8_t cut[] = { 0x08, 1, 0x2a, 3, 0x0a, 2, '{' };
	/* A byte of data, then -EIO: the member sent last is the answer */
	static const uint8_t both[] = { 0x08, 1,    0x1a, 3, 0x0a,
					1,    0xee, 0x10, 9 };
	/* Field 7: the answer of a later protocol, and none of this one */
	static const uint8_t later[] = { 0x08, 1, 0x3a, 0 };
	/* Unknown fields next to the answer and in it are skipped */
	static const uint8_t unknown[] = { 0x08, 1, 0x22, 2, 0x38, 7, 0x40, 7 };
	EsdmEsExt__GetEntropyResponse get =
		ESDM_ES_EXT__GET_ENTROPY_RESPONSE__INIT;
	EsdmEsExt__StatusResponse stat = ESDM_ES_EXT__STATUS_RESPONSE__INIT;
	EsdmEsExt__InfoResponse info = ESDM_ES_EXT__INFO_RESPONSE__INIT;
	EsdmEsExt__InfoRequest request = ESDM_ES_EXT__INFO_REQUEST__INIT;
	EsdmEsExt__Response envelope = ESDM_ES_EXT__RESPONSE__INIT;
	_Alignas(16) uint8_t small[8];
	struct esdm_es_ext_proto_mem mem = { .buf = small,
					     .len = sizeof(small) };
	uint8_t msg[ESDM_ES_EXT_PROTO_MSG_MAX + 1];
	const EsdmEsExt__GetEntropyResponse *got;
	const EsdmEsExt__InfoResponse *declared;
	const ProtobufCMessage *answer;
	const struct test_case *c;
	int32_t error;
	unsigned int i;
	size_t len;
	int ret;

	info.entropy_rate = ESDM_ES_EXT_PROTO_RATE_NONE;
	info.name.data = (uint8_t *)"noise";
	info.name.len = 5;
	len = esdm_es_ext_proto_answer_pack(msg, sizeof(msg), 0, &info.base);
	CHECK_EQ(len, sizeof(expected));
	CHECK_MEM_EQ(msg, expected, sizeof(expected));
	CHECK_EQ(esdm_es_ext_proto_answer_pack(msg, len - 1, 0, &info.base),
		 0);
	CHECK_EQ(test_rsp_parse(msg, len, INFO, &answer, &error), 0);
	declared = (const EsdmEsExt__InfoResponse *)answer;
	CHECK(declared &&
		      declared->entropy_rate == ESDM_ES_EXT_PROTO_RATE_NONE &&
		      declared->name.len == 5 &&
		      !memcmp(declared->name.data, "noise", 5),
	      "INFO is not decoded");
	CHECK_EQ(esdm_es_ext_proto_answer_parse(
			 &mem, msg, len, test_output(INFO), &answer, &error),
		 -EPROTO);

	/* An errno is sent without a message */
	len = esdm_es_ext_proto_answer_pack(msg, sizeof(msg), -EIO, NULL);
	CHECK_EQ(len, 4);
	CHECK_EQ(test_rsp_parse(msg, len, GET, &answer, &error), 0);
	CHECK(!answer && error == -EIO, "an errno is not decoded");

	/* Nor does one sent behind data leave any of it */
	CHECK_EQ(test_rsp_parse(both, sizeof(both), GET, &answer, &error), 0);
	CHECK(!answer && error == -EIO, "an errno is taken with data");

	/* The largest answers fit a message */
	get.data.data = stat.json.data = test_bytes;
	get.data.len = ESDM_ES_EXT_PROTO_MAX_DATA;
	get.entropy_bits = ESDM_ES_EXT_PROTO_MAX_DATA * 8;
	len = esdm_es_ext_proto_answer_pack(msg, ESDM_ES_EXT_PROTO_MSG_MAX, 0,
					    &get.base);
	CHECK(len && !test_rsp_parse(msg, len, GET, &answer, &error),
	      "the largest block");
	got = (const EsdmEsExt__GetEntropyResponse *)answer;
	CHECK(got && got->data.len == ESDM_ES_EXT_PROTO_MAX_DATA &&
		      got->entropy_bits == ESDM_ES_EXT_PROTO_MAX_DATA * 8 &&
		      !memcmp(got->data.data, test_bytes, got->data.len),
	      "the largest block is not decoded");
	stat.json.len = ESDM_ES_EXT_PROTO_STATUS_MAX;
	len = esdm_es_ext_proto_answer_pack(msg, ESDM_ES_EXT_PROTO_MSG_MAX, 0,
					    &stat.base);
	CHECK(len && !test_rsp_parse(msg, len, STAT, &answer, &error),
	      "the largest status");
	info.name.data = test_bytes;
	info.name.len = ESDM_ES_EXT_NAME_MAX;
	len = esdm_es_ext_proto_answer_pack(msg, ESDM_ES_EXT_PROTO_MSG_MAX, 0,
					    &info.base);
	CHECK(len && !test_rsp_parse(msg, len, INFO, &answer, &error),
	      "the longest name");

	/* The messages of no method */
	CHECK_EQ(esdm_es_ext_proto_answer_pack(msg, sizeof(msg), 0,
					       &request.base),
		 0);
	CHECK_EQ(esdm_es_ext_proto_answer_pack(msg, sizeof(msg), 0,
					       &envelope.base),
		 0);

	for (i = 0; i < TEST_CASES; i++) {
		c = &test_cases[i];
		len = test_rsp(msg, ESDM_ES_EXT_PROTO_VERSION, c->rsp,
			       c->status, c->bits, c->datalen, c->namelen);
		ret = test_rsp_parse(msg, len, c->req, &answer, &error);
		CHECK(ret == c->parse && (ret || error == c->status),
		      "response %u: %d", i, ret);
	}

	/* Cut short, another version, a zero byte after it */
	len = test_rsp(msg, ESDM_ES_EXT_PROTO_VERSION, SELF, 0, 0, 0, 0);
	CHECK_EQ(test_rsp_parse(msg, len, SELF, &answer, &error), 0);
	msg[len] = 0;
	CHECK_EQ(test_rsp_parse(msg, len + 1, SELF, &answer, &error), -EPROTO);
	CHECK_EQ(test_rsp_parse(msg, len - 1, SELF, &answer, &error), -EPROTO);
	CHECK_EQ(test_rsp_parse(msg, 0, SELF, &answer, &error), -EPROTO);
	CHECK_EQ(test_rsp_parse(cut, sizeof(cut), STAT, &answer, &error),
		 -EPROTO);
	len = test_rsp(msg, 2, SELF, 0, 0, 0, 0);
	CHECK_EQ(test_rsp_parse(msg, len, SELF, &answer, &error), -EPROTO);
	len = test_rsp(msg, 0, SELF, 0, 0, 0, 0);
	CHECK_EQ(test_rsp_parse(msg, len, SELF, &answer, &error), -EPROTO);

	CHECK_EQ(test_rsp_parse(later, sizeof(later), SELF, &answer, &error),
		 -EPROTO);
	CHECK_EQ(test_rsp_parse(unknown, sizeof(unknown), SELF, &answer,
				&error),
		 0);
}

/* The client, and the end of its socket the test is the provider on */
static struct esdm_es_ext_client test_client = ESDM_ES_EXT_CLIENT_INIT;
static int test_peer = -1;

/* What a call took: nothing but zeroes unless it was answered */
struct test_taken {
	int32_t status;
	uint32_t bits, rate;
	size_t datalen, namelen;
	uint8_t data[ESDM_ES_EXT_PROTO_MAX_RSP_DATA];
	char name[ESDM_ES_EXT_NAME_MAX];
};

/*
 * Call the method of the request @type for @length, answered by the @len
 * bytes at @rsp, which wait in the socket: the request sent is checked.
 */
static int test_call(uint16_t type, uint32_t length, const uint8_t *rsp,
		     size_t len, struct test_taken *t)
{
	uint8_t req[ESDM_ES_EXT_PROTO_REQ_MAX + 1], sent[sizeof(req)];
	struct esdm_es_ext_client *cl = &test_client;
	ssize_t n;
	int ret;

	memset(t, 0, sizeof(*t));
	if (len)
		CHECK_EQ(send(test_peer, rsp, len, MSG_NOSIGNAL), len);
	memset(cl->msg, 0xa5, sizeof(cl->msg));

	if (type == GET)
		ret = esdm_es_ext_call_get_entropy(cl, t->data, length,
						   &t->bits);
	else if (type == SELF)
		ret = esdm_es_ext_call_selftest(cl);
	else if (type == STAT)
		ret = esdm_es_ext_call_status(cl, t->data, length,
					      &t->datalen);
	else
		ret = esdm_es_ext_call_info(cl, t->name, &t->namelen,
					    &t->rate);
	CHECK_EQ(ret, cl->ret);
	t->status = cl->error;
	if (type == GET && !ret && !t->status)
		t->datalen = length;

	n = recv(test_peer, sent, sizeof(sent), MSG_DONTWAIT);
	CHECK(n == (ssize_t)test_req(req, ESDM_ES_EXT_PROTO_VERSION, type,
				     length) &&
		      !memcmp(sent, req, (size_t)n),
	      "the request of type %u was not sent", type);
	/* The last message may hold entropy */
	for (n = 0; n < (ssize_t)sizeof(cl->msg) && !cl->msg[n]; n++)
		;
	CHECK(n == (ssize_t)sizeof(cl->msg), "the message received is not wiped");
	return ret;
}

/*
 * The client: an answer has to be one to its request - the bytes asked for
 * with at most 8 bits of entropy each, a status of 1 to the bytes asked for,
 * a name of at most ESDM_ES_EXT_NAME_MAX bytes - and nothing is taken from
 * what is none, nor from an errno. Without an answer the call fails.
 */
static void test_client_calls(void)
{
	static const uint8_t noise[] = { 0x08, 1,    0x32, 13,	 0x08, 0xff,
					 0xff, 0xff, 0xff, 0x0f, 0x12, 5,
					 'n',  'o',  'i',  's',	 'e' };
	static const struct test_taken nothing;
	uint8_t msg[ESDM_ES_EXT_PROTO_MSG_MAX + 1];
	const struct test_case *c;
	struct test_taken t;
	unsigned int i;
	size_t len;
	int fds[2];
	int ret;

	CHECK_EQ(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds),
		 0);
	test_client.fd = fds[0];
	test_client.timeout_ms = 5000;
	test_peer = fds[1];

	for (i = 0; i < TEST_CASES; i++) {
		c = &test_cases[i];
		len = test_rsp(msg, ESDM_ES_EXT_PROTO_VERSION, c->rsp,
			       c->status, c->bits, c->datalen, c->namelen);
		ret = test_call(c->req, c->length, msg, len, &t);
		CHECK(ret == c->ret, "answer %u: %d", i, ret);
		if (ret || t.status) {
			CHECK(t.status == (ret ? 0 : c->status),
			      "answer %u: status %d", i, t.status);
			t.status = 0;
			CHECK(!memcmp(&t, &nothing, sizeof(t)),
			      "answer %u is none and taken from", i);
			continue;
		}
		CHECK(t.bits == c->bits && t.datalen == c->datalen &&
			      t.namelen == c->namelen &&
			      !memcmp(t.data, test_bytes, t.datalen) &&
			      !memcmp(t.name, test_bytes, t.namelen),
		      "answer %u is not taken", i);
	}

	/* What INFO declares */
	CHECK_EQ(test_call(INFO, 0, noise, sizeof(noise), &t), 0);
	CHECK(!t.status && t.rate == ESDM_ES_EXT_PROTO_RATE_NONE &&
		      t.namelen == 5 && !memcmp(t.name, "noise", 5),
	      "INFO is not taken");

	/* A message larger than any answer */
	memset(msg, 0, sizeof(msg));
	CHECK_EQ(test_call(SELF, 0, msg, sizeof(msg), &t), -EPROTO);

	/* No answer in time, none anymore, no provider */
	test_client.timeout_ms = 50;
	CHECK_EQ(test_call(GET, 32, NULL, 0, &t), -ETIMEDOUT);
	CHECK_EQ(shutdown(test_peer, SHUT_WR), 0);
	CHECK_EQ(test_call(GET, 32, NULL, 0, &t), -ECONNRESET);
	close(test_peer);
	CHECK_EQ(esdm_es_ext_call_selftest(&test_client), -EPIPE);
	close(test_client.fd);
	test_client.fd = -1;
	CHECK_EQ(esdm_es_ext_call_selftest(&test_client), -EBADF);
}

static void test_helpers(void)
{
	CHECK_EQ(esdm_es_ext_errno(0), 0);
	CHECK_EQ(esdm_es_ext_errno(-ENODEV), -ENODEV);
	CHECK_EQ(esdm_es_ext_errno(-ESDM_ES_EXT_PROTO_MAX_ERRNO),
		 -ESDM_ES_EXT_PROTO_MAX_ERRNO);
	CHECK_EQ(esdm_es_ext_errno(-ESDM_ES_EXT_PROTO_MAX_ERRNO - 1), -EIO);
	CHECK_EQ(esdm_es_ext_errno(INT32_MIN), -EIO);
	CHECK_EQ(esdm_es_ext_errno(1), -EIO);

	CHECK_EQ(esdm_es_ext_rate_cap(0), 0);
	CHECK_EQ(esdm_es_ext_rate_cap(256), 256);
	CHECK_EQ(esdm_es_ext_rate_cap(257), 256);
	CHECK_EQ(esdm_es_ext_rate_cap(ESDM_ES_EXT_PROTO_RATE_NONE - 1), 256);
	CHECK_EQ(esdm_es_ext_rate_cap(ESDM_ES_EXT_PROTO_RATE_NONE),
		 ESDM_ES_EXT_PROTO_RATE_NONE);
}

/* What esdm_es_ext_utf8_valid() takes, and the names a source may declare */
static void test_utf8(void)
{
	/* Bit 0: ESDM_ES_EXT_UTF8, 1: _UTF8_SHOWN, 2: _UTF8_NAME */
	static const struct {
		const char *s;
		unsigned int kinds;
	} cases[] = {
		{ "a\xc3\xa4\xe2\x82\xac\xf0\x9f\x8e\xb2\xf4\x8f\xbf\xbf", 7 },
		/* C0 and DEL, C1 - U+009B is a CSI - next to NBSP */
		{ "\t", 3 },
		{ "\x1b", 3 },
		{ "\x7f", 3 },
		{ "\xc2\x80", 1 },
		{ "\xc2\x9b", 1 },
		{ "\xc2\x9f", 1 },
		{ "\xc2\xa0", 7 },
		/* Bidirectional controls next to what is none */
		{ "\xd8\x9c", 1 },
		{ "\xe2\x80\x8e", 1 },
		{ "\xe2\x80\x8f", 1 },
		{ "\xe2\x80\xaa", 1 },
		{ "\xe2\x80\xae", 1 },
		{ "\xe2\x81\xa6", 1 },
		{ "\xe2\x81\xa9", 1 },
		{ "\xd8\x9b\xd8\x9d\xe2\x80\x8d\xe2\x80\xa9\xe2\x80\xaf"
		  "\xe2\x81\xa5\xe2\x81\xaa",
		  7 },
		/* Overlong, surrogate, beyond U+10FFFF, cut short, stray */
		{ "\xc0\xaf", 0 },
		{ "\xe0\x82\xac", 0 },
		{ "\xf0\x82\x82\xac", 0 },
		{ "\xed\xa0\x80", 0 },
		{ "\xf4\x90\x80\x80", 0 },
		{ "\xf5\x80\x80\x80", 0 },
		{ "\xe2\x82", 0 },
		{ "\x80", 0 },
		{ "\xff", 0 },
	};
	unsigned int i, kind;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		for (kind = ESDM_ES_EXT_UTF8; kind <= ESDM_ES_EXT_UTF8_NAME;
		     kind++)
			CHECK(esdm_es_ext_utf8_valid(
				      cases[i].s, strlen(cases[i].s),
				      (enum esdm_es_ext_utf8)kind) ==
				      !!(cases[i].kinds & (1U << kind)),
			      "string %u, kind %u", i, kind);
	}
	CHECK(esdm_es_ext_utf8_valid("\0", 1, ESDM_ES_EXT_UTF8_SHOWN) &&
		      !esdm_es_ext_utf8_valid("\0", 1, ESDM_ES_EXT_UTF8_NAME),
	      "a NUL");

	/* 1 to ESDM_ES_EXT_NAME_MAX bytes */
	CHECK(esdm_es_ext_name_or_null("a") &&
		      esdm_es_ext_name_or_null(
			      "0123456789abcdef0123456789abcdef"),
	      "a name is refused");
	CHECK(!esdm_es_ext_name_or_null("") &&
		      !esdm_es_ext_name_or_null(
			      "0123456789abcdef0123456789abcdef0") &&
		      !esdm_es_ext_name_or_null("x\ny") &&
		      !esdm_es_ext_name_or_null(NULL) &&
		      !esdm_es_ext_name_valid(NULL, 1) &&
		      !esdm_es_ext_name_valid("a\0b", 3),
	      "a name is taken that is none");
}

int main(void)
{
	memset(test_bytes, 0xee, sizeof(test_bytes));

	test_request();
	test_response();
	test_client_calls();
	test_helpers();
	test_utf8();

	return common_test_result("es_ext_proto");
}
