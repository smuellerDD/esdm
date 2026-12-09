/*
 * Fuzz harness: the codec of the external entropy source protocol
 *
 * The narrow, fast counterpart to the two harnesses putting a socket in front
 * of it: this one calls the checks of es-ext/esdm_es_ext_proto.h and
 * es-ext/esdm_es_ext_json.h directly, which the ESDM and libesdm_es_ext both
 * compile. They are what stands between a message of another process and the
 * code using it: the request a provider takes off its socket, the response
 * the ESDM is answered with, the status of a provider that becomes part of
 * the ESDM status, and the name a source declares, which is shown in it.
 *
 * Beyond crashes it holds the decoders to what they promise their callers: a
 * request or response taken - the latter by the client of the ESDM, answered
 * from memory - has the values the protocol allows and is one the
 * encoder writes back unchanged, a status taken stays one once it is rendered,
 * and neither a status nor a name carries what steers the terminal of whoever
 * reads the ESDM status.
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
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "es_ext_fuzz.h"
#include "esdm_es_ext_json.h"
#include "fuzz.h"

/* What the input asks the harness to do with the bytes behind the selector */
enum fuzz_proto_mode {
	fuzz_proto_request,
	fuzz_proto_response,
	fuzz_proto_status,
	fuzz_proto_name,
	fuzz_proto_text,
	fuzz_proto_modes
};

/* Bit of the selector: the status as the ESDM takes it, not as the server */
#define FUZZ_STATUS_ESDM 0x80

/* The types a response is asked for */
static const uint16_t fuzz_types[] = {
	FUZZ_ES_EXT_GET_ENTROPY,
	FUZZ_ES_EXT_SELFTEST,
	FUZZ_ES_EXT_STATUS,
	FUZZ_ES_EXT_INFO,
};
#define FUZZ_TYPES (sizeof(fuzz_types) / sizeof(fuzz_types[0]))

#define fuzz_fail(...)                                                         \
	do {                                                                   \
		fprintf(stderr, __VA_ARGS__);                                  \
		abort();                                                       \
	} while (0)

/* The bytes a request of @type may ask for: the bounds of esdm_es_ext.h */
static void fuzz_length_bounds(uint16_t type, uint32_t *min, uint32_t *max)
{
	*min = *max = 0;
	if (type == FUZZ_ES_EXT_GET_ENTROPY) {
		*min = 1;
		*max = ESDM_ES_EXT_PROTO_MAX_DATA;
	} else if (type == FUZZ_ES_EXT_STATUS) {
		*min = 1;
		*max = ESDM_ES_EXT_PROTO_STATUS_MAX;
	}
}

/*
 * A request as a provider takes it off its socket: what is accepted is a
 * request of the protocol, and one the ESDM can have sent.
 */
static void fuzz_request(const uint8_t *data, size_t size)
{
	uint8_t packed[ESDM_ES_EXT_PROTO_REQ_MAX];
	uint32_t length = UINT32_MAX, length2 = 0, min, max;
	uint16_t type = UINT16_MAX, type2 = 0;
	size_t len;

	if (fuzz_es_ext_req_parse(data, size, &type, &length))
		return;

	if (type != FUZZ_ES_EXT_GET_ENTROPY &&
	    type != FUZZ_ES_EXT_SELFTEST &&
	    type != FUZZ_ES_EXT_STATUS && type != FUZZ_ES_EXT_INFO)
		fuzz_fail("a request of the unknown type %u was accepted\n",
			  type);

	fuzz_length_bounds(type, &min, &max);
	if (length < min || length > max)
		fuzz_fail(
			"a request of type %u for %u bytes was accepted, allowed are %u to %u\n",
			type, length, min, max);

	len = fuzz_es_ext_req_pack(packed, sizeof(packed), type, length);
	if (!len)
		fuzz_fail(
			"the encoder cannot write the request the decoder accepted: type %u, %u bytes\n",
			type, length);
	if (fuzz_es_ext_req_parse(packed, len, &type2, &length2) ||
	    type2 != type || length2 != length)
		fuzz_fail(
			"a request changed over an encode/decode round trip\n");
}

/* Encode @rsp, the answer to a request of @type, as a provider does */
static size_t fuzz_rsp_pack(uint8_t *out, size_t outlen, uint16_t type,
			    const struct fuzz_es_ext_rsp *rsp)
{
	EsdmEsExt__GetEntropyResponse get =
		ESDM_ES_EXT__GET_ENTROPY_RESPONSE__INIT;
	EsdmEsExt__SelftestResponse selftest =
		ESDM_ES_EXT__SELFTEST_RESPONSE__INIT;
	EsdmEsExt__StatusResponse status = ESDM_ES_EXT__STATUS_RESPONSE__INIT;
	EsdmEsExt__InfoResponse info = ESDM_ES_EXT__INFO_RESPONSE__INIT;
	const ProtobufCMessage *answer = &selftest.base;

	if (rsp->status) {
		answer = NULL;
	} else if (type == FUZZ_ES_EXT_GET_ENTROPY) {
		get.data.data = (uint8_t *)rsp->data;
		get.data.len = rsp->datalen;
		get.entropy_bits = rsp->entropy_bits;
		answer = &get.base;
	} else if (type == FUZZ_ES_EXT_STATUS) {
		status.json.data = (uint8_t *)rsp->data;
		status.json.len = rsp->datalen;
		answer = &status.base;
	} else if (type == FUZZ_ES_EXT_INFO) {
		info.entropy_rate = rsp->rate;
		info.name.data = (uint8_t *)rsp->name;
		info.name.len = rsp->namelen;
		answer = &info.base;
	}

	return esdm_es_ext_proto_answer_pack(out, outlen, rsp->status, answer);
}

/*
 * A response as the ESDM takes it off its socket, to the request the first
 * three bytes name: its type, and the bytes asked for - within the bounds the
 * ESDM asks in, as its client sizes its checks by them.
 */
static void fuzz_response(const uint8_t *data, size_t size)
{
	static struct fuzz_es_ext_rsp rsp, rsp2, none;
	static uint8_t packed[ESDM_ES_EXT_PROTO_MSG_MAX];
	uint32_t length, min, max;
	uint16_t type;
	size_t len;

	if (size < 3)
		return;
	type = fuzz_types[data[0] % FUZZ_TYPES];
	fuzz_length_bounds(type, &min, &max);
	length = min + (max > min ? (((uint32_t)data[1] << 8) | data[2]) %
					    (max - min + 1) :
				    0);
	data += 3;
	size -= 3;

	/* Nothing is taken from a rejected response, nor from an errno */
	memset(&rsp, 0, sizeof(rsp));
	if (fuzz_es_ext_rsp_take(data, size, type, length, &rsp)) {
		if (memcmp(&rsp, &none, sizeof(rsp)))
			fuzz_fail("a rejected response was taken from\n");
		return;
	}

	if (rsp.status > 0 || rsp.status < -ESDM_ES_EXT_PROTO_MAX_ERRNO)
		fuzz_fail("a response with the status %d was accepted\n",
			  rsp.status);
	if (rsp.datalen > sizeof(rsp.data) || rsp.namelen > sizeof(rsp.name))
		fuzz_fail(
			"a response of %zu bytes of data and %zu bytes of name was accepted\n",
			rsp.datalen, rsp.namelen);
	if (rsp.status) {
		rsp2 = none;
		rsp2.status = rsp.status;
		if (memcmp(&rsp, &rsp2, sizeof(rsp)))
			fuzz_fail(
				"a response with the status %d carries %zu bytes of data, %zu bytes of name and %u bits of entropy\n",
				rsp.status, rsp.datalen, rsp.namelen,
				rsp.entropy_bits);
	}

	if (!rsp.status && type == FUZZ_ES_EXT_GET_ENTROPY &&
	    (rsp.datalen != length || rsp.entropy_bits > length * 8))
		fuzz_fail(
			"%u bytes were asked for, %zu bytes with %u bits of entropy were accepted\n",
			length, rsp.datalen, rsp.entropy_bits);
	if (!rsp.status && type == FUZZ_ES_EXT_STATUS &&
	    (!rsp.datalen || rsp.datalen > length))
		fuzz_fail(
			"a status of up to %u bytes was asked for, one of %zu bytes was accepted\n",
			length, rsp.datalen);

	/* An accepted response is one a provider can have written */
	len = fuzz_rsp_pack(packed, sizeof(packed), type, &rsp);
	if (!len)
		fuzz_fail(
			"the encoder cannot write the response the decoder accepted: type %u, %zu bytes of data\n",
			type, rsp.datalen);

	memset(&rsp2, 0, sizeof(rsp2));
	if (fuzz_es_ext_rsp_take(packed, len, type, length, &rsp2))
		fuzz_fail(
			"the decoder rejects what the encoder wrote from it\n");

	if (rsp2.status != rsp.status ||
	    rsp2.entropy_bits != rsp.entropy_bits ||
	    rsp2.datalen != rsp.datalen || rsp2.namelen != rsp.namelen ||
	    (rsp.datalen && memcmp(rsp2.data, rsp.data, rsp.datalen)) ||
	    (rsp.namelen && memcmp(rsp2.name, rsp.name, rsp.namelen)) ||
	    rsp2.rate != rsp.rate)
		fuzz_fail(
			"a response changed over an encode/decode round trip\n");
}

/*
 * The status of a provider as the ESDM takes it, or the status of a source as
 * the provider server takes it - the same check with other bounds. What is
 * taken is rendered into the status of the ESDM, so it has to be an object
 * still when it is read from there, without a character steering a terminal.
 */
static void fuzz_status(const uint8_t *data, size_t size, bool esdm)
{
	size_t max =
		esdm ? ESDM_ES_EXT_PROTO_STATUS_MAX : ESDM_ES_EXT_STATUS_MAX;
	unsigned int depth = ESDM_ES_EXT_STATUS_MAX_DEPTH + (esdm ? 1 : 0);
	struct json_object *obj, *again;
	const char *text;
	size_t len, i;

	obj = esdm_es_ext_json_object((const char *)data, size, max, depth);
	if (!obj)
		return;

	if (!size || size > max)
		fuzz_fail(
			"a status of %zu bytes was accepted, allowed are 1 to %zu\n",
			size, max);
	if (!json_object_is_type(obj, json_type_object))
		fuzz_fail("a status that is no JSON object was accepted\n");

	/* As esdm_es_state_write() and the provider server render it */
	text = json_object_to_json_string_ext(
		obj, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE);
	if (!text)
		fuzz_fail("an accepted status cannot be rendered\n");
	len = strlen(text);

	/* C0 controls are let through in a string, and rendered escaped */
	if (!esdm_es_ext_utf8_valid(text, len, ESDM_ES_EXT_UTF8_SHOWN))
		fuzz_fail(
			"an accepted status renders a C1 or bidirectional control or no UTF-8\n");
	for (i = 0; i < len; i++) {
		if ((unsigned char)text[i] < 0x20)
			fuzz_fail(
				"an accepted status renders the control character 0x%02x\n",
				(unsigned char)text[i]);
	}

	/* Rendering may lengthen it - a number, an escape - but not break it */
	again = esdm_es_ext_json_object(text, len, len, depth);
	if (!again)
		fuzz_fail("an accepted status is none once rendered: %s\n",
			  text);

	json_object_put(again);
	json_object_put(obj);
}

/* The name a source declares in INFO, shown by the ESDM in place of its own */
static void fuzz_name(const uint8_t *data, size_t size)
{
	char name[ESDM_ES_EXT_NAME_MAX + 1];
	size_t i;

	if (!esdm_es_ext_name_valid((const char *)data, size))
		return;

	if (!size || size > ESDM_ES_EXT_NAME_MAX)
		fuzz_fail("a name of %zu bytes was accepted\n", size);
	for (i = 0; i < size; i++) {
		if (data[i] < 0x20 || data[i] == 0x7f)
			fuzz_fail(
				"a name with the control character 0x%02x was accepted\n",
				data[i]);
	}

	/* The ESDM keeps it as a string: the same name has to be valid as one */
	memcpy(name, data, size);
	name[size] = '\0';
	if (esdm_es_ext_name_or_null(name) != name)
		fuzz_fail(
			"a name is valid by its length, but not as a string\n");
}

/*
 * A string of a token or reader for the status of a source, which nothing
 * holds to a clean name: whatever it is, what comes out is one.
 */
static void fuzz_text(const uint8_t *data, size_t size)
{
	struct json_object *obj;
	const char *text;
	char *copy;

	/* Of its own size, so that a read behind the string is one behind it */
	copy = malloc(size + 1);
	if (!copy)
		return;
	if (size)
		memcpy(copy, data, size);
	copy[size] = '\0';

	obj = esdm_es_ext_json_text(copy);
	if (!obj != !copy[0])
		fuzz_fail("a text of %zu bytes gives %s\n", strlen(copy),
			  obj ? "a string" : "nothing");
	if (obj) {
		text = json_object_get_string(obj);
		if (!esdm_es_ext_utf8_valid(
			    text, (size_t)json_object_get_string_len(obj),
			    ESDM_ES_EXT_UTF8_NAME))
			fuzz_fail(
				"a text was let through with a control character or no UTF-8\n");
	}

	json_object_put(obj);
	free(copy);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!size)
		return 0;

	/* The low bits of the first byte pick what the rest is taken for */
	switch ((data[0] & 0x7f) % fuzz_proto_modes) {
	case fuzz_proto_request:
		fuzz_request(data + 1, size - 1);
		break;
	case fuzz_proto_response:
		fuzz_response(data + 1, size - 1);
		break;
	case fuzz_proto_status:
		fuzz_status(data + 1, size - 1, data[0] & FUZZ_STATUS_ESDM);
		break;
	case fuzz_proto_name:
		fuzz_name(data + 1, size - 1);
		break;
	case fuzz_proto_text:
		fuzz_text(data + 1, size - 1);
		break;
	default:
		break;
	}

	return 0;
}

/******************************************************************************
 * Seeds
 ******************************************************************************/

/*
 * Every message of the protocol as its encoder writes it, so the fuzzer
 * starts behind the version and message checks, a status as libesdm_es_ext
 * reports it, and the names and texts at the edges of what is let through.
 */
#define FUZZ_MAX_SEEDS 24
/* The selector, the request of a response, the largest message */
#define FUZZ_SEED_MAX (1 + 3 + ESDM_ES_EXT_PROTO_MSG_MAX)
static struct fuzz_seed fuzz_seeds[FUZZ_MAX_SEEDS];
static uint8_t fuzz_seed_data[FUZZ_MAX_SEEDS][FUZZ_SEED_MAX];
static size_t fuzz_num_seeds;

/* A seed: the selector, @head - the request of a response - and the bytes */
static void fuzz_seed_add(const char *name, uint8_t selector,
			  const uint8_t *head, size_t head_len,
			  const void *data, size_t len)
{
	uint8_t *seed = fuzz_seed_data[fuzz_num_seeds];

	if (fuzz_num_seeds >= FUZZ_MAX_SEEDS ||
	    1 + head_len + len > sizeof(fuzz_seed_data[0]))
		return;

	seed[0] = selector;
	if (head_len)
		memcpy(seed + 1, head, head_len);
	if (len)
		memcpy(seed + 1 + head_len, data, len);

	fuzz_seeds[fuzz_num_seeds].name = name;
	fuzz_seeds[fuzz_num_seeds].data = seed;
	fuzz_seeds[fuzz_num_seeds].len = 1 + head_len + len;
	fuzz_num_seeds++;
}

static void fuzz_seed_request(const char *name, uint16_t type, uint32_t length)
{
	uint8_t msg[ESDM_ES_EXT_PROTO_REQ_MAX];
	size_t len = fuzz_es_ext_req_pack(msg, sizeof(msg), type, length);

	if (len)
		fuzz_seed_add(name, fuzz_proto_request, NULL, 0, msg, len);
}

/* A response to a request of the type fuzz_types[@type] for @length bytes */
static void fuzz_seed_response(const char *name, uint8_t type, uint32_t length,
			       const EsdmEsExt__Response *msg)
{
	static uint8_t packed[ESDM_ES_EXT_PROTO_MSG_MAX];
	uint32_t min, max;
	uint8_t head[3];

	if (esdm_es_ext__response__get_packed_size(msg) > sizeof(packed))
		return;

	/* The length as fuzz_response() takes it: an offset into the bounds */
	fuzz_length_bounds(fuzz_types[type], &min, &max);
	head[0] = type;
	head[1] = (uint8_t)((length - min) >> 8);
	head[2] = (uint8_t)(length - min);
	fuzz_seed_add(name, fuzz_proto_response, head, sizeof(head), packed,
		      esdm_es_ext__response__pack(msg, packed));
}

const struct fuzz_seed *fuzz_seed_corpus(size_t *num)
{
	/* The STATUS of libesdm_es_ext, see esdm_es_ext.h */
	static const char status[] =
		"{\"server\":{\"version\":\"1.2.4\",\"plugin_api\":1,"
		"\"name\":\"fuzz\",\"entropy_rate\":256,\"clients\":1,"
		"\"client_slots\":8,\"requests\":3,\"selftest\":\"passed\","
		"\"uptime_seconds\":0},\"plugin\":{\"token\":\"present\","
		"\"reads\":[1,2.5,true,null]}}";
	/* The status of a source, with what the check looks into */
	static const char status_source[] =
		"{ \"reader\" : \"Gr\\u00fc\\u00dfe \xe2\x82\xac\", "
		"\"nested\" : { \"a\" : [ { \"b\" : -1e3 } ] } }\n";
	/* A right-to-left override behind an escape, which json-c takes */
	static const char status_bidi[] = "{\"evil\":\"\\u202e\"}";
	/* Nine levels: one more than a source may nest */
	static const char status_deep[] =
		"{\"1\":{\"2\":{\"3\":{\"4\":{\"5\":{\"6\":{\"7\":{\"8\":{}}}}}}}}}";
	static const char status_nan[] = "{\"rate\":NaN}";
	static const char name[] = "fuzz-source";
	static const char name_utf8[] = "Quelle \xc3\xa4\xe2\x82\xac";
	static const char name_longest[] = "0123456789abcdef0123456789abcdef";
	/* An escape sequence, a C1 control and an overlong encoding */
	static const char text_dirty[] =
		"Reader \x1b[31m 0\xc2\x9b\xc0\xaf \xf0\x9f\x94\x92";
	static uint8_t entropy[ESDM_ES_EXT_PROTO_MAX_DATA];
	EsdmEsExt__Response msg = ESDM_ES_EXT__RESPONSE__INIT;
	EsdmEsExt__GetEntropyResponse get =
		ESDM_ES_EXT__GET_ENTROPY_RESPONSE__INIT;
	EsdmEsExt__SelftestResponse selftest =
		ESDM_ES_EXT__SELFTEST_RESPONSE__INIT;
	EsdmEsExt__StatusResponse stat = ESDM_ES_EXT__STATUS_RESPONSE__INIT;
	EsdmEsExt__InfoResponse info = ESDM_ES_EXT__INFO_RESPONSE__INIT;
	unsigned int i;

	if (fuzz_num_seeds) {
		*num = fuzz_num_seeds;
		return fuzz_seeds;
	}

	for (i = 0; i < sizeof(entropy); i++)
		entropy[i] = (uint8_t)i;

	fuzz_seed_request("request-get-entropy", FUZZ_ES_EXT_GET_ENTROPY,
			  32);
	fuzz_seed_request("request-get-entropy-largest",
			  FUZZ_ES_EXT_GET_ENTROPY,
			  ESDM_ES_EXT_PROTO_MAX_DATA);
	fuzz_seed_request("request-selftest", FUZZ_ES_EXT_SELFTEST, 0);
	fuzz_seed_request("request-status", FUZZ_ES_EXT_STATUS,
			  ESDM_ES_EXT_PROTO_STATUS_MAX);
	fuzz_seed_request("request-info", FUZZ_ES_EXT_INFO, 0);

	msg.version = ESDM_ES_EXT_PROTO_VERSION;

	/* 32 bytes with full entropy */
	get.entropy_bits = 256;
	get.data.data = entropy;
	get.data.len = 32;
	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_GET_ENTROPY;
	msg.get_entropy = &get;
	fuzz_seed_response("response-get-entropy", 0, 32, &msg);

	/* The largest block, credited with nothing */
	get.entropy_bits = 0;
	get.data.len = ESDM_ES_EXT_PROTO_MAX_DATA;
	fuzz_seed_response("response-get-entropy-largest", 0,
			   ESDM_ES_EXT_PROTO_MAX_DATA, &msg);

	/* One bit more than the data holds, which is refused */
	get.entropy_bits = 257;
	get.data.len = 32;
	fuzz_seed_response("response-get-entropy-overclaimed", 0, 32, &msg);

	/* A source failing: the errno in place of the answer */
	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_ERROR;
	msg.error = -EIO;
	fuzz_seed_response("response-get-entropy-errno", 0, 32, &msg);

	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_SELFTEST;
	msg.selftest = &selftest;
	fuzz_seed_response("response-selftest", 1, 0, &msg);

	/* The answer to another request, which is refused */
	fuzz_seed_response("response-get-entropy-selftest", 0, 32, &msg);

	stat.json.data = (uint8_t *)status;
	stat.json.len = sizeof(status) - 1;
	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_STATUS;
	msg.status = &stat;
	fuzz_seed_response("response-status", 2, ESDM_ES_EXT_PROTO_STATUS_MAX,
			   &msg);

	info.entropy_rate = ESDM_ES_EXT_ENTROPY_RATE_MAX;
	info.name.data = (uint8_t *)name;
	info.name.len = sizeof(name) - 1;
	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_INFO;
	msg.info = &info;
	fuzz_seed_response("response-info", 3, 0, &msg);

	fuzz_seed_add("status-provider", fuzz_proto_status | FUZZ_STATUS_ESDM,
		      NULL, 0, status, sizeof(status) - 1);
	fuzz_seed_add("status-source", fuzz_proto_status, NULL, 0,
		      status_source, sizeof(status_source) - 1);
	fuzz_seed_add("status-bidi-override", fuzz_proto_status, NULL, 0,
		      status_bidi, sizeof(status_bidi) - 1);
	fuzz_seed_add("status-nested-too-deep", fuzz_proto_status, NULL, 0,
		      status_deep, sizeof(status_deep) - 1);
	fuzz_seed_add("status-not-a-number", fuzz_proto_status, NULL, 0,
		      status_nan, sizeof(status_nan) - 1);

	fuzz_seed_add("name", fuzz_proto_name, NULL, 0, name, sizeof(name) - 1);
	fuzz_seed_add("name-utf8", fuzz_proto_name, NULL, 0, name_utf8,
		      sizeof(name_utf8) - 1);
	fuzz_seed_add("name-longest", fuzz_proto_name, NULL, 0, name_longest,
		      sizeof(name_longest) - 1);

	fuzz_seed_add("text-dirty", fuzz_proto_text, NULL, 0, text_dirty,
		      sizeof(text_dirty) - 1);

	*num = fuzz_num_seeds;

	return fuzz_seeds;
}
