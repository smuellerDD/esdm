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
 * The external entropy source protocol of esdm_es_ext.h, shared by the ESDM
 * and libesdm_es_ext: the messages of pb/es_ext.proto and the checks of their
 * values. Static inline, as both the ESDM and the library compile it; the
 * generated code is a file of its own, in both from es_ext_proto_src.
 */

#ifndef _ESDM_ES_EXT_PROTO_H
#define _ESDM_ES_EXT_PROTO_H

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "es_ext.pb-c.h"
#include "esdm_es_ext.h"
#include "memset_secure.h"

/* The largest errno, as the kernel has it - negating INT32_MIN is undefined */
#define ESDM_ES_EXT_PROTO_MAX_ERRNO 4095

/* The largest data of any response */
#define ESDM_ES_EXT_PROTO_MAX_RSP_DATA ESDM_ES_EXT_PROTO_STATUS_MAX

#if ESDM_ES_EXT_PROTO_MAX_DATA > ESDM_ES_EXT_PROTO_STATUS_MAX ||               \
	ESDM_ES_EXT_STATUS_MAX > ESDM_ES_EXT_PROTO_STATUS_MAX
#error "A response does not fit its buffer"
#endif

/*
 * Bounds of an encoded request and response: a field takes a tag byte, a
 * varint at most 5 bytes, bytes and a submessage their length as a varint and
 * themselves.
 */
#define ESDM_ES_EXT_PROTO_REQ_MAX 32
#define ESDM_ES_EXT_PROTO_MSG_MAX                                              \
	(64 + ESDM_ES_EXT_PROTO_MAX_RSP_DATA + ESDM_ES_EXT_NAME_MAX)

/* 0, a negative errno, or -EIO for what is neither */
static inline int esdm_es_ext_errno(int ret)
{
	return ret > 0 || ret < -ESDM_ES_EXT_PROTO_MAX_ERRNO ? -EIO : ret;
}

/* A declared entropy rate, capped; ESDM_ES_EXT_PROTO_RATE_NONE stays */
static inline uint32_t esdm_es_ext_rate_cap(uint32_t rate)
{
	return rate != ESDM_ES_EXT_PROTO_RATE_NONE &&
			       rate > ESDM_ES_EXT_ENTROPY_RATE_MAX ?
		       ESDM_ES_EXT_ENTROPY_RATE_MAX :
		       rate;
}

/*
 * The code point of the UTF-8 sequence at @s[*@i] of @len bytes, *@i moved
 * past it: RFC 3629, no overlong form, no surrogate, nothing beyond U+10FFFF.
 */
static inline bool esdm_es_ext_utf8_next(const unsigned char *s, size_t len,
					 size_t *i, uint32_t *cp)
{
	size_t n, j;

	if (s[*i] < 0x80) {
		*cp = s[(*i)++];
		return true;
	}

	if (s[*i] >= 0xc2 && s[*i] <= 0xdf) {
		n = 1;
		*cp = s[*i] & 0x1f;
	} else if (s[*i] >= 0xe0 && s[*i] <= 0xef) {
		n = 2;
		*cp = s[*i] & 0x0f;
	} else if (s[*i] >= 0xf0 && s[*i] <= 0xf4) {
		n = 3;
		*cp = s[*i] & 0x07;
	} else {
		return false;
	}

	if (len - *i <= n)
		return false;
	for (j = 1; j <= n; j++) {
		if ((s[*i + j] & 0xc0) != 0x80)
			return false;
		*cp = (*cp << 6) | (s[*i + j] & 0x3f);
	}

	if ((n == 2 && *cp < 0x800) || (n == 3 && *cp < 0x10000) ||
	    (*cp >= 0xd800 && *cp <= 0xdfff) || *cp > 0x10ffff)
		return false;

	*i += n + 1;
	return true;
}

/* What esdm_es_ext_utf8_allowed() refuses, next to what is no UTF-8 */
enum esdm_es_ext_utf8 {
	ESDM_ES_EXT_UTF8,
	/*
	 * C1 controls (U+009B is a CSI) and bidirectional controls, which
	 * reorder the text around them: either steers the terminal of whoever
	 * reads the ESDM status
	 */
	ESDM_ES_EXT_UTF8_SHOWN,
	/* As above, and C0 controls and DEL - NUL among them */
	ESDM_ES_EXT_UTF8_NAME,
};

static inline bool esdm_es_ext_utf8_allowed(uint32_t cp,
					    enum esdm_es_ext_utf8 kind)
{
	if (kind >= ESDM_ES_EXT_UTF8_SHOWN &&
	    ((cp >= 0x80 && cp <= 0x9f) || cp == 0x61c || cp == 0x200e ||
	     cp == 0x200f || (cp >= 0x202a && cp <= 0x202e) ||
	     (cp >= 0x2066 && cp <= 0x2069)))
		return false;
	return kind != ESDM_ES_EXT_UTF8_NAME || (cp >= 0x20 && cp != 0x7f);
}

static inline bool esdm_es_ext_utf8_valid(const char *s, size_t len,
					  enum esdm_es_ext_utf8 kind)
{
	size_t i = 0;
	uint32_t cp;

	while (i < len) {
		if (!esdm_es_ext_utf8_next((const unsigned char *)s, len, &i,
					   &cp) ||
		    !esdm_es_ext_utf8_allowed(cp, kind))
			return false;
	}

	return true;
}

/* Is @name of @len bytes one a source may declare - see esdm_es_ext.h? */
static inline bool esdm_es_ext_name_valid(const char *name, size_t len)
{
	return name && len && len <= ESDM_ES_EXT_NAME_MAX &&
	       esdm_es_ext_utf8_valid(name, len, ESDM_ES_EXT_UTF8_NAME);
}

/* The NUL-terminated @name if it is valid, NULL otherwise */
static inline const char *esdm_es_ext_name_or_null(const char *name)
{
	return name && esdm_es_ext_name_valid(
			       name, strnlen(name, ESDM_ES_EXT_NAME_MAX + 1)) ?
		       name :
		       NULL;
}

/*
 * Unpacking allocates from memory on the stack, wiped afterwards: a bump
 * allocator that frees nothing. A message that needs more is no valid one.
 */
struct esdm_es_ext_proto_mem {
	uint8_t *buf;
	size_t len;
	size_t used;
};

static inline void *esdm_es_ext_proto_alloc(void *data, size_t size)
{
	struct esdm_es_ext_proto_mem *mem = data;
	size_t at = (mem->used + 15) & ~(size_t)15;

	if (at > mem->len || size > mem->len - at)
		return NULL;
	mem->used = at + size;
	return mem->buf + at;
}

static inline void esdm_es_ext_proto_free(void *data, void *ptr)
{
	(void)data;
	(void)ptr;
}

/* Memory for unpacking a message of at most @enc bytes with one submessage */
#define ESDM_ES_EXT_PROTO_MEM(msg, sub, enc)                                   \
	(sizeof(msg) + sizeof(sub) + (enc) + 64)

/*
 * Encode a request into @out of @outlen bytes: the message @input of a method
 * of the service. Its size, 0 if it does not fit or @input is of no method.
 */
static inline size_t esdm_es_ext_proto_call_pack(uint8_t *out, size_t outlen,
						 const ProtobufCMessage *input)
{
	EsdmEsExt__Request msg = ESDM_ES_EXT__REQUEST__INIT;

	msg.version = ESDM_ES_EXT_PROTO_VERSION;
	if (input->descriptor == &esdm_es_ext__get_entropy_request__descriptor) {
		msg.request_case = ESDM_ES_EXT__REQUEST__REQUEST_GET_ENTROPY;
		msg.get_entropy = (EsdmEsExt__GetEntropyRequest *)input;
	} else if (input->descriptor ==
		   &esdm_es_ext__selftest_request__descriptor) {
		msg.request_case = ESDM_ES_EXT__REQUEST__REQUEST_SELFTEST;
		msg.selftest = (EsdmEsExt__SelftestRequest *)input;
	} else if (input->descriptor ==
		   &esdm_es_ext__status_request__descriptor) {
		msg.request_case = ESDM_ES_EXT__REQUEST__REQUEST_STATUS;
		msg.status = (EsdmEsExt__StatusRequest *)input;
	} else if (input->descriptor ==
		   &esdm_es_ext__info_request__descriptor) {
		msg.request_case = ESDM_ES_EXT__REQUEST__REQUEST_INFO;
		msg.info = (EsdmEsExt__InfoRequest *)input;
	} else {
		return 0;
	}
	if (esdm_es_ext__request__get_packed_size(&msg) > outlen)
		return 0;
	return esdm_es_ext__request__pack(&msg, out);
}

/* Memory esdm_es_ext_proto_req_parse() takes for a request */
#define ESDM_ES_EXT_PROTO_REQ_MEM                                              \
	ESDM_ES_EXT_PROTO_MEM(EsdmEsExt__Request, EsdmEsExt__GetEntropyRequest, \
			      ESDM_ES_EXT_PROTO_REQ_MAX)

/*
 * The request of @len bytes at @in, unpacked into @mem and checked: NULL for
 * what is no valid request.
 */
static inline EsdmEsExt__Request *
esdm_es_ext_proto_req_parse(struct esdm_es_ext_proto_mem *mem,
			    const uint8_t *in, size_t len)
{
	ProtobufCAllocator allocator = { .alloc = esdm_es_ext_proto_alloc,
					 .free = esdm_es_ext_proto_free,
					 .allocator_data = mem };
	EsdmEsExt__Request *msg =
		esdm_es_ext__request__unpack(&allocator, len, in);
	uint32_t length, max;

	if (!msg || msg->version != ESDM_ES_EXT_PROTO_VERSION)
		return NULL;

	switch (msg->request_case) {
	case ESDM_ES_EXT__REQUEST__REQUEST_GET_ENTROPY:
		length = msg->get_entropy->length;
		max = ESDM_ES_EXT_PROTO_MAX_DATA;
		break;
	case ESDM_ES_EXT__REQUEST__REQUEST_STATUS:
		length = msg->status->max_length;
		max = ESDM_ES_EXT_PROTO_STATUS_MAX;
		break;
	case ESDM_ES_EXT__REQUEST__REQUEST_SELFTEST:
	case ESDM_ES_EXT__REQUEST__REQUEST_INFO:
		return msg;
	case ESDM_ES_EXT__REQUEST__REQUEST__NOT_SET:
	case _ESDM_ES_EXT__REQUEST__REQUEST__CASE_IS_INT_SIZE:
	default:
		return NULL;
	}

	return length < 1 || length > max ? NULL : msg;
}

/*
 * Encode a response into @out of @outlen bytes: the message @answer a method
 * of the service returns, or without one the negative errno @error. Its size,
 * 0 if it does not fit or @answer is of no method.
 */
static inline size_t esdm_es_ext_proto_answer_pack(uint8_t *out, size_t outlen,
						   int32_t error,
						   const ProtobufCMessage *answer)
{
	EsdmEsExt__Response msg = ESDM_ES_EXT__RESPONSE__INIT;

	msg.version = ESDM_ES_EXT_PROTO_VERSION;
	if (!answer) {
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_ERROR;
		msg.error = error;
	} else if (answer->descriptor ==
		   &esdm_es_ext__get_entropy_response__descriptor) {
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_GET_ENTROPY;
		msg.get_entropy = (EsdmEsExt__GetEntropyResponse *)answer;
	} else if (answer->descriptor ==
		   &esdm_es_ext__selftest_response__descriptor) {
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_SELFTEST;
		msg.selftest = (EsdmEsExt__SelftestResponse *)answer;
	} else if (answer->descriptor ==
		   &esdm_es_ext__status_response__descriptor) {
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_STATUS;
		msg.status = (EsdmEsExt__StatusResponse *)answer;
	} else if (answer->descriptor ==
		   &esdm_es_ext__info_response__descriptor) {
		msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_INFO;
		msg.info = (EsdmEsExt__InfoResponse *)answer;
	} else {
		return 0;
	}
	if (esdm_es_ext__response__get_packed_size(&msg) > outlen)
		return 0;
	return esdm_es_ext__response__pack(&msg, out);
}

/* Memory esdm_es_ext_proto_answer_parse() takes for a response */
#define ESDM_ES_EXT_PROTO_RSP_MEM                                              \
	ESDM_ES_EXT_PROTO_MEM(EsdmEsExt__Response, EsdmEsExt__InfoResponse,    \
			      ESDM_ES_EXT_PROTO_MSG_MAX)

/*
 * The response of @len bytes at @in, unpacked into @mem, which holds entropy
 * then: *@answer the message of the type @expected a method returns, or NULL
 * with the negative errno of the provider in *@error. The caller checks the
 * values of the message against its request.
 *
 * @return 0, or -EPROTO for what is no valid response to the method
 */
static inline int
esdm_es_ext_proto_answer_parse(struct esdm_es_ext_proto_mem *mem,
			       const uint8_t *in, size_t len,
			       const ProtobufCMessageDescriptor *expected,
			       const ProtobufCMessage **answer, int32_t *error)
{
	ProtobufCAllocator allocator = { .alloc = esdm_es_ext_proto_alloc,
					 .free = esdm_es_ext_proto_free,
					 .allocator_data = mem };
	EsdmEsExt__Response *msg =
		esdm_es_ext__response__unpack(&allocator, len, in);

	*answer = NULL;
	*error = 0;
	if (!msg || msg->version != ESDM_ES_EXT_PROTO_VERSION)
		return -EPROTO;

	switch (msg->response_case) {
	case ESDM_ES_EXT__RESPONSE__RESPONSE_ERROR:
		if (msg->error >= 0 ||
		    msg->error < -ESDM_ES_EXT_PROTO_MAX_ERRNO)
			return -EPROTO;
		*error = msg->error;
		return 0;
	case ESDM_ES_EXT__RESPONSE__RESPONSE_GET_ENTROPY:
		*answer = &msg->get_entropy->base;
		break;
	case ESDM_ES_EXT__RESPONSE__RESPONSE_SELFTEST:
		*answer = &msg->selftest->base;
		break;
	case ESDM_ES_EXT__RESPONSE__RESPONSE_STATUS:
		*answer = &msg->status->base;
		break;
	case ESDM_ES_EXT__RESPONSE__RESPONSE_INFO:
		*answer = &msg->info->base;
		break;
	case ESDM_ES_EXT__RESPONSE__RESPONSE__NOT_SET:
	case _ESDM_ES_EXT__RESPONSE__RESPONSE__CASE_IS_INT_SIZE:
	default:
		return -EPROTO;
	}

	if ((*answer)->descriptor != expected) {
		*answer = NULL;
		return -EPROTO;
	}
	return 0;
}

#endif /* _ESDM_ES_EXT_PROTO_H */
