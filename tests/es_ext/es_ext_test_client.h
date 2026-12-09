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
 * A client of the external entropy source protocol for the tests: the one of
 * the ESDM, esdm_es_ext_client.h, on a connection of its own. Sources of the
 * test: es_ext_client_src.
 */

#ifndef _ES_EXT_TEST_CLIENT_H
#define _ES_EXT_TEST_CLIENT_H

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include "esdm_es_ext_client.h"
#include "esdm_es_ext_json.h"

/* How long an answer may take */
#define ES_EXT_TEST_CLIENT_TIMEOUT_MS 5000

/* The methods es_ext_test_client_ask() calls */
enum es_ext_test_call {
	ES_EXT_TEST_CALL_GET_ENTROPY,
	ES_EXT_TEST_CALL_SELFTEST,
	ES_EXT_TEST_CALL_STATUS,
	ES_EXT_TEST_CALL_INFO,
};

/* The connection, and the answer es_ext_test_client_ask() got last */
struct es_ext_test_client {
	int fd;
	struct esdm_es_ext_client client;
	int32_t status;
	uint32_t bits;
	const uint8_t *data;
	size_t datalen;
	uint8_t buf[ESDM_ES_EXT_PROTO_MAX_RSP_DATA];
	char name[ESDM_ES_EXT_NAME_MAX];
	size_t namelen;
	uint32_t rate;
};

static inline void es_ext_test_client_close(struct es_ext_test_client *c)
{
	if (c->fd >= 0)
		close(c->fd);
	c->fd = -1;
}

/* Connect to the provider on @path: 0, or a negative errno */
static inline int es_ext_test_client_open(struct es_ext_test_client *c,
					  const char *path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	/* For what a test receives itself: the client has its own timeout */
	struct timeval tv = { .tv_sec = 5 };
	int ret = 0;

	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
	c->fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (c->fd < 0 ||
	    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) ||
	    connect(c->fd, (struct sockaddr *)&addr, sizeof(addr))) {
		ret = -errno;
		es_ext_test_client_close(c);
	}

	return ret;
}

/*
 * A request of @call for @length, whatever its values - for what the client
 * does not send: its size, 0 if it does not fit
 */
static inline size_t es_ext_test_client_pack(uint8_t *req, size_t size,
					     enum es_ext_test_call call,
					     uint32_t length)
{
	EsdmEsExt__GetEntropyRequest get =
		ESDM_ES_EXT__GET_ENTROPY_REQUEST__INIT;
	EsdmEsExt__SelftestRequest selftest =
		ESDM_ES_EXT__SELFTEST_REQUEST__INIT;
	EsdmEsExt__StatusRequest status = ESDM_ES_EXT__STATUS_REQUEST__INIT;
	EsdmEsExt__InfoRequest info = ESDM_ES_EXT__INFO_REQUEST__INIT;

	get.length = status.max_length = length;
	return esdm_es_ext_proto_call_pack(
		req, size,
		call == ES_EXT_TEST_CALL_GET_ENTROPY ? &get.base :
		call == ES_EXT_TEST_CALL_SELFTEST	? &selftest.base :
		call == ES_EXT_TEST_CALL_STATUS	? &status.base :
						  &info.base);
}

/*
 * Call @call for @length bytes: the status of the answer, 1 for no valid
 * answer - nothing is taken from it then, nor with an errno for a status
 */
static inline int es_ext_test_client_ask(struct es_ext_test_client *c,
					 enum es_ext_test_call call,
					 uint32_t length)
{
	struct esdm_es_ext_client init = ESDM_ES_EXT_CLIENT_INIT;
	size_t len = 0;
	int ret = -EINVAL;

	c->client = init;
	c->client.fd = c->fd;
	c->client.timeout_ms = ES_EXT_TEST_CLIENT_TIMEOUT_MS;
	c->data = NULL;
	c->datalen = 0;
	c->bits = 0;
	c->namelen = 0;

	switch (call) {
	case ES_EXT_TEST_CALL_GET_ENTROPY:
		/* More than the buffer holds is what no ESDM asks for */
		if (length > sizeof(c->buf))
			break;
		len = length;
		ret = esdm_es_ext_call_get_entropy(&c->client, c->buf, length,
						   &c->bits);
		break;
	case ES_EXT_TEST_CALL_SELFTEST:
		ret = esdm_es_ext_call_selftest(&c->client);
		break;
	case ES_EXT_TEST_CALL_STATUS:
		if (length > sizeof(c->buf))
			break;
		ret = esdm_es_ext_call_status(&c->client, c->buf, length,
					      &len);
		break;
	case ES_EXT_TEST_CALL_INFO:
		ret = esdm_es_ext_call_info(&c->client, c->name, &c->namelen,
					    &c->rate);
		break;
	default:
		break;
	}
	if (ret)
		return 1;

	c->status = c->client.error;
	if (!c->status && len) {
		c->data = c->buf;
		c->datalen = len;
	}
	return c->status;
}

/* INFO: 0 with the name - "" for none - and the rate, -1 for none */
static inline int es_ext_test_client_info(struct es_ext_test_client *c,
					  char *name, size_t size,
					  uint32_t *rate)
{
	if (es_ext_test_client_ask(c, ES_EXT_TEST_CALL_INFO, 0) ||
	    c->namelen >= size)
		return -1;
	*rate = c->rate;
	memcpy(name, c->name, c->namelen);
	name[c->namelen] = '\0';
	return 0;
}

/* STATUS for @length bytes, checked as the ESDM checks it: NULL for none */
static inline struct json_object *
es_ext_test_client_status(struct es_ext_test_client *c, uint32_t length)
{
	if (es_ext_test_client_ask(c, ES_EXT_TEST_CALL_STATUS, length))
		return NULL;
	return esdm_es_ext_json_object((const char *)c->data, c->datalen,
				       ESDM_ES_EXT_PROTO_STATUS_MAX,
				       ESDM_ES_EXT_STATUS_MAX_DEPTH + 1);
}

#endif /* _ES_EXT_TEST_CLIENT_H */
