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

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>

#include "esdm_es_ext_client.h"
#include "esdm_ppoll.h"
#include "helper.h"
#include "memset_secure.h"

#define ESDM_ES_EXT_CLIENT_NSEC 1000000000ULL

/* The size of the answer received into @client->msg, or a negative errno */
static ssize_t esdm_es_ext_client_recv(struct esdm_es_ext_client *client,
				       uint64_t deadline)
{
	for (;;) {
		struct pollfd pfd = { .fd = client->fd, .events = POLLIN };
		uint64_t now = esdm_monotonic_wait_ns();
		struct timespec ts;
		ssize_t n;

		if (now >= deadline)
			return -ETIMEDOUT;
		ts.tv_sec = (time_t)((deadline - now) / ESDM_ES_EXT_CLIENT_NSEC);
		ts.tv_nsec = (long)((deadline - now) % ESDM_ES_EXT_CLIENT_NSEC);
		n = ppoll(&pfd, 1, &ts, NULL);
		if (n < 0 && errno != EINTR)
			return -errno;
		if (n <= 0)
			continue;

		/* MSG_TRUNC: the size of a message larger than any answer */
		n = recv(client->fd, client->msg, sizeof(client->msg),
			 MSG_DONTWAIT | MSG_TRUNC);
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			continue;
		if (n < 0)
			return -errno;
		if (!n)
			return -ECONNRESET;
		return (size_t)n > sizeof(client->msg) ? -EPROTO : n;
	}
}

/*
 * A call of @method: send its request, wait for the answer and hand the
 * message of the method to @closure - NULL for an errno of the provider and
 * for no valid answer, see @client->error and @client->ret. The closure may
 * set @client->ret for a message that does not answer its request.
 */
void esdm_es_ext_client_invoke(ProtobufCService *service, unsigned int method,
			       const ProtobufCMessage *input,
			       ProtobufCClosure closure, void *closure_data)
{
	struct esdm_es_ext_client *client =
		(struct esdm_es_ext_client *)service;
	uint8_t req[ESDM_ES_EXT_PROTO_REQ_MAX];
	_Alignas(16) uint8_t buf[ESDM_ES_EXT_PROTO_RSP_MEM];
	struct esdm_es_ext_proto_mem mem = { .buf = buf, .len = sizeof(buf) };
	size_t reqlen = esdm_es_ext_proto_call_pack(req, sizeof(req), input);
	const ProtobufCMessage *answer = NULL;
	ssize_t n;

	client->error = 0;

	/* One request at a time: it fits the socket buffer */
	n = send(client->fd, req, reqlen, MSG_DONTWAIT | MSG_NOSIGNAL);
	if (reqlen && n == (ssize_t)reqlen)
		n = esdm_es_ext_client_recv(
			client, esdm_monotonic_wait_ns() +
					(uint64_t)client->timeout_ms * 1000000);
	else
		n = n < 0 ? -errno : -EIO;

	if (n >= 0)
		n = esdm_es_ext_proto_answer_parse(
			&mem, client->msg, (size_t)n,
			service->descriptor->methods[method].output, &answer,
			&client->error);
	client->ret = (int)n;
	closure(answer, closure_data);

	memset_secure(client->msg, 0, sizeof(client->msg));
	memset_secure(buf, 0, sizeof(buf));
}
