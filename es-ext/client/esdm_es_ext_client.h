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
 * The client of the service EntropySource of es_ext.proto, as the ESDM uses
 * it: esdm_es_ext_client.c carries a call over the socket, esdm_es_ext_*_c.c
 * hold one method each.
 */

#ifndef _ESDM_ES_EXT_CLIENT_H
#define _ESDM_ES_EXT_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "esdm_es_ext_proto.h"

/*
 * @service: First: a call gets its client as the service
 * @fd: The connected socket, of the caller
 * @timeout_ms: How long a call waits for its answer
 * @ret: The last call: 0, or a negative errno for no valid answer
 * @error: The last call: the negative errno the provider answered with
 * @msg: The last message received, wiped after the call
 */
struct esdm_es_ext_client {
	ProtobufCService service;
	int fd;
	unsigned int timeout_ms;
	int ret;
	int32_t error;
	uint8_t msg[ESDM_ES_EXT_PROTO_MSG_MAX];
};

void esdm_es_ext_client_invoke(ProtobufCService *service, unsigned int method,
			       const ProtobufCMessage *input,
			       ProtobufCClosure closure, void *closure_data);

#define ESDM_ES_EXT_CLIENT_INIT                                                \
	{                                                                      \
		.service = { .descriptor =                                     \
				     &esdm_es_ext__entropy_source__descriptor, \
			     .invoke = esdm_es_ext_client_invoke },            \
		.fd = -1,                                                      \
	}

/*
 * The methods. @return 0 for an answer - the message asked for, its values
 * taken, or with @client->error set the errno of the provider and nothing
 * taken - or a negative errno for no valid answer: the connection is to be
 * closed then, as a late answer would be taken for the next one.
 */

/* @length bytes into @data and their entropy */
int esdm_es_ext_call_get_entropy(struct esdm_es_ext_client *client,
				 uint8_t *data, uint32_t length,
				 uint32_t *entropy_bits);

int esdm_es_ext_call_selftest(struct esdm_es_ext_client *client);

/* A status of 1 to @max_length bytes into @json, *@len its size */
int esdm_es_ext_call_status(struct esdm_es_ext_client *client, uint8_t *json,
			    uint32_t max_length, size_t *len);

/* What the provider declares: @name is not NUL terminated, *@namelen its size */
int esdm_es_ext_call_info(struct esdm_es_ext_client *client,
			  char name[ESDM_ES_EXT_NAME_MAX], size_t *namelen,
			  uint32_t *entropy_rate);

#endif /* _ESDM_ES_EXT_CLIENT_H */
