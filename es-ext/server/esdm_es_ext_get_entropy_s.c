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

#include "esdm_es_ext_proto.h"
#include "esdm_es_ext_server.h"
#include "memset_secure.h"

void esdm_es_ext_get_entropy(EsdmEsExt__EntropySource_Service *service,
			     const EsdmEsExt__GetEntropyRequest *request,
			     EsdmEsExt__GetEntropyResponse_Closure closure,
			     void *closure_data)
{
	struct esdm_es_ext_server *server = esdm_es_ext_service_server(service);
	EsdmEsExt__GetEntropyResponse response =
		ESDM_ES_EXT__GET_ENTROPY_RESPONSE__INIT;
	/* A source writing less than asked hands out zeros, not the stack */
	uint8_t buf[ESDM_ES_EXT_PROTO_MAX_DATA] = { 0 };
	uint32_t entropy_bits = 0;
	int ret;

	ret = server->plugin->get_entropy(server->ctx, buf, request->length,
					  &entropy_bits);

	/*
	 * The claim must not exceed the data: a source that cannot count its
	 * bits is not believed on them either.
	 */
	if (!ret && entropy_bits > request->length * 8)
		ret = -EINVAL;
	server->error = esdm_es_ext_errno(ret);

	response.data.data = buf;
	response.data.len = request->length;
	response.entropy_bits = entropy_bits;
	closure(server->error ? NULL : &response, closure_data);

	memset_secure(buf, 0, sizeof(buf));
}
