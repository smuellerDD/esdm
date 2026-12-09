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

#include "esdm_es_ext_proto.h"
#include "esdm_es_ext_server.h"

void esdm_es_ext_selftest(EsdmEsExt__EntropySource_Service *service,
			  const EsdmEsExt__SelftestRequest *request,
			  EsdmEsExt__SelftestResponse_Closure closure,
			  void *closure_data)
{
	struct esdm_es_ext_server *server = esdm_es_ext_service_server(service);
	EsdmEsExt__SelftestResponse response =
		ESDM_ES_EXT__SELFTEST_RESPONSE__INIT;

	(void)request;

	/* Without a test the verdict stays none, the answer is a pass */
	if (server->plugin->selftest) {
		server->error = esdm_es_ext_errno(
			server->plugin->selftest(server->ctx));
		server->selftest = server->error;
	}

	closure(server->error ? NULL : &response, closure_data);
}
