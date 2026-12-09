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

#include "esdm_es_ext_server.h"

void esdm_es_ext_info(EsdmEsExt__EntropySource_Service *service,
		      const EsdmEsExt__InfoRequest *request,
		      EsdmEsExt__InfoResponse_Closure closure,
		      void *closure_data)
{
	struct esdm_es_ext_server *server = esdm_es_ext_service_server(service);
	EsdmEsExt__InfoResponse response = ESDM_ES_EXT__INFO_RESPONSE__INIT;

	(void)request;

	response.entropy_rate = esdm_es_ext_server_rate(server);
	response.name.data = (uint8_t *)server->name;
	response.name.len = strlen(server->name);
	closure(&response, closure_data);
}
