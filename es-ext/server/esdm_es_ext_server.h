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
 * The provider server of libesdm_es_ext, for esdm_es_ext_server.c and the
 * methods of its service EntropySource in esdm_es_ext_*_s.c.
 */

#ifndef _ESDM_ES_EXT_SERVER_H
#define _ESDM_ES_EXT_SERVER_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include "es_ext.pb-c.h"
#include "esdm_es_ext.h"

struct esdm_es_ext_server {
	/* First: a method gets its server as the service */
	EsdmEsExt__EntropySource_Service service;
	/* The negative errno of a method that answers with no message */
	int error;

	const struct esdm_es_ext_plugin *plugin;
	void *ctx;
	bool initialized;

	/* What INFO declares: the name, empty for none, and the rates */
	char name[ESDM_ES_EXT_NAME_MAX + 1];
	uint32_t rate;
	uint32_t plugin_rate;

	/* For STATUS: self test verdict - 1 none yet - and monotonic ns */
	uint64_t requests;
	int selftest;
	uint64_t started;

	int listen_fd;
	int stop_pipe[2];
	int clients[ESDM_ES_EXT_MAX_CLIENTS];
	/* Accepted, monotonic ns */
	uint64_t client_accepted[ESDM_ES_EXT_MAX_CLIENTS];
	/* Of root, or of a process of root before - see accept_one() */
	bool client_root[ESDM_ES_EXT_MAX_CLIENTS];
	pid_t root_pids[ESDM_ES_EXT_MAX_CLIENTS];
	unsigned int root_pids_next;

	uid_t allowed_uids[ESDM_ES_EXT_MAX_CLIENT_UIDS];
	unsigned int allowed_uids_num;

	/*
	 * The socket file created, so that only that one is removed - by its
	 * name in its directory, opened once: what is checked and unlinked
	 * cannot be moved to another directory in between. The bind takes the
	 * path, so that it shows; one bound elsewhere is not removed.
	 */
	int dir_fd;
	char *file;
	dev_t dev;
	ino_t ino;
};

/* The server a method of the service was called on */
static inline struct esdm_es_ext_server *
esdm_es_ext_service_server(EsdmEsExt__EntropySource_Service *service)
{
	return (struct esdm_es_ext_server *)service;
}

/* The entropy rate declared: the one set, else the one of the source */
static inline uint32_t
esdm_es_ext_server_rate(const struct esdm_es_ext_server *server)
{
	return server->rate != ESDM_ES_EXT_PROTO_RATE_NONE ?
		       server->rate :
		       server->plugin_rate;
}

/*
 * The methods of the service EntropySource of es_ext.proto. A method answers
 * with its response message, or with none after setting the error of the
 * server.
 */
void esdm_es_ext_get_entropy(EsdmEsExt__EntropySource_Service *service,
			     const EsdmEsExt__GetEntropyRequest *request,
			     EsdmEsExt__GetEntropyResponse_Closure closure,
			     void *closure_data);
void esdm_es_ext_selftest(EsdmEsExt__EntropySource_Service *service,
			  const EsdmEsExt__SelftestRequest *request,
			  EsdmEsExt__SelftestResponse_Closure closure,
			  void *closure_data);
void esdm_es_ext_status(EsdmEsExt__EntropySource_Service *service,
			const EsdmEsExt__StatusRequest *request,
			EsdmEsExt__StatusResponse_Closure closure,
			void *closure_data);
void esdm_es_ext_info(EsdmEsExt__EntropySource_Service *service,
		      const EsdmEsExt__InfoRequest *request,
		      EsdmEsExt__InfoResponse_Closure closure,
		      void *closure_data);

#endif /* _ESDM_ES_EXT_SERVER_H */
