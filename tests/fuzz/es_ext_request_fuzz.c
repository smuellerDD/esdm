/*
 * Fuzz harness: the provider server of libesdm_es_ext
 *
 * A provider of an external entropy source serves a Unix domain socket, which
 * is there for the ESDM and can be reached by every process of a user it
 * allows - any local user without --client_uid. What such a client sends is
 * parsed before anything else is known about it, in a process that holds the
 * noise source: a token with its PIN, a smart card.
 *
 * Those bytes are the input here. The harness serves a source of its own with
 * the provider server of es-ext/server/esdm_es_ext_server.c, in a thread as a
 * provider program does, and is the client: an input is a sequence of
 * messages, each sent on one of a few connections - more than the server has
 * slots for, so that taking a slot from another client is part of it.
 *
 * Beyond crashes the harness holds the server to the protocol of
 * esdm_es_ext.h: a message that is no request is not answered and ends the
 * connection, a request is answered with what the ESDM takes as the answer to
 * it, and the answer says what the source did - no data with an errno, no
 * more entropy than the source claimed, a claim beyond the data refused.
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

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "esdm_es_ext.h"
#include "es_ext_fuzz.h"
#include "esdm_es_ext_json.h"
#include "esdm_logger.h"
#include "esdm_ppoll.h"
#include "fuzz.h"

/* Connections of an input: two more than the server has slots for */
#define FUZZ_CONNS (ESDM_ES_EXT_MAX_CLIENTS + 2)

/* Messages of an input, so one input cannot run for arbitrarily long */
#define FUZZ_MAX_MSGS 32

/*
 * How long the server has to answer or to disconnect. It does one or the
 * other at once: a client left waiting is a finding, not a slow machine.
 */
#define FUZZ_ANSWER_MS 10000

/* What the source fills its data with, and what it declares */
#define FUZZ_DATA_BYTE 0xa5
#define FUZZ_NAME "fuzz-source"
#define FUZZ_RATE 200

#define fuzz_fail(...)                                                         \
	do {                                                                   \
		fprintf(stderr, __VA_ARGS__);                                  \
		abort();                                                       \
	} while (0)

/******************************************************************************
 * The source the server serves
 *
 * What it does is picked by the first byte of the input: a source failing,
 * returning what is no errno, or claiming more entropy than it delivers is
 * part of what the server has to turn into an answer of the protocol.
 ******************************************************************************/

enum fuzz_get {
	fuzz_get_full,
	fuzz_get_none,
	fuzz_get_overclaimed,
	fuzz_get_errno,
	fuzz_get_no_errno,
	fuzz_gets
};

enum fuzz_selftest {
	fuzz_selftest_passed,
	fuzz_selftest_errno,
	fuzz_selftest_no_errno,
	fuzz_selftests
};

enum fuzz_status {
	fuzz_status_object,
	fuzz_status_largest,
	fuzz_status_no_object,
	fuzz_status_unterminated,
	fuzz_status_errno,
	fuzz_statuses
};

/* Set before the first message of an input, read by the server serving it */
static atomic_uint fuzz_get, fuzz_selftest, fuzz_status;

static int fuzz_source_get_entropy(void *ctx, uint8_t *buf, size_t buflen,
				   uint32_t *entropy_bits)
{
	(void)ctx;

	memset(buf, FUZZ_DATA_BYTE, buflen);
	switch ((enum fuzz_get)atomic_load(&fuzz_get)) {
	case fuzz_get_full:
		*entropy_bits = (uint32_t)buflen * 8;
		return 0;
	case fuzz_get_none:
		*entropy_bits = 0;
		return 0;
	case fuzz_get_overclaimed:
		*entropy_bits = (uint32_t)buflen * 8 + 1;
		return 0;
	case fuzz_get_errno:
		return -ENODATA;
	case fuzz_get_no_errno:
	case fuzz_gets:
	default:
		return 1;
	}
}

static int fuzz_source_selftest(void *ctx)
{
	(void)ctx;

	switch ((enum fuzz_selftest)atomic_load(&fuzz_selftest)) {
	case fuzz_selftest_passed:
		return 0;
	case fuzz_selftest_errno:
		return -EFAULT;
	case fuzz_selftest_no_errno:
	case fuzz_selftests:
	default:
		return INT32_MIN;
	}
}

static int fuzz_source_status_json(void *ctx, char *buf, size_t buflen)
{
	static const char object[] = "{\"token\":\"present\",\"reads\":7}";
	static const char head[] = "{\"pad\":\"", tail[] = "\"}";

	(void)ctx;

	switch ((enum fuzz_status)atomic_load(&fuzz_status)) {
	case fuzz_status_object:
		snprintf(buf, buflen, "%s", object);
		return 0;
	case fuzz_status_largest:
		/* ESDM_ES_EXT_STATUS_MAX bytes, which leave no room for more */
		if (buflen < ESDM_ES_EXT_STATUS_MAX + 1)
			return -EMSGSIZE;
		memset(buf, 'x', ESDM_ES_EXT_STATUS_MAX);
		memcpy(buf, head, sizeof(head) - 1);
		memcpy(buf + ESDM_ES_EXT_STATUS_MAX - (sizeof(tail) - 1), tail,
		       sizeof(tail));
		return 0;
	case fuzz_status_no_object:
		snprintf(buf, buflen, "[\"an array\", NaN");
		return 0;
	case fuzz_status_unterminated:
		/* All of the buffer without a NUL: no string to read on from */
		memset(buf, '{', buflen);
		return 0;
	case fuzz_status_errno:
	case fuzz_statuses:
	default:
		return -EOPNOTSUPP;
	}
}

static uint32_t fuzz_source_entropy_rate(void *ctx)
{
	(void)ctx;
	return FUZZ_RATE;
}

static const struct esdm_es_ext_plugin fuzz_source = {
	.version = ESDM_ES_EXT_PLUGIN_VERSION,
	.name = FUZZ_NAME,
	.get_entropy = fuzz_source_get_entropy,
	.selftest = fuzz_source_selftest,
	.status_json = fuzz_source_status_json,
	.entropy_rate = fuzz_source_entropy_rate,
};

/******************************************************************************
 * The client
 ******************************************************************************/

static char fuzz_socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static struct esdm_es_ext_server *fuzz_server;
static pthread_t fuzz_server_thread;

static int fuzz_conns[FUZZ_CONNS];
/* Connections made by this input: beyond the slots, one takes another's */
static unsigned int fuzz_connected;

static void fuzz_conn_close(unsigned int i)
{
	if (fuzz_conns[i] >= 0)
		close(fuzz_conns[i]);
	fuzz_conns[i] = -1;
}

static bool fuzz_conn_open(unsigned int i)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd, ret;

	if (fuzz_conns[i] >= 0)
		return true;

	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return false;

	/*
	 * Blocking: a full backlog is waited for, the server takes it. The
	 * timer of the fuzzing engine interrupts the wait, which says nothing
	 * about the server.
	 */
	strcpy(addr.sun_path, fuzz_socket_path);
	do {
		ret = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	} while (ret < 0 && errno == EINTR);
	if (ret < 0) {
		fprintf(stderr, "cannot connect to %s: %s\n", fuzz_socket_path,
			strerror(errno));
		abort();
	}

	fuzz_conns[i] = fd;
	fuzz_connected++;
	return true;
}

/* The answer to a STATUS: what the ESDM shows as the status of the provider */
static void fuzz_check_status(const struct fuzz_es_ext_rsp *rsp)
{
	struct json_object *obj, *server, *plugin;
	unsigned int status = atomic_load(&fuzz_status);

	obj = esdm_es_ext_json_object((const char *)rsp->data, rsp->datalen,
				      ESDM_ES_EXT_PROTO_STATUS_MAX,
				      ESDM_ES_EXT_STATUS_MAX_DEPTH + 1);
	if (!obj)
		fuzz_fail("the status of the server is none the ESDM takes\n");

	if (!json_object_object_get_ex(obj, "server", &server) ||
	    !json_object_is_type(server, json_type_object) ||
	    !json_object_object_get_ex(obj, "plugin", &plugin))
		fuzz_fail(
			"the status of the server lacks \"server\" or \"plugin\"\n");

	/* Only a status of the source that is one is passed on */
	if (plugin && status != fuzz_status_object &&
	    status != fuzz_status_largest)
		fuzz_fail(
			"the status of a source that has none was passed on\n");
	if (plugin && !json_object_is_type(plugin, json_type_object))
		fuzz_fail("the status of the source is no object\n");

	json_object_put(obj);
}

/* The answer @rsp to the request of @type for @length bytes */
static void fuzz_check_answer(uint16_t type, uint32_t length,
			      const struct fuzz_es_ext_rsp *rsp)
{
	unsigned int get = atomic_load(&fuzz_get);
	unsigned int selftest = atomic_load(&fuzz_selftest);
	int32_t expected = 0;
	uint32_t bits = 0;
	size_t i;

	switch (type) {
	case FUZZ_ES_EXT_GET_ENTROPY:
		if (get == fuzz_get_full)
			bits = length * 8;
		else if (get == fuzz_get_overclaimed)
			expected = -EINVAL;
		else if (get == fuzz_get_errno)
			expected = -ENODATA;
		else if (get == fuzz_get_no_errno)
			expected = -EIO;

		if (rsp->status != expected || rsp->entropy_bits != bits)
			fuzz_fail(
				"GET_ENTROPY for %u bytes of source %u answered with status %d and %u bits\n",
				length, get, rsp->status, rsp->entropy_bits);
		for (i = 0; i < rsp->datalen; i++) {
			if (rsp->data[i] != FUZZ_DATA_BYTE)
				fuzz_fail(
					"GET_ENTROPY answered with data the source did not deliver\n");
		}
		break;

	case FUZZ_ES_EXT_SELFTEST:
		if (selftest == fuzz_selftest_errno)
			expected = -EFAULT;
		else if (selftest == fuzz_selftest_no_errno)
			expected = -EIO;
		if (rsp->status != expected)
			fuzz_fail(
				"SELFTEST of source %u answered with status %d\n",
				selftest, rsp->status);
		break;

	case FUZZ_ES_EXT_STATUS:
		/* Only one too large for the bytes asked for is refused */
		if (rsp->status && rsp->status != -EMSGSIZE)
			fuzz_fail("STATUS answered with status %d\n",
				  rsp->status);
		if (!rsp->status)
			fuzz_check_status(rsp);
		break;

	case FUZZ_ES_EXT_INFO:
		if (rsp->status || rsp->rate != FUZZ_RATE ||
		    rsp->namelen != sizeof(FUZZ_NAME) - 1 ||
		    memcmp(rsp->name, FUZZ_NAME, rsp->namelen))
			fuzz_fail(
				"INFO does not declare what the source does: status %d, rate %u, %zu bytes of name\n",
				rsp->status, rsp->rate, rsp->namelen);
		break;

	default:
		fuzz_fail("an answer to a request of the unknown type %u\n",
			  type);
	}
}

/* Send @msg on connection @i and take what the server makes of it */
static void fuzz_send(unsigned int i, const uint8_t *msg, size_t len)
{
	static uint8_t answer[ESDM_ES_EXT_PROTO_MSG_MAX + 1];
	static struct fuzz_es_ext_rsp rsp;
	struct pollfd pfd = { .events = POLLIN };
	uint32_t length = 0;
	uint16_t type = 0;
	bool request;
	ssize_t n;
	int ret;

	if (!fuzz_conn_open(i))
		return;

	/* What the server has to take for a request, as it is told apart */
	request = len && len <= ESDM_ES_EXT_PROTO_REQ_MAX &&
		  !fuzz_es_ext_req_parse(msg, len, &type, &length);

	/* Refused once the server took the slot for another client */
	if (send(fuzz_conns[i], msg, len, MSG_NOSIGNAL) != (ssize_t)len) {
		fuzz_conn_close(i);
		return;
	}

	/* Interrupted by the timer of the fuzzing engine, it is waited again */
	pfd.fd = fuzz_conns[i];
	do {
		ret = esdm_ppoll_ms(&pfd, 1, FUZZ_ANSWER_MS);
	} while (ret < 0 && errno == EINTR);
	if (ret <= 0)
		fuzz_fail(
			"a message of %zu bytes was neither answered nor the connection closed\n",
			len);

	n = recv(fuzz_conns[i], answer, sizeof(answer), MSG_DONTWAIT);
	if (n <= 0) {
		/*
		 * A request is answered - unless the slot went to another
		 * client, which only happens beyond the slots there are.
		 */
		if (request && fuzz_connected <= ESDM_ES_EXT_MAX_CLIENTS)
			fuzz_fail(
				"a request of type %u for %u bytes was not answered\n",
				type, length);
		fuzz_conn_close(i);
		return;
	}

	if (!request)
		fuzz_fail(
			"a message of %zu bytes that is no request was answered\n",
			len);
	memset(&rsp, 0, sizeof(rsp));
	if ((size_t)n > ESDM_ES_EXT_PROTO_MSG_MAX ||
	    fuzz_es_ext_rsp_take(answer, (size_t)n, type, length, &rsp))
		fuzz_fail(
			"the answer of %zd bytes to a request of type %u for %u bytes is none the ESDM takes\n",
			n, type, length);

	fuzz_check_answer(type, length, &rsp);
}

/******************************************************************************
 * Driver
 ******************************************************************************/

static void *fuzz_serve(void *unused)
{
	(void)unused;

	if (esdm_es_ext_server_run(fuzz_server)) {
		fprintf(stderr, "the provider server stopped serving\n");
		abort();
	}
	return NULL;
}

/* The socket is this process', so it goes with it */
static void fuzz_cleanup(void)
{
	esdm_es_ext_server_stop(fuzz_server);
	pthread_join(fuzz_server_thread, NULL);
	esdm_es_ext_server_free(fuzz_server);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	const char *tmp = getenv("TMPDIR");
	unsigned int i;
	int ret;

	(void)argc;
	(void)argv;

	esdm_logger_set_verbosity(getenv("ESDM_FUZZ_VERBOSE") ? LOGGER_DEBUG :
								LOGGER_NONE);

	/* A send to a connection the server closed must not end the process */
	signal(SIGPIPE, SIG_IGN);

	for (i = 0; i < FUZZ_CONNS; i++)
		fuzz_conns[i] = -1;

	/* A path of this process, so several of these may run side by side */
	if (snprintf(fuzz_socket_path, sizeof(fuzz_socket_path),
		     "%s/esdm-es-ext-request-fuzz-%u.socket",
		     tmp ? tmp : "/tmp",
		     (unsigned int)getpid()) >= (int)sizeof(fuzz_socket_path)) {
		fprintf(stderr, "the socket path does not fit\n");
		exit(1);
	}

	ret = esdm_es_ext_server_alloc(&fuzz_source, fuzz_socket_path, 0600,
				       &fuzz_server);
	if (ret) {
		fprintf(stderr, "cannot serve on %s: %s\n", fuzz_socket_path,
			strerror(-ret));
		exit(1);
	}

	if (pthread_create(&fuzz_server_thread, NULL, fuzz_serve, NULL)) {
		fprintf(stderr, "cannot start the provider server\n");
		exit(1);
	}

	/* The socket outlives the process only when it is killed */
	atexit(fuzz_cleanup);

	return 0;
}

/*
 * One input is what the source does and the messages its clients send: byte 0
 * picks the answers of the source to GET_ENTROPY, SELFTEST and its status,
 * then follow records - a byte naming the connection, a length byte and that
 * many bytes, each record one message of the socket.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	unsigned int i, msgs = 0, source;
	size_t pos = 1, len;

	if (!size)
		return 0;

	source = data[0];
	atomic_store(&fuzz_get, source % fuzz_gets);
	source /= fuzz_gets;
	atomic_store(&fuzz_selftest, source % fuzz_selftests);
	source /= fuzz_selftests;
	atomic_store(&fuzz_status, source % fuzz_statuses);
	fuzz_connected = 0;

	while (size - pos >= 2 && msgs++ < FUZZ_MAX_MSGS) {
		i = data[pos] % FUZZ_CONNS;
		len = data[pos + 1];
		pos += 2;
		if (len > size - pos)
			len = size - pos;

		fuzz_send(i, data + pos, len);
		pos += len;
	}

	/*
	 * A connection per input: the server sees them go before it takes the
	 * first one of the next input, and has its slots free for it.
	 */
	for (i = 0; i < FUZZ_CONNS; i++)
		fuzz_conn_close(i);

	return 0;
}

/******************************************************************************
 * Seeds
 ******************************************************************************/

/*
 * Every request of the protocol as the ESDM sends it, against a source that
 * delivers and against ones that do not, the order the ESDM asks in on a new
 * connection, the messages that are no request, and more clients than slots.
 */
#define FUZZ_MAX_SEEDS 16
static struct fuzz_seed fuzz_seeds[FUZZ_MAX_SEEDS];
static uint8_t fuzz_seed_data[FUZZ_MAX_SEEDS][512];
static size_t fuzz_num_seeds;

/* Byte 0 of an input for a source answering as given */
static uint8_t fuzz_source_byte(enum fuzz_get get, enum fuzz_selftest selftest,
				enum fuzz_status status)
{
	unsigned int source = status;

	source = source * fuzz_selftests + selftest;
	source = source * fuzz_gets + get;
	return (uint8_t)source;
}

static void fuzz_seed_start(const char *name, uint8_t source)
{
	if (fuzz_num_seeds >= FUZZ_MAX_SEEDS)
		return;

	fuzz_seed_data[fuzz_num_seeds][0] = source;
	fuzz_seeds[fuzz_num_seeds].name = name;
	fuzz_seeds[fuzz_num_seeds].data = fuzz_seed_data[fuzz_num_seeds];
	fuzz_seeds[fuzz_num_seeds].len = 1;
	fuzz_num_seeds++;
}

/* Append the message @msg on connection @conn to the seed started last */
static void fuzz_seed_msg(uint8_t conn, const uint8_t *msg, size_t len)
{
	struct fuzz_seed *seed;
	uint8_t *at;

	if (!fuzz_num_seeds)
		return;
	seed = &fuzz_seeds[fuzz_num_seeds - 1];
	if (len > UINT8_MAX || seed->len + 2 + len > sizeof(fuzz_seed_data[0]))
		return;

	at = fuzz_seed_data[fuzz_num_seeds - 1] + seed->len;
	at[0] = conn;
	at[1] = (uint8_t)len;
	if (len)
		memcpy(at + 2, msg, len);
	seed->len += 2 + len;
}

static void fuzz_seed_request(uint8_t conn, uint16_t type, uint32_t length)
{
	uint8_t msg[ESDM_ES_EXT_PROTO_REQ_MAX];

	fuzz_seed_msg(conn, msg,
		      fuzz_es_ext_req_pack(msg, sizeof(msg), type,
						 length));
}

const struct fuzz_seed *fuzz_seed_corpus(size_t *num)
{
	uint8_t source = fuzz_source_byte(fuzz_get_full, fuzz_selftest_passed,
					  fuzz_status_object);
	EsdmEsExt__Request req = ESDM_ES_EXT__REQUEST__INIT;
	EsdmEsExt__GetEntropyRequest get =
		ESDM_ES_EXT__GET_ENTROPY_REQUEST__INIT;
	EsdmEsExt__InfoRequest info = ESDM_ES_EXT__INFO_REQUEST__INIT;
	uint8_t msg[64];
	uint8_t conn;

	if (fuzz_num_seeds) {
		*num = fuzz_num_seeds;
		return fuzz_seeds;
	}

	fuzz_seed_start("get-entropy", source);
	fuzz_seed_request(0, FUZZ_ES_EXT_GET_ENTROPY, 32);

	fuzz_seed_start("get-entropy-largest", source);
	fuzz_seed_request(0, FUZZ_ES_EXT_GET_ENTROPY,
			  ESDM_ES_EXT_PROTO_MAX_DATA);

	fuzz_seed_start("selftest", source);
	fuzz_seed_request(0, FUZZ_ES_EXT_SELFTEST, 0);

	fuzz_seed_start("status", source);
	fuzz_seed_request(0, FUZZ_ES_EXT_STATUS,
			  ESDM_ES_EXT_PROTO_STATUS_MAX);

	/* Too few bytes for the status of the server: -EMSGSIZE */
	fuzz_seed_start("status-one-byte", source);
	fuzz_seed_request(0, FUZZ_ES_EXT_STATUS, 1);

	fuzz_seed_start("info", source);
	fuzz_seed_request(0, FUZZ_ES_EXT_INFO, 0);

	/* What the ESDM asks on a new connection, and then for a seed */
	fuzz_seed_start("esdm-connection", source);
	fuzz_seed_request(0, FUZZ_ES_EXT_INFO, 0);
	fuzz_seed_request(0, FUZZ_ES_EXT_SELFTEST, 0);
	fuzz_seed_request(0, FUZZ_ES_EXT_STATUS,
			  ESDM_ES_EXT_PROTO_STATUS_MAX);
	fuzz_seed_request(0, FUZZ_ES_EXT_GET_ENTROPY, 48);

	/* A source claiming more than it delivers, failing its self test */
	fuzz_seed_start("source-overclaiming",
			fuzz_source_byte(fuzz_get_overclaimed,
					 fuzz_selftest_errno,
					 fuzz_status_largest));
	fuzz_seed_request(0, FUZZ_ES_EXT_GET_ENTROPY, 32);
	fuzz_seed_request(0, FUZZ_ES_EXT_SELFTEST, 0);
	fuzz_seed_request(0, FUZZ_ES_EXT_STATUS,
			  ESDM_ES_EXT_PROTO_STATUS_MAX);

	/* One returning what is no errno, its status not terminated */
	fuzz_seed_start("source-no-errno",
			fuzz_source_byte(fuzz_get_no_errno,
					 fuzz_selftest_no_errno,
					 fuzz_status_unterminated));
	fuzz_seed_request(0, FUZZ_ES_EXT_GET_ENTROPY, 32);
	fuzz_seed_request(0, FUZZ_ES_EXT_SELFTEST, 0);
	fuzz_seed_request(0, FUZZ_ES_EXT_STATUS,
			  ESDM_ES_EXT_PROTO_STATUS_MAX);

	fuzz_seed_start("source-failing",
			fuzz_source_byte(fuzz_get_errno, fuzz_selftest_passed,
					 fuzz_status_errno));
	fuzz_seed_request(0, FUZZ_ES_EXT_GET_ENTROPY, 32);
	fuzz_seed_request(0, FUZZ_ES_EXT_STATUS,
			  ESDM_ES_EXT_PROTO_STATUS_MAX);

	/* Another version of the protocol, which ends the connection */
	req.version = ESDM_ES_EXT_PROTO_VERSION + 1;
	req.request_case = ESDM_ES_EXT__REQUEST__REQUEST_INFO;
	req.info = &info;
	fuzz_seed_start("request-other-version", source);
	fuzz_seed_msg(0, msg, esdm_es_ext__request__pack(&req, msg));
	fuzz_seed_request(0, FUZZ_ES_EXT_INFO, 0);

	/* More bytes than a block holds */
	req.version = ESDM_ES_EXT_PROTO_VERSION;
	get.length = ESDM_ES_EXT_PROTO_MAX_DATA + 1;
	req.request_case = ESDM_ES_EXT__REQUEST__REQUEST_GET_ENTROPY;
	req.get_entropy = &get;
	fuzz_seed_start("request-too-many-bytes", source);
	fuzz_seed_msg(0, msg, esdm_es_ext__request__pack(&req, msg));

	/* The version and nothing asked */
	req.request_case = ESDM_ES_EXT__REQUEST__REQUEST__NOT_SET;
	fuzz_seed_start("request-none", source);
	fuzz_seed_msg(0, msg, esdm_es_ext__request__pack(&req, msg));

	/* A message longer than any request, and an empty one */
	memset(msg, 0, sizeof(msg));
	fuzz_seed_start("request-too-long", source);
	fuzz_seed_msg(0, msg, ESDM_ES_EXT_PROTO_REQ_MAX + 1);
	fuzz_seed_msg(1, msg, 0);

	/* More clients than slots: the one connected last makes room */
	fuzz_seed_start("clients-beyond-slots", source);
	for (conn = 0; conn < FUZZ_CONNS; conn++)
		fuzz_seed_request(conn, FUZZ_ES_EXT_INFO, 0);
	for (conn = 0; conn < FUZZ_CONNS; conn++)
		fuzz_seed_request(conn, FUZZ_ES_EXT_SELFTEST, 0);

	*num = fuzz_num_seeds;

	return fuzz_seeds;
}
