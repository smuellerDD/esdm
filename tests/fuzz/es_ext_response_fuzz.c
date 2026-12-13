/*
 * Fuzz harness: the external entropy source of the ESDM
 *
 * The counterpart of es_ext_request_fuzz.c on the other side of the same
 * socket. The ESDM connects to the provider of an external entropy source and
 * takes from it what it credits as entropy, the name and the entropy rate the
 * source declares, the verdict of its self test, and a status that becomes
 * part of the ESDM status. It checks whom it connected to - root, or the uid
 * accepted - but that is all it knows: the provider is another process, with
 * a token or a card reader behind it, and the ESDM has to stay up and correct
 * whatever that process answers.
 *
 * Those answers are the input here. The harness is the provider the ESDM
 * connects to, and it answers with whatever the fuzzer produced rather than
 * with the protocol: an input is a script of the calls the ESDM makes on its
 * entropy source - the seeding, the ES monitor, the self test, the status -
 * followed by the messages the impostor answers the requests with, one per
 * request. The entropy source is the one of esdm/esdm_es_extsock.c, compiled
 * from its source with the rest of the ESDM, with no pause between two
 * connection attempts - so that one input can lose its provider and connect
 * to the next one.
 *
 * Beyond crashes the harness holds the entropy source to what the ESDM relies
 * on: no more entropy credited than was asked for, nothing written behind the
 * bytes asked for, and a state that is one JSON object - with the name of the
 * source a valid one and no character that steers the terminal of whoever
 * reads the ESDM status, whatever the provider declared and reported.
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
#include <fcntl.h>
#include <json-c/json.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "esdm_definitions.h"
#include "esdm_es_ext_json.h"
#include "esdm_es_ext_proto.h"
#include "esdm_es_extsock.h"
#include "esdm_es_mgr.h"
#include "esdm_logger.h"
#include "esdm_ppoll.h"
#include "fuzz.h"

#define ES (&esdm_es_extsock)

/* The buffer esdm_json_es_state() gives a state, and the guard behind it */
#define FUZZ_STATE_BUFLEN 4096
#define FUZZ_GUARD 64
#define FUZZ_GUARD_BYTE 0x5a

/* Calls of an input, so one input cannot run for arbitrarily long */
#define FUZZ_MAX_CALLS 16

/*
 * The largest message of the impostor: beyond the largest of the protocol,
 * which the ESDM has to tell from one.
 */
#define FUZZ_RECORD_MAX 2047
/* Bit of the length of a record: the next one follows it unasked */
#define FUZZ_RECORD_MORE 0x8000

#define fuzz_fail(...)                                                         \
	do {                                                                   \
		fprintf(stderr, __VA_ARGS__);                                  \
		abort();                                                       \
	} while (0)

/* The socket the ESDM connects to, and the impostor behind it */
static char fuzz_socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
static int fuzz_listen_fd = -1;
static int fuzz_stop_pipe[2] = { -1, -1 };
static pthread_t fuzz_impostor;

/* The messages the impostor answers with, and how far they are played out */
static const uint8_t *fuzz_stream;
static size_t fuzz_stream_len;
static size_t fuzz_stream_pos;

struct fuzz_input {
	const uint8_t *data;
	size_t len;
	size_t pos;
};

static uint8_t fuzz_u8(struct fuzz_input *in)
{
	return (in->pos < in->len) ? in->data[in->pos++] : 0;
}

static uint32_t fuzz_u16(struct fuzz_input *in)
{
	uint32_t val = fuzz_u8(in);

	return (val << 8) | fuzz_u8(in);
}

/******************************************************************************
 * The impostor on the other end of the socket
 ******************************************************************************/

/*
 * Take the next record off the stream - two bytes of length and that many
 * bytes, one message of the socket. *@more: the next one is sent behind it.
 */
static size_t fuzz_next_record(const uint8_t **rec, bool *more)
{
	size_t len;

	*more = false;
	if (fuzz_stream_len - fuzz_stream_pos < 2)
		return 0;

	len = ((size_t)fuzz_stream[fuzz_stream_pos] << 8) |
	      fuzz_stream[fuzz_stream_pos + 1];
	fuzz_stream_pos += 2;
	*more = len & FUZZ_RECORD_MORE;
	len &= FUZZ_RECORD_MAX;
	if (len > fuzz_stream_len - fuzz_stream_pos)
		len = fuzz_stream_len - fuzz_stream_pos;

	*rec = fuzz_stream + fuzz_stream_pos;
	fuzz_stream_pos += len;

	return len;
}

/* Wait for @fd to be readable: false once the input is done */
static bool fuzz_impostor_wait(int fd)
{
	struct pollfd pfd[2] = {
		{ .fd = fuzz_stop_pipe[0], .events = POLLIN },
		{ .fd = fd, .events = POLLIN },
	};

	for (;;) {
		if (esdm_ppoll_ms(pfd, 2, -1) < 0)
			continue;
		if (pfd[0].revents)
			return false;
		if (pfd[1].revents)
			return true;
	}
}

/*
 * Answer the requests of one connection with the records, whatever is asked:
 * false once the input is done. Nothing left to say, or a record without a
 * byte, hangs up - which the ESDM sees at once, where a provider not
 * answering would cost it the timeout of a request.
 */
static bool fuzz_serve_conn(int fd)
{
	static uint8_t sink[ESDM_ES_EXT_PROTO_REQ_MAX];
	const uint8_t *rec = NULL;
	bool more;
	size_t len;

	for (;;) {
		if (!fuzz_impostor_wait(fd))
			return false;
		if (recv(fd, sink, sizeof(sink), 0) <= 0)
			return true;

		do {
			len = fuzz_next_record(&rec, &more);
			if (!len ||
			    send(fd, rec, len, MSG_NOSIGNAL) != (ssize_t)len)
				return true;
		} while (more);
	}
}

static void *fuzz_serve(void *unused)
{
	bool serving = true;

	(void)unused;

	while (serving && fuzz_impostor_wait(fuzz_listen_fd)) {
		int fd = accept4(fuzz_listen_fd, NULL, NULL, SOCK_CLOEXEC);

		if (fd < 0)
			continue;
		serving = fuzz_serve_conn(fd);
		close(fd);
	}

	return NULL;
}

static void fuzz_impostor_start(const uint8_t *stream, size_t len)
{
	fuzz_stream = stream;
	fuzz_stream_len = len;
	fuzz_stream_pos = 0;

	if (pthread_create(&fuzz_impostor, NULL, fuzz_serve, NULL)) {
		fprintf(stderr, "cannot start the impostor\n");
		exit(1);
	}
}

static void fuzz_impostor_join(void)
{
	char c = 0;

	if (write(fuzz_stop_pipe[1], &c, 1) != 1) {
		fprintf(stderr, "cannot stop the impostor\n");
		exit(1);
	}
	pthread_join(fuzz_impostor, NULL);
	if (read(fuzz_stop_pipe[0], &c, 1) != 1) {
		fprintf(stderr, "cannot rearm the impostor\n");
		exit(1);
	}
}

/******************************************************************************
 * The calls an input can pick from
 ******************************************************************************/

enum fuzz_call {
	fuzz_call_monitor,
	fuzz_call_get,
	fuzz_call_state,
	fuzz_call_selftest,
	fuzz_call_level,
	fuzz_call_restart,
	fuzz_calls
};

/* The state of the source, as esdm_json_es_state() takes it into the status */
static void fuzz_check_state(void)
{
	static char area[FUZZ_STATE_BUFLEN + FUZZ_GUARD];
	struct json_object *obj, *val;
	const char *name;
	size_t len, i;

	memset(area, 0, FUZZ_STATE_BUFLEN);
	memset(area + FUZZ_STATE_BUFLEN, FUZZ_GUARD_BYTE, FUZZ_GUARD);

	ES->state_json(area, FUZZ_STATE_BUFLEN);

	for (i = 0; i < FUZZ_GUARD; i++) {
		if (area[FUZZ_STATE_BUFLEN + i] != FUZZ_GUARD_BYTE)
			fuzz_fail(
				"the state was written behind the buffer of %u bytes\n",
				FUZZ_STATE_BUFLEN);
	}

	len = strnlen(area, FUZZ_STATE_BUFLEN);
	if (len == FUZZ_STATE_BUFLEN)
		fuzz_fail("the state does not end inside its buffer\n");
	/* Nothing: a state that did not fit */
	if (!len)
		return;

	/* The provider is not held to a status without DEL, see the codec */
	if (!esdm_es_ext_utf8_valid(area, len, ESDM_ES_EXT_UTF8_SHOWN))
		fuzz_fail(
			"the state holds a C1 or bidirectional control or no UTF-8\n");
	for (i = 0; i < len; i++) {
		if ((unsigned char)area[i] < 0x20)
			fuzz_fail(
				"the state holds the control character 0x%02x\n",
				(unsigned char)area[i]);
	}

	obj = json_tokener_parse(area);
	if (!json_object_is_type(obj, json_type_object))
		fuzz_fail("the state is no JSON object: %s\n", area);

	/* The name the provider declared, or the one of the entropy source */
	if (!json_object_object_get_ex(obj, "name", &val) ||
	    !json_object_is_type(val, json_type_string))
		fuzz_fail("the state names no source: %s\n", area);
	name = json_object_get_string(val);
	if (!esdm_es_ext_name_valid(name,
				    (size_t)json_object_get_string_len(val)))
		fuzz_fail("the state shows a name no source may declare\n");
	if (strcmp(name, ES->name) && esdm_es_name_taken(name, ES))
		fuzz_fail(
			"the state shows the name %s of another entropy source\n",
			name);

	if (json_object_object_get_ex(obj, "provider", &val) &&
	    !json_object_is_type(val, json_type_object))
		fuzz_fail("the status of the provider is no object: %s\n",
			  area);

	json_object_put(obj);
}

static void fuzz_one_call(struct fuzz_input *in)
{
	switch ((enum fuzz_call)(fuzz_u8(in) % fuzz_calls)) {
	case fuzz_call_monitor:
		/*
		 * The ES monitor: connects to a provider that is not there,
		 * probes one that failed, and asks for the status.
		 */
		ES->monitor_es();
		break;

	case fuzz_call_get: {
		/*
		 * A seeding. Up to a byte more than a seed buffer holds, and
		 * bit counts that are no whole bytes.
		 */
		struct entropy_es eb;
		uint32_t bits = fuzz_u16(in) % (uint32_t)(sizeof(eb.e) * 8 + 9);
		size_t i;

		memset(&eb, 0, sizeof(eb));
		eb.e_bits = UINT32_MAX;
		ES->get_ent(&eb, bits);

		if (eb.e_bits > bits)
			fuzz_fail(
				"%u bits of entropy credited for %u bits asked for\n",
				eb.e_bits, bits);
		for (i = bits >> 3; i < sizeof(eb.e); i++) {
			if (eb.e[i])
				fuzz_fail(
					"data written behind the %u bits asked for\n",
					bits);
		}
		break;
	}

	case fuzz_call_state:
		fuzz_check_state();
		break;

	case fuzz_call_selftest: {
		int ret = ES->selftest();

		if (ret && ret != -EFAULT)
			fuzz_fail("the self test returned %d\n", ret);
		break;
	}

	case fuzz_call_level: {
		uint32_t bits = fuzz_u16(in), level = ES->curr_entropy(bits);

		if (level > bits)
			fuzz_fail("%u bits of entropy in %u bits of data\n",
				  level, bits);
		if (ES->max_entropy() > ESDM_DRNG_SECURITY_STRENGTH_BITS)
			fuzz_fail("%u bits of entropy at most\n",
				  ES->max_entropy());
		/* Configured, connected or not */
		if (!ES->active())
			fuzz_fail("a configured source is not active\n");
		break;
	}

	case fuzz_call_restart:
		/* The ESDM stopped and started, the configuration kept */
		ES->fini();
		ES->init();
		break;

	case fuzz_calls:
	default:
		break;
	}
}

/******************************************************************************
 * Driver
 ******************************************************************************/

/* The socket is this process', so it goes with it */
static void fuzz_cleanup_socket(void)
{
	if (fuzz_socket_path[0])
		unlink(fuzz_socket_path);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	const char *tmp = getenv("TMPDIR");

	(void)argc;
	(void)argv;

	esdm_logger_set_verbosity(getenv("ESDM_FUZZ_VERBOSE") ? LOGGER_DEBUG :
								LOGGER_NONE);

	/* A path of this process, so several of these may run side by side */
	if (snprintf(fuzz_socket_path, sizeof(fuzz_socket_path),
		     "%s/esdm-es-ext-response-fuzz-%u.socket",
		     tmp ? tmp : "/tmp",
		     (unsigned int)getpid()) >= (int)sizeof(fuzz_socket_path)) {
		fprintf(stderr, "the socket path does not fit\n");
		exit(1);
	}

	unlink(fuzz_socket_path);

	fuzz_listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	strcpy(addr.sun_path, fuzz_socket_path);
	if (fuzz_listen_fd < 0 ||
	    bind(fuzz_listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(fuzz_listen_fd, 8) < 0 ||
	    pipe2(fuzz_stop_pipe, O_CLOEXEC) < 0) {
		fprintf(stderr, "cannot listen on %s: %s\n", fuzz_socket_path,
			strerror(errno));
		exit(1);
	}

	/* The socket outlives the process only when it is killed */
	atexit(fuzz_cleanup_socket);

	/*
	 * The impostor runs as the user of the harness, which the ESDM has to
	 * accept as the one of its provider.
	 */
	if (esdm_es_ext_set_peer_uid(getuid())) {
		fprintf(stderr, "cannot accept the uid of the impostor\n");
		exit(1);
	}

	return 0;
}

/*
 * One input is a script of ESDM calls and the messages the impostor answers
 * their requests with: byte 0 the number of script bytes that follow, the
 * script the calls with their arguments, the rest what the impostor sends, as
 * records - two bytes of length and that many bytes, each record the answer
 * to one request. The script comes first and is bounded by a byte, so that a
 * mutation of the tail - which is where the answers are - leaves the calls it
 * is answering alone.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct fuzz_input in;
	unsigned int calls = 0;
	size_t script_len;

	if (!size)
		return 0;

	script_len = data[0];
	if (script_len > size - 1)
		script_len = size - 1;

	in.data = data + 1;
	in.len = script_len;
	in.pos = 0;

	fuzz_impostor_start(data + 1 + script_len, size - 1 - script_len);

	/*
	 * Setting the path forgets the provider of the input before, with
	 * what it declared and what it failed. The ESDM then starts: it
	 * connects, asks INFO, runs the self test and asks for the status.
	 */
	if (esdm_es_ext_set_path(fuzz_socket_path)) {
		fprintf(stderr, "cannot configure the socket\n");
		exit(1);
	}
	ES->init();

	while (in.pos < in.len && calls++ < FUZZ_MAX_CALLS)
		fuzz_one_call(&in);

	ES->fini();

	fuzz_impostor_join();

	return 0;
}

/******************************************************************************
 * Seeds
 ******************************************************************************/

/*
 * The exchanges of a provider keeping to the protocol, so the fuzzer starts
 * from answers that are taken rather than from a connection dropped at its
 * first message, plus the answers a provider is not believed: more entropy
 * than data, a name it may not declare, a status that is none.
 */
#define FUZZ_MAX_SEEDS 20
static struct fuzz_seed fuzz_seeds[FUZZ_MAX_SEEDS];
static uint8_t fuzz_seed_data[FUZZ_MAX_SEEDS][2048];
static size_t fuzz_num_seeds;

static void fuzz_seed_start(const char *name, const uint8_t *script,
			    size_t script_len)
{
	uint8_t *seed = fuzz_seed_data[fuzz_num_seeds];

	if (fuzz_num_seeds >= FUZZ_MAX_SEEDS || script_len > UINT8_MAX)
		return;

	seed[0] = (uint8_t)script_len;
	if (script_len)
		memcpy(seed + 1, script, script_len);

	fuzz_seeds[fuzz_num_seeds].name = name;
	fuzz_seeds[fuzz_num_seeds].data = seed;
	fuzz_seeds[fuzz_num_seeds].len = 1 + script_len;
	fuzz_num_seeds++;
}

/* Append the record @rec to the seed started last, @more: see there */
static void fuzz_seed_record(const uint8_t *rec, size_t len, bool more)
{
	struct fuzz_seed *seed;
	uint8_t *at;

	if (!fuzz_num_seeds)
		return;
	seed = &fuzz_seeds[fuzz_num_seeds - 1];
	if (len > FUZZ_RECORD_MAX ||
	    seed->len + 2 + len > sizeof(fuzz_seed_data[0]))
		return;

	at = fuzz_seed_data[fuzz_num_seeds - 1] + seed->len;
	at[0] = (uint8_t)((len >> 8) | (more ? FUZZ_RECORD_MORE >> 8 : 0));
	at[1] = (uint8_t)len;
	if (len)
		memcpy(at + 2, rec, len);
	seed->len += 2 + len;
}

static void fuzz_seed_msg(const EsdmEsExt__Response *msg, bool more)
{
	static uint8_t packed[FUZZ_RECORD_MAX];

	if (esdm_es_ext__response__get_packed_size(msg) <= sizeof(packed))
		fuzz_seed_record(packed,
				 esdm_es_ext__response__pack(msg, packed),
				 more);
}

/* An errno, the answer to any request */
static void fuzz_seed_errno(int32_t error)
{
	EsdmEsExt__Response msg = ESDM_ES_EXT__RESPONSE__INIT;

	msg.version = ESDM_ES_EXT_PROTO_VERSION;
	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_ERROR;
	msg.error = error;
	fuzz_seed_msg(&msg, false);
}

/* A self test passed */
static void fuzz_seed_selftest(void)
{
	EsdmEsExt__Response msg = ESDM_ES_EXT__RESPONSE__INIT;
	EsdmEsExt__SelftestResponse selftest =
		ESDM_ES_EXT__SELFTEST_RESPONSE__INIT;

	msg.version = ESDM_ES_EXT_PROTO_VERSION;
	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_SELFTEST;
	msg.selftest = &selftest;
	fuzz_seed_msg(&msg, false);
}

static void fuzz_seed_info(const char *name, uint32_t rate, bool more)
{
	EsdmEsExt__Response msg = ESDM_ES_EXT__RESPONSE__INIT;
	EsdmEsExt__InfoResponse info = ESDM_ES_EXT__INFO_RESPONSE__INIT;

	info.entropy_rate = rate;
	info.name.data = (uint8_t *)name;
	info.name.len = strlen(name);
	msg.version = ESDM_ES_EXT_PROTO_VERSION;
	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_INFO;
	msg.info = &info;
	fuzz_seed_msg(&msg, more);
}

static void fuzz_seed_status(const char *status)
{
	EsdmEsExt__Response msg = ESDM_ES_EXT__RESPONSE__INIT;
	EsdmEsExt__StatusResponse stat = ESDM_ES_EXT__STATUS_RESPONSE__INIT;

	stat.json.data = (uint8_t *)status;
	stat.json.len = strlen(status);
	msg.version = ESDM_ES_EXT_PROTO_VERSION;
	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_STATUS;
	msg.status = &stat;
	fuzz_seed_msg(&msg, false);
}

/* @len bytes claimed to hold @bits bits of entropy */
static void fuzz_seed_entropy(size_t len, uint32_t bits)
{
	static uint8_t data[ESDM_ES_EXT_PROTO_MAX_DATA];
	EsdmEsExt__Response msg = ESDM_ES_EXT__RESPONSE__INIT;
	EsdmEsExt__GetEntropyResponse get =
		ESDM_ES_EXT__GET_ENTROPY_RESPONSE__INIT;

	memset(data, 0xa5, sizeof(data));
	get.entropy_bits = bits;
	get.data.data = data;
	get.data.len = len;
	msg.version = ESDM_ES_EXT_PROTO_VERSION;
	msg.response_case = ESDM_ES_EXT__RESPONSE__RESPONSE_GET_ENTROPY;
	msg.get_entropy = &get;
	fuzz_seed_msg(&msg, false);
}

/* The STATUS of libesdm_es_ext, see esdm_es_ext.h */
#define FUZZ_STATUS                                                            \
	"{\"server\":{\"version\":\"1.2.4\",\"plugin_api\":1,"                 \
	"\"name\":\"fuzz\",\"entropy_rate\":256,\"clients\":1,"                \
	"\"client_slots\":8,\"requests\":3,\"selftest\":\"passed\","           \
	"\"uptime_seconds\":0},\"plugin\":{\"token\":\"present\"}}"

/* What the ESDM asks a provider it connected to */
static void fuzz_seed_connection(const char *name, uint32_t rate)
{
	fuzz_seed_info(name, rate, false);
	fuzz_seed_selftest();
	fuzz_seed_status(FUZZ_STATUS);
}

const struct fuzz_seed *fuzz_seed_corpus(size_t *num)
{
	/* A seed of 256 bits: the call, then the bits as two bytes */
	static const uint8_t script_get[] = { fuzz_call_get, 1, 0,
					      fuzz_call_state };
	/* The whole seed buffer, and a byte more than it holds */
	static const uint8_t script_get_buffer[] = {
		fuzz_call_get,
		(uint8_t)((ESDM_DRNG_INIT_SEED_SIZE_BYTES * 8) >> 8),
		(uint8_t)(ESDM_DRNG_INIT_SEED_SIZE_BYTES * 8),
		fuzz_call_get,
		(uint8_t)((ESDM_DRNG_INIT_SEED_SIZE_BYTES * 8 + 8) >> 8),
		(uint8_t)(ESDM_DRNG_INIT_SEED_SIZE_BYTES * 8 + 8),
	};
	static const uint8_t script_monitor[] = { fuzz_call_monitor,
						  fuzz_call_state,
						  fuzz_call_level, 1, 0 };
	static const uint8_t script_selftest[] = {
		fuzz_call_selftest, fuzz_call_get, 1, 0, fuzz_call_state,
		fuzz_call_selftest, fuzz_call_get, 1, 0
	};
	/* A seeding failing, the monitor probing, a seeding again */
	static const uint8_t script_probe[] = {
		fuzz_call_get, 1, 0, fuzz_call_state, fuzz_call_monitor,
		fuzz_call_get, 1, 0
	};
	static const uint8_t script_state[] = { fuzz_call_state };
	static const uint8_t script_restart[] = { fuzz_call_restart,
						  fuzz_call_get, 1, 0 };
	/* The connection lost, made again by the monitor */
	static const uint8_t script_reconnect[] = {
		fuzz_call_get, 1, 0, fuzz_call_monitor,
		fuzz_call_get, 1, 0, fuzz_call_state
	};
	static uint8_t too_long[ESDM_ES_EXT_PROTO_MSG_MAX + 1];

	if (fuzz_num_seeds) {
		*num = fuzz_num_seeds;
		return fuzz_seeds;
	}

	fuzz_seed_start("connect", script_state, sizeof(script_state));
	fuzz_seed_connection("fuzz", 256);

	fuzz_seed_start("get-entropy", script_get, sizeof(script_get));
	fuzz_seed_connection("fuzz", 256);
	fuzz_seed_entropy(32, 256);

	fuzz_seed_start("get-entropy-seed-buffer", script_get_buffer,
			sizeof(script_get_buffer));
	fuzz_seed_connection("fuzz", 256);
	fuzz_seed_entropy(ESDM_DRNG_INIT_SEED_SIZE_BYTES,
			  ESDM_DRNG_INIT_SEED_SIZE_BYTES * 8);

	/* A source declaring no rate is credited with nothing */
	fuzz_seed_start("get-entropy-unrated", script_get, sizeof(script_get));
	fuzz_seed_connection("", ESDM_ES_EXT_PROTO_RATE_NONE);
	fuzz_seed_entropy(32, 256);

	/* One bit more than the data holds: no answer of the protocol */
	fuzz_seed_start("get-entropy-overclaimed", script_get,
			sizeof(script_get));
	fuzz_seed_connection("fuzz", 256);
	fuzz_seed_entropy(32, 257);

	/* Fewer bytes than asked for */
	fuzz_seed_start("get-entropy-short", script_get, sizeof(script_get));
	fuzz_seed_connection("fuzz", 256);
	fuzz_seed_entropy(31, 248);

	fuzz_seed_start("get-entropy-errno-probed", script_probe,
			sizeof(script_probe));
	fuzz_seed_connection("fuzz", 256);
	fuzz_seed_errno(-ENODATA);
	fuzz_seed_entropy(ESDM_DRNG_SECURITY_STRENGTH_BYTES, 0);
	fuzz_seed_status(FUZZ_STATUS);
	fuzz_seed_entropy(32, 256);

	fuzz_seed_start("monitor-status", script_monitor,
			sizeof(script_monitor));
	fuzz_seed_connection("fuzz", 128);
	fuzz_seed_status("{\"server\":null,\"plugin\":null}");

	fuzz_seed_start("selftest-failing", script_selftest,
			sizeof(script_selftest));
	fuzz_seed_connection("fuzz", 256);
	fuzz_seed_errno(-EFAULT);
	fuzz_seed_selftest();
	fuzz_seed_entropy(32, 256);

	/* A provider that answers INFO and STATUS with an errno */
	fuzz_seed_start("info-errno", script_get, sizeof(script_get));
	fuzz_seed_errno(-EOPNOTSUPP);
	fuzz_seed_selftest();
	fuzz_seed_errno(-EOPNOTSUPP);
	fuzz_seed_entropy(32, 256);

	/* An escape sequence for a name, which is not shown */
	fuzz_seed_start("info-name-control", script_state,
			sizeof(script_state));
	fuzz_seed_connection("\x1b[2Jfuzz", 256);

	/* The name of another entropy source, which is not shown either */
	fuzz_seed_start("info-name-taken", script_state, sizeof(script_state));
	fuzz_seed_connection("Auxiliary", 256);

	/* A rate beyond the highest, which is capped */
	fuzz_seed_start("info-rate-beyond", script_get, sizeof(script_get));
	fuzz_seed_connection("Quelle \xc3\xa4", 100000);
	fuzz_seed_entropy(32, 256);

	/* A right-to-left override behind an escape, which json-c takes */
	fuzz_seed_start("status-bidi-override", script_state,
			sizeof(script_state));
	fuzz_seed_info("fuzz", 256, false);
	fuzz_seed_selftest();
	fuzz_seed_status("{\"evil\":\"\\u202e\"}");

	/* An answer nobody asked for, taken for the one to the next request */
	fuzz_seed_start("answer-unasked", script_get, sizeof(script_get));
	fuzz_seed_info("fuzz", 256, true);
	fuzz_seed_info("fuzz", 256, false);
	fuzz_seed_selftest();

	/* A message larger than any answer */
	fuzz_seed_start("answer-too-long", script_state, sizeof(script_state));
	fuzz_seed_record(too_long, sizeof(too_long), false);

	/* A provider hanging up after INFO, another one behind it */
	fuzz_seed_start("reconnect", script_reconnect,
			sizeof(script_reconnect));
	fuzz_seed_info("first", 256, false);
	fuzz_seed_record(NULL, 0, false);
	fuzz_seed_connection("second", 256);
	fuzz_seed_entropy(32, 256);

	fuzz_seed_start("restart", script_restart, sizeof(script_restart));
	fuzz_seed_connection("fuzz", 256);
	fuzz_seed_connection("fuzz", 256);
	fuzz_seed_entropy(32, 256);

	*num = fuzz_num_seeds;

	return fuzz_seeds;
}
