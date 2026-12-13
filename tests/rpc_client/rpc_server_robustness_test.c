/*
 * Copyright (C) 2026, Stephan Mueller <smueller@chronox.de>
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
 * The unprivileged RPC interface served from a thread of this process, like
 * in tests/fuzz/rpc_client_fuzz.c: a fork() while requests are in flight
 * leaves the parent's connections intact, a request that reaches a
 * connection while the idle timer closes it is answered, a thread of a client
 * has one connection on whichever CPUs it runs, and the connections are spread
 * evenly over the workers.
 *
 * Runs unprivileged: the namespaces of tests/test_ipc_ns.c give it a /tmp of
 * its own to bind the socket in.
 */

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../test_namespace.h"
#include "conv_be_le.h"
#include "esdm_config.h"
#include "esdm_logger.h"
#include "esdm_rpc_client.h"
#include "esdm_rpc_protocol.h"
#include "esdm_rpc_server.h"
#include "esdm_rpc_service.h"
#include "math_helper.h"
#include "threading_support.h"
#include "unpriv_access.pb-c.h"

/* From esdm.h, whose definitions clash with those of esdm_rpc_client.h */
int esdm_init(void);
void esdm_fini(void);

#define TEST_FORKS 50

static pthread_t test_server;
static bool test_server_started = false;
static atomic_bool test_server_returned = false;

static void test_sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000,
			       .tv_nsec = (ms % 1000) * 1000000 };

	nanosleep(&ts, NULL);
}

/*
 * The worker that served the last request: the server gets the unprivileged
 * service behind an invoke function that notes it.
 */
static atomic_uintptr_t test_served_by;
static ProtobufCService test_service;

static void test_invoke(ProtobufCService *service, unsigned method_index,
			const ProtobufCMessage *input, ProtobufCClosure closure,
			void *closure_data)
{
	ProtobufCService *unpriv = (ProtobufCService *)&unpriv_access_service;

	(void)service;

	atomic_store(&test_served_by, (uintptr_t)pthread_self());
	unpriv->invoke(unpriv, method_index, input, closure, closure_data);
}

static void *test_serve(void *unused)
{
	int ret;

	(void)unused;

	test_service = *(ProtobufCService *)&unpriv_access_service;
	test_service.invoke = test_invoke;

	ret = esdm_rpcs_serve_in_process(ESDM_RPC_UNPRIV_SOCKET, &test_service,
					 false);
	if (ret)
		printf("RPC server did not run: %s\n", strerror(-ret));
	atomic_store(&test_server_returned, true);

	return NULL;
}

static atomic_bool test_fork_done = false;
static atomic_uint test_fork_failures = 0;

static void *test_fork_requester(void *unused)
{
	uint8_t buf[32];

	(void)unused;

	while (!atomic_load(&test_fork_done)) {
		ssize_t ret = esdm_rpcc_get_random_bytes(buf, sizeof(buf));

		if (ret != (ssize_t)sizeof(buf)) {
			printf("fork: request failed with %zd\n", ret);
			atomic_fetch_add(&test_fork_failures, 1);
		}
	}

	return NULL;
}

/* A child inherits the connections - its exit must not end the parent's */
static int test_fork(void)
{
	pthread_t thread;
	unsigned int i;

	if (pthread_create(&thread, NULL, test_fork_requester, NULL)) {
		printf("fork: cannot start the requesting thread\n");
		return 1;
	}

	for (i = 0; i < TEST_FORKS; i++) {
		pid_t pid = fork();

		if (pid == 0)
			_exit(0);
		if (pid > 0)
			waitpid(pid, NULL, 0);
		test_sleep_ms(10);
	}

	atomic_store(&test_fork_done, true);
	pthread_join(thread, NULL);

	printf("fork: %u failed requests during %u forks\n",
	       atomic_load(&test_fork_failures), TEST_FORKS);
	return atomic_load(&test_fork_failures) != 0;
}

/*
 * The idle timer of a worker closes the connections not used for an interval.
 * A request written to such a connection before the server stops reading from
 * it must be answered: closed with the connection, it would be lost, and a
 * client does not repeat every request. The test finds the phase of the timer
 * with a connection it leaves idle, then opens connections that all fall due
 * at one pass of the timer and writes two requests to each of them, one behind
 * the other, around that pass. A write the server refuses is fine - the client
 * connects anew - but a request that was written gets its answer.
 *
 * The server closes nothing unanswered here whatever the timing; how many
 * requests meet the pass, and so whether a server that drops them is caught,
 * is up to the scheduler.
 */
#define TEST_IDLE_CONNS 300
#define TEST_IDLE_ROUNDS 3
#define TEST_IDLE_PIPELINE 2
/* The requests of a round start this long before the pass ... */
#define TEST_IDLE_LEAD 0.001
/* ... and are spread over this time */
#define TEST_IDLE_SPAN 0.005
#define TEST_IDLE_TIMEOUT ((double)ESDM_RPC_IDLE_TIMEOUT_USEC / 1e6)

static double test_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void test_sleep_until(double when)
{
	double now = test_now();

	if (when > now)
		test_sleep_ms((long)((when - now) * 1000));
}

static int test_idle_connect(void)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s",
		 ESDM_RPC_UNPRIV_SOCKET);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(fd);
		return -1;
	}

	return fd;
}

/* What the server sends next: > 0 a message, 0 it closed, < 0 nothing */
static ssize_t test_idle_receive(int fd, int timeout_ms)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	uint8_t buf[256];
	ssize_t ret;

	if (poll(&pfd, 1, timeout_ms) <= 0)
		return -1;
	ret = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);

	/* ECONNRESET: closed with the request unread */
	return ret < 0 ? 0 : ret;
}

/* GetRandomBytesRequest: field 1, a varint, 32 bytes */
static const uint8_t test_req_body[] = { 0x08, 32 };
#define TEST_REQ_SIZE                                                          \
	(sizeof(struct esdm_rpc_proto_cs_header) + sizeof(test_req_body))

/* A request for 32 random bytes as the client writes it to the socket */
static int test_request(uint8_t req[TEST_REQ_SIZE])
{
	const ProtobufCMethodDescriptor *method =
		protobuf_c_service_descriptor_get_method_by_name(
			&unpriv_access__descriptor, "RpcGetRandomBytes");
	struct esdm_rpc_proto_cs_header header;

	if (!method)
		return 1;
	header.method_index = le_bswap32(
		(uint32_t)(method - unpriv_access__descriptor.methods));
	header.message_length = le_bswap32(sizeof(test_req_body));
	header.request_id = le_bswap32(1);
	memcpy(req, &header, sizeof(header));
	memcpy(req + sizeof(header), test_req_body, sizeof(test_req_body));

	return 0;
}

static int test_idle(void)
{
	uint8_t req[TEST_REQ_SIZE];
	static int fds[TEST_IDLE_CONNS];
	static unsigned int sent[TEST_IDLE_CONNS];
	unsigned int answered = 0, refused = 0, dropped = 0, round, n;
	double tick;
	int probe, i;

	if (test_request(req)) {
		printf("idle: no method to call\n");
		return 1;
	}

	/* The timer closes an idle connection at one of its passes */
	probe = test_idle_connect();
	if (probe < 0 ||
	    test_idle_receive(probe, (int)(3000 * TEST_IDLE_TIMEOUT)) != 0) {
		printf("idle: the server does not close an idle connection\n");
		if (probe >= 0)
			close(probe);
		return 1;
	}
	tick = test_now();
	close(probe);

	for (round = 0; round < TEST_IDLE_ROUNDS; round++) {
		double start, step = TEST_IDLE_SPAN / TEST_IDLE_CONNS;

		/*
		 * Opened shortly after a pass, the connections are not idle
		 * for an interval at the next one and fall due at the second.
		 */
		while (tick + 0.02 < test_now())
			tick += TEST_IDLE_TIMEOUT;
		test_sleep_until(tick + 0.02);
		for (i = 0; i < TEST_IDLE_CONNS; i++) {
			fds[i] = test_idle_connect();
			if (fds[i] < 0) {
				printf("idle: cannot connect\n");
				while (i--)
					close(fds[i]);
				return 1;
			}
		}

		/*
		 * A pass closes in the order the connections were accepted
		 * in: write to the last ones first, they stay open longest.
		 */
		start = tick + 2 * TEST_IDLE_TIMEOUT - TEST_IDLE_LEAD;
		test_sleep_until(start - 0.005);
		for (i = TEST_IDLE_CONNS - 1; i >= 0; i--) {
			while (test_now() <
			       start + step * (TEST_IDLE_CONNS - 1 - i))
				;
			for (n = 0; n < TEST_IDLE_PIPELINE; n++) {
				if (send(fds[i], req, sizeof(req),
					 MSG_NOSIGNAL | MSG_DONTWAIT) !=
				    (ssize_t)sizeof(req))
					break;
			}
			sent[i] = n;
		}

		for (i = 0; i < TEST_IDLE_CONNS; i++) {
			refused += TEST_IDLE_PIPELINE - sent[i];
			for (n = 0; n < sent[i]; n++) {
				if (test_idle_receive(fds[i], 5000) > 0)
					answered++;
				else
					dropped++;
			}
			close(fds[i]);
		}
	}

	printf("idle: of %u requests around the idle timer %u were answered, %u refused at the write, %u written and not answered\n",
	       TEST_IDLE_ROUNDS * TEST_IDLE_CONNS * TEST_IDLE_PIPELINE, answered,
	       refused, dropped);

	return dropped != 0;
}

/*
 * The connections the server holds: the descriptors of this process bound to
 * its socket, without the listening one. The ends of the clients have no name.
 */
static int test_server_conns(void)
{
	DIR *dir = opendir("/proc/self/fd");
	struct dirent *entry;
	int conns = -1;

	if (!dir)
		return -1;

	while ((entry = readdir(dir))) {
		struct sockaddr_un addr;
		socklen_t len = sizeof(addr);

		if (entry->d_name[0] < '0' || entry->d_name[0] > '9')
			continue;
		memset(&addr, 0, sizeof(addr));
		if (getsockname(atoi(entry->d_name), (struct sockaddr *)&addr,
				&len) ||
		    addr.sun_family != AF_UNIX)
			continue;
		if (!strcmp(addr.sun_path, ESDM_RPC_UNPRIV_SOCKET))
			conns++;
	}
	closedir(dir);

	return conns;
}

/*
 * A thread of a client has one connection to the server, whichever CPUs it
 * runs on: one worker serves it. With the connection of the CPU of each call,
 * every move of the thread opens another connection and leads to another
 * worker.
 */
#define TEST_ONE_CONN_CPUS 4
static int test_one_conn(void)
{
	unsigned int i, cpu, cpus = 0, failed = 0;
	cpu_set_t all, one;
	uint8_t buf[32];
	int conns;

	if (sched_getaffinity(0, sizeof(all), &all)) {
		printf("one connection: cannot read the CPUs to run on\n");
		return 1;
	}
	if (CPU_COUNT(&all) < 2) {
		printf("one connection: skipped, one CPU to run on\n");
		return 0;
	}

	for (i = 0; test_server_conns() > 0 && i < 1000; i++)
		test_sleep_ms(10);
	if (test_server_conns() != 0) {
		printf("one connection: the server holds connections of the tests before\n");
		return 1;
	}

	for (cpu = 0; cpu < CPU_SETSIZE && cpus < TEST_ONE_CONN_CPUS; cpu++) {
		if (!CPU_ISSET(cpu, &all))
			continue;
		CPU_ZERO(&one);
		CPU_SET(cpu, &one);
		if (sched_setaffinity(0, sizeof(one), &one))
			continue;
		cpus++;
		if (esdm_rpcc_get_random_bytes_full(buf, sizeof(buf)) !=
		    (ssize_t)sizeof(buf))
			failed++;
	}
	conns = test_server_conns();
	sched_setaffinity(0, sizeof(all), &all);

	printf("one connection: %d at the server after requests from %u CPUs, %u failed\n",
	       conns, cpus, failed);

	return failed || conns != 1;
}

/*
 * Which worker accepts a connection is up to the kernel, and it is often the
 * same few. The worker that accepted one hands it to the worker with the
 * fewest connections: connections made one after the other, each holding on,
 * are served by all workers, by each as many of them, give or take one. Each
 * gets its request answered, by the worker it was handed to as well.
 *
 * It starts without a connection: those of the tests before are closed, and
 * the workers all serve since long.
 */
#define TEST_SPREAD_PER_WORKER 4
static int test_spread(void)
{
	size_t workers = min_size(esdm_config_online_nodes(),
				  THREADING_MAX_WORKER_THREADS);
	size_t conns = workers * TEST_SPREAD_PER_WORKER, i, j;
	size_t answered = 0, serving = 0;
	unsigned int cmin = UINT_MAX, cmax = 0, *count;
	uint8_t req[TEST_REQ_SIZE];
	uintptr_t *served;
	int *fds, ret = 1;

	if (test_request(req)) {
		printf("spread: no method to call\n");
		return 1;
	}

	for (i = 0; test_server_conns() > 0 && i < 1000; i++)
		test_sleep_ms(10);
	if (test_server_conns() != 0) {
		printf("spread: the server holds connections of the tests before\n");
		return 1;
	}

	fds = calloc(conns, sizeof(*fds));
	served = calloc(conns, sizeof(*served));
	count = calloc(conns, sizeof(*count));
	if (!fds || !served || !count) {
		printf("spread: out of memory\n");
		conns = 0;
		goto out;
	}

	for (i = 0; i < conns; i++) {
		fds[i] = test_idle_connect();
		if (fds[i] < 0)
			continue;
		if (send(fds[i], req, sizeof(req), MSG_NOSIGNAL) !=
			    (ssize_t)sizeof(req) ||
		    test_idle_receive(fds[i], 5000) <= 0)
			continue;
		served[i] = atomic_load(&test_served_by);
		answered++;
	}

	/* The connections of each worker, counted at its first one */
	for (i = 0; i < conns; i++) {
		if (!served[i])
			continue;
		for (j = 0; served[j] != served[i]; j++)
			;
		count[j]++;
	}
	for (i = 0; i < conns; i++) {
		if (!count[i])
			continue;
		serving++;
		if (count[i] < cmin)
			cmin = count[i];
		if (count[i] > cmax)
			cmax = count[i];
	}

	printf("spread: %zu of %zu connections answered, by %zu of %zu workers with %u to %u connections each\n",
	       answered, conns, serving, workers, serving ? cmin : 0, cmax);
	ret = answered != conns || serving != workers || cmax > cmin + 1;

out:
	for (i = 0; i < conns; i++) {
		if (fds[i] >= 0)
			close(fds[i]);
	}
	free(fds);
	free(served);
	free(count);

	return ret;
}

static int test_start_server(void)
{
	struct stat sb;
	uint8_t buf[32];
	unsigned int i;

	if (esdm_init() || esdm_test_shm_status_init() || thread_init(1)) {
		printf("Cannot initialize the ESDM\n");
		return 1;
	}

	if (pthread_create(&test_server, NULL, test_serve, NULL)) {
		printf("Cannot start the RPC server thread\n");
		return 1;
	}
	test_server_started = true;

	for (i = 0; i < 500; i++) {
		if (atomic_load(&test_server_returned))
			return 1;
		if (!stat(ESDM_RPC_UNPRIV_SOCKET, &sb) && S_ISSOCK(sb.st_mode))
			break;
		test_sleep_ms(10);
	}

	if (esdm_rpcc_init_unpriv_service(NULL)) {
		printf("Cannot initialize the RPC client\n");
		return 1;
	}

	/* Until the ESDM is seeded - the test wants its data */
	if (esdm_rpcc_get_random_bytes_full(buf, sizeof(buf)) !=
	    (ssize_t)sizeof(buf)) {
		printf("The RPC server does not deliver data\n");
		return 1;
	}

	return 0;
}

int main(void)
{
	int ret;

	ret = test_isolate_namespaces();
	if (ret) {
		printf("Cannot isolate the test namespaces: %s\n",
		       strerror(-ret));
		return 77;
	}

	esdm_logger_set_verbosity(getenv("ESDM_TEST_VERBOSE") ? LOGGER_DEBUG :
								LOGGER_NONE);

	if (test_start_server()) {
		ret = 1;
		goto out;
	}

	ret = test_fork();
	ret |= test_idle();
	ret |= test_one_conn();

	esdm_rpcc_fini_unpriv_service();

	ret |= test_spread();

out:
	esdm_rpc_server_signal_exit();
	if (test_server_started)
		pthread_join(test_server, NULL);
	esdm_fini();

	return ret;
}
