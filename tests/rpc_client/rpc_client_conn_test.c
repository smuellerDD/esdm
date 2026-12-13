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
 * Which connection of its pool the RPC client checks out for a thread: the one
 * the thread took last. A thread that found that one taken keeps the one it
 * took instead, so that two threads meet on a connection once. A thread does
 * not take a connection that another thread waits for while a free one is
 * left: it would take its own again right after it returned it, every time,
 * and the waiting thread would not get it. And a thread keeps its connection
 * on whichever CPU it runs: the connection of the CPU of each call is another
 * one after every move of the thread, and with it the worker of the server the
 * thread talks to.
 *
 * The connections are checked out and returned, not used: no server is needed.
 * The pool has two connections, so that the test can take all of them.
 *
 * Runs unprivileged, in the namespaces of tests/test_ipc_ns.c like the other
 * tests of the client.
 */

#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "../test_namespace.h"
#include "esdm_rpc_client.h"

static int test_pin(unsigned int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);

	return sched_setaffinity(0, sizeof(set), &set);
}

/* Check a connection out and return it at once */
static esdm_rpc_client_connection_t *test_take(void)
{
	esdm_rpc_client_connection_t *conn = NULL;

	if (esdm_rpcc_get_unpriv_service(&conn, NULL))
		return NULL;
	esdm_rpcc_put_unpriv_service(conn);

	return conn;
}

static void test_sleep_ms(long ms)
{
	struct timespec ts = { .tv_sec = ms / 1000,
			       .tv_nsec = (ms % 1000) * 1000000 };

	nanosleep(&ts, NULL);
}

/* The connections of the pool by the CPU whose connection each one is */
static esdm_rpc_client_connection_t *test_conn[2];

struct test_second {
	sem_t taken, go;
	unsigned int cpu;
	esdm_rpc_client_connection_t *first, *again;
};

static void *test_second_thread(void *arg)
{
	struct test_second *s = arg;

	/* The CPU of the first thread: its connection is the one tried first */
	if (!test_pin(s->cpu))
		s->first = test_take();
	sem_post(&s->taken);
	sem_wait(&s->go);
	if (s->first)
		s->again = test_take();

	return NULL;
}

/*
 * Two threads whose first call falls on the same CPU start with the same
 * connection. The second one finds it taken and takes another one, which it
 * keeps when the first is free again - it would otherwise meet the first
 * thread there at every call. To be called before the calling thread took a
 * connection: its first one is that of its CPU.
 */
static int test_met(unsigned int cpu)
{
	struct test_second s = { .cpu = cpu };
	esdm_rpc_client_connection_t *mine = NULL;
	pthread_t thread;
	int ret = 0;

	if (test_pin(cpu) || esdm_rpcc_get_unpriv_service(&mine, NULL)) {
		printf("two threads: no connection on CPU %u\n", cpu);
		return 1;
	}

	sem_init(&s.taken, 0, 0);
	sem_init(&s.go, 0, 0);
	if (pthread_create(&thread, NULL, test_second_thread, &s)) {
		printf("two threads: cannot start the second thread\n");
		esdm_rpcc_put_unpriv_service(mine);
		return 1;
	}
	sem_wait(&s.taken);
	esdm_rpcc_put_unpriv_service(mine);
	sem_post(&s.go);
	pthread_join(thread, NULL);
	sem_destroy(&s.taken);
	sem_destroy(&s.go);

	if (!s.first || s.first == mine) {
		printf("two threads: the second thread got %s\n",
		       s.first ? "the connection in use" : "no connection");
		ret = 1;
	}
	if (s.again != s.first) {
		printf("two threads: the second thread left the connection it took for %s\n",
		       s.again == mine ? "that of the first thread" :
					 "another one");
		ret = 1;
	}
	if (test_take() != mine) {
		printf("two threads: the first thread left its connection\n");
		ret = 1;
	}
	if (!ret)
		printf("two threads: each one keeps its connection\n");

	test_conn[cpu % 2] = mine;
	test_conn[1 - cpu % 2] = s.first;

	return ret;
}

struct test_waiter {
	sem_t calling, got, release;
	unsigned int cpu;
	pid_t tid;
	esdm_rpc_client_connection_t *conn;
};

static void *test_waiter_thread(void *arg)
{
	struct test_waiter *w = arg;
	int ret = test_pin(w->cpu);

	w->tid = (pid_t)syscall(SYS_gettid);
	sem_post(&w->calling);
	if (!ret && !esdm_rpcc_get_unpriv_service(&w->conn, NULL)) {
		sem_post(&w->got);
		sem_wait(&w->release);
		esdm_rpcc_put_unpriv_service(w->conn);
	} else {
		sem_post(&w->got);
	}

	return NULL;
}

/*
 * The thread sleeps: here, it waits for its connection. 1 if it does, 0 if
 * not, -1 if its state cannot be read.
 */
static int test_sleeps(pid_t tid)
{
	char path[64], buf[256], *state;
	size_t len;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/self/task/%d/stat", (int)tid);
	f = fopen(path, "r");
	if (!f)
		return -1;
	len = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[len] = '\0';
	state = strrchr(buf, ')');
	if (!state || state[1] != ' ')
		return -1;

	return state[2] == 'S';
}

/*
 * A thread waits for a connection, all being taken. The thread that returns
 * that connection and calls again does not take it while another one is free:
 * it would be faster than the waiting thread every time. To be called after
 * test_met(), which found out which connection is which: the thread is to
 * wait for the connection the calling thread took last, the one that thread
 * tries first.
 *
 * Returns 0 if the waiting thread got its connection first, 1 if not, and -1
 * if no thread could be made to wait for that connection.
 */
static int test_waiter_round(const cpu_set_t *cpus)
{
	esdm_rpc_client_connection_t *one = NULL, *last = NULL, *next = NULL;
	struct timespec until;
	struct test_waiter w;
	unsigned int i, asleep = 0;
	pthread_t thread;
	int ret = 0;

	/* The calling thread takes both, the one it took last being free */
	if (esdm_rpcc_get_unpriv_service(&one, NULL) ||
	    esdm_rpcc_get_unpriv_service(&last, NULL)) {
		printf("waiting thread: cannot take both connections\n");
		esdm_rpcc_put_unpriv_service(one);
		return 1;
	}

	/* A thread whose first call starts with the connection taken last */
	memset(&w, 0, sizeof(w));
	for (w.cpu = 0; w.cpu < CPU_SETSIZE; w.cpu++) {
		if (CPU_ISSET(w.cpu, cpus) && test_conn[w.cpu % 2] == last)
			break;
	}
	if (w.cpu == CPU_SETSIZE) {
		esdm_rpcc_put_unpriv_service(one);
		esdm_rpcc_put_unpriv_service(last);
		return -1;
	}

	sem_init(&w.calling, 0, 0);
	sem_init(&w.got, 0, 0);
	sem_init(&w.release, 0, 0);
	if (pthread_create(&thread, NULL, test_waiter_thread, &w)) {
		printf("waiting thread: cannot start the thread\n");
		esdm_rpcc_put_unpriv_service(one);
		esdm_rpcc_put_unpriv_service(last);
		return 1;
	}
	sem_wait(&w.calling);
	for (i = 0; i < 5000 && asleep < 3; i++) {
		int sleeps = test_sleeps(w.tid);

		/* Without its state, the thread is given the time to wait */
		if (sleeps < 0) {
			test_sleep_ms(500);
			asleep = 3;
			break;
		}
		asleep = sleeps ? asleep + 1 : 0;
		test_sleep_ms(1);
	}
	if (asleep < 3) {
		printf("waiting thread: the thread does not wait for a connection\n");
		ret = 1;
	}

	/* Returned and called again: the waiting thread is not awake yet */
	esdm_rpcc_put_unpriv_service(one);
	esdm_rpcc_put_unpriv_service(last);
	if (esdm_rpcc_get_unpriv_service(&next, NULL)) {
		printf("waiting thread: no connection for the next call\n");
		ret = 1;
	}
	esdm_rpcc_put_unpriv_service(next);

	/*
	 * The waiting thread holds its connection by now, unless the call
	 * above took that one: then it obtains it only here.
	 */
	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += 10;
	if (sem_timedwait(&w.got, &until) || !w.conn) {
		printf("waiting thread: it did not get a connection\n");
		ret = 1;
	} else if (next == w.conn) {
		ret = 1;
	}
	sem_post(&w.release);
	pthread_join(thread, NULL);
	sem_destroy(&w.calling);
	sem_destroy(&w.got);
	sem_destroy(&w.release);

	return ret;
}

/*
 * Several rounds: a waiting thread that is woken fast enough obtains its
 * connection in a round also when nothing leaves it to that thread.
 */
#define TEST_WAITER_ROUNDS 8

static int test_waiter(const cpu_set_t *cpus)
{
	unsigned int i, taken = 0;

	for (i = 0; i < TEST_WAITER_ROUNDS; i++) {
		int ret = test_waiter_round(cpus);

		if (ret < 0) {
			printf("waiting thread: skipped, no CPU whose connection is the one taken last\n");
			return 0;
		}
		taken += (unsigned int)ret;
	}

	printf("waiting thread: the thread that returned its connection took it again in %u of %u rounds\n",
	       taken, TEST_WAITER_ROUNDS);

	return !!taken;
}

/* The calling thread on one CPU after the other */
static int test_moved(const cpu_set_t *cpus)
{
	esdm_rpc_client_connection_t *first = NULL, *conn;
	unsigned int n = 0, other = 0, cpu;

	for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		if (!CPU_ISSET(cpu, cpus) || test_pin(cpu))
			continue;

		conn = test_take();
		if (!conn) {
			printf("moved thread: no connection on CPU %u\n", cpu);
			return 1;
		}
		if (!first)
			first = conn;
		else if (conn != first)
			other++;
		n++;
	}

	printf("moved thread: another connection than the first on %u of %u CPUs\n",
	       other, n);

	return other != 0;
}

int main(void)
{
	cpu_set_t cpus;
	unsigned int cpu;
	int ret;

	ret = test_isolate_namespaces();
	if (ret) {
		printf("Cannot isolate the test namespaces: %s\n",
		       strerror(-ret));
		return 77;
	}

	/* One connection per CPU: with one CPU there is nothing to choose */
	if (sched_getaffinity(0, sizeof(cpus), &cpus) || CPU_COUNT(&cpus) < 2) {
		printf("Fewer than two CPUs to run on\n");
		return 77;
	}
	for (cpu = 0; !CPU_ISSET(cpu, &cpus); cpu++)
		;

	/* Two connections: that of the even and that of the odd CPUs */
	esdm_rpcc_set_max_online_nodes(2);

	if (esdm_rpcc_init_unpriv_service(NULL)) {
		printf("Cannot initialize the RPC client\n");
		return 1;
	}

	ret = test_met(cpu);
	if (!ret)
		ret = test_waiter(&cpus);
	ret |= test_moved(&cpus);

	esdm_rpcc_fini_unpriv_service();

	return ret;
}
