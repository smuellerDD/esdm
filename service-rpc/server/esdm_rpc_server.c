/*
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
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
#include <bits/time.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <protobuf-c/protobuf-c.h>
#include <semaphore.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/queue.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <string.h>
#include <unistd.h>

#include <stdatomic.h>
#include "buffer.h"
#include "build_bug_on.h"
#include "conv_be_le.h"
#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_config_internal.h"
#include "esdm_egd_server.h"
#include "esdm_shm_status.h"
#include "esdm_rpc_protocol.h"
#include "esdm_rpc_protocol_helper.h"
#include "esdm_rpc_server.h"
#include "esdm_rpc_service.h"
#include "helper.h"
#include "linux_support.h"
#include "math_helper.h"
#include "esdm_logger.h"
#include "memset_secure.h"
#include "mutex_w.h"
#include "unpriv_access.pb-c.h"
#include "privileges.h"
#include "ret_checkers.h"
#include "queue.h"
#include "systemd_support.h"
#include "threading_support.h"
#include "esdm_ppoll.h"

/*
 * The engine of the esdm-server (start, privilege drop, interfaces, end) and
 * the transport of the RPC interface. A build without the meson option
 * esdm-server-rpc leaves out the transport: everything within ESDM_SERVER_RPC.
 */
#ifdef ESDM_SERVER_RPC

#ifndef TAILQ_FOREACH_SAFE
#define TAILQ_FOREACH_SAFE(var, head, field, tvar)                             \
	for ((var) = TAILQ_FIRST((head));                                      \
	     (var) && ((tvar) = TAILQ_NEXT((var), field), 1); (var) = (tvar))
#endif

struct esdm_rpc_thread;

struct esdm_rpcs {
	ProtobufCService *service;
	int server_listening_fd;
	bool privileged;
	/* The workers of the interface, see esdm_rpcs_handoff() */
	struct esdm_rpc_thread *threads;
	size_t num_threads;
};

struct esdm_rpcs_connection {
	struct esdm_rpcs *proto;
	int child_fd;
	uint32_t method_index;
	uint32_t request_id;
	struct timespec last_used;

	/*
	 * A reply was lost and the client is out of step: the event loop closes
	 * it, deregistering it from epoll explicitly - a close() alone does not
	 * if a fork() of the embedding process holds a copy.
	 */
	bool broken;

	/* list handling for cleanup */
	TAILQ_ENTRY(esdm_rpcs_connection) tailq;
};
TAILQ_HEAD(esdm_rpcs_connection_list, esdm_rpcs_connection);

struct esdm_rpc_thread {
	struct esdm_rpcs *proto;
	uint32_t id;
	int eventfd;

	/*
	 * Connections the other workers of the interface handed to this one,
	 * see esdm_rpcs_handoff(): queued under handoff_lock while the worker
	 * is serving, and signalled by handoff_fd. load counts the connections
	 * of the worker, those it serves and those queued for it; it rises
	 * under handoff_lock only, which keeps it within
	 * ESDM_RPCS_MAX_CONN_PER_WORKER.
	 */
	int handoff_fd;
	mutex_w_t handoff_lock;
	struct esdm_rpcs_connection_list handoff;
	atomic_bool serving;
	atomic_size_t load;
};

/*
 * Per-worker-thread scratch buffer holding the single in-flight request and
 * its response. A worker processes its connections one at a time in its event
 * loop, and the buffer is filled by the read, parsed in place, the response
 * packed back into it, written out and zeroized - all within one synchronous
 * request handling. It never carries state across epoll events, so one buffer
 * per worker thread suffices instead of one per connection. This bounds the
 * server's request-buffer memory by the (small, fixed) number of worker
 * threads rather than by the number of open connections. It is cast to the
 * protocol header structs, hence the 64-bit alignment.
 */
static __thread uint8_t esdm_rpcs_reqbuf[ESDM_RPC_MAX_MSG_SIZE]
	__attribute__((aligned(sizeof(uint64_t))));

struct esdm_rpcs_write_buf {
	ProtobufCBuffer base;
	struct esdm_rpcs_connection *rpc_conn;
};

#endif /* ESDM_SERVER_RPC */

enum esdm_rpcs_init_state {
	esdm_rpcs_state_uninitialized,
	esdm_rpcs_state_priv_init_complete,
	esdm_rpcs_state_unpriv_init,
	esdm_rpcs_state_unpriv_failed,
	esdm_rpcs_state_perm_dropped,
};

static atomic_int esdm_rpc_init_state =
	esdm_rpcs_state_uninitialized;
#ifdef ESDM_SERVER_RPC
/* Why the unprivileged interface failed - see esdm_rpcs_state_unpriv_failed */
static atomic_int esdm_rpcs_unpriv_init_ret = 0;
/*
 * esdm_rpcs_unpriv_init() has not returned yet. esdm_rpc_server_fini() waits
 * for it before joining the pool: the join flags the worker slots that thread
 * may still wait for in thread_start().
 */
static atomic_bool esdm_rpcs_unpriv_running = false;
#endif /* ESDM_SERVER_RPC */
static DECLARE_WAIT_QUEUE(esdm_rpc_thread_init_wait);

static atomic_int server_exit = 0;

/* Connections one worker has at most, served or handed to it */
#define ESDM_RPCS_MAX_CONN_PER_WORKER 1024

/*
 * Remove a potentially left-over old Unix Domain socket.
 *
 * It is looked up relative to a descriptor of its directory, so the path
 * leading there cannot change under it, and removed only if it is a socket,
 * nobody listens on it, and it still is the same file after the connect.
 */
void esdm_server_remove_stale_socket(const char *path, int socktype)
{
	struct sockaddr_un addr;
	struct stat before, after;
	char dir[sizeof(addr.sun_path)];
	const char *name;
	size_t dirlen;
	int errsv, fd, dirfd;

	if (strlen(path) >= sizeof(addr.sun_path))
		return;

	name = strrchr(path, '/');
	if (name) {
		dirlen = (size_t)(name - path);
		name++;
		/* A socket in the root directory: "/name" */
		if (!dirlen)
			dirlen = 1;
		memcpy(dir, path, dirlen);
		dir[dirlen] = '\0';
	} else {
		name = path;
		dir[0] = '.';
		dir[1] = '\0';
	}
	if (!*name)
		return;

	dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirfd < 0)
		return;

	/* No symbolic link is followed: only a socket itself is removed */
	if (fstatat(dirfd, name, &before, AT_SYMLINK_NOFOLLOW) < 0 ||
	    !S_ISSOCK(before.st_mode))
		goto out;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

	fd = socket(PF_UNIX, socktype, 0);
	if (fd < 0)
		goto out;
	set_fd_nonblocking(fd);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
		/* Somebody is listening - the socket is live, keep it. */
		close(fd);
		goto out;
	}
	errsv = errno;
	close(fd);

	/*
	 * Only ECONNREFUSED proves that nothing is listening. Any other error
	 * leaves the question open - notably EAGAIN, which a listening socket
	 * returns once its backlog is full. That is what a systemd managed
	 * socket looks like while it queues clients for a pending activation,
	 * and removing it would break every future activation.
	 */
	if (errsv != ECONNREFUSED)
		goto out;

	/* Still the file that refused the connection? */
	if (fstatat(dirfd, name, &after, AT_SYMLINK_NOFOLLOW) < 0 ||
	    !S_ISSOCK(after.st_mode) || before.st_ino != after.st_ino ||
	    before.st_dev != after.st_dev)
		goto out;

	unlinkat(dirfd, name, 0);

out:
	close(dirfd);
}

#ifdef ESDM_SERVER_RPC

/* Write data into an RPC connection. */
static int esdm_rpcs_write_data(struct esdm_rpcs_connection *rpc_conn,
				const uint8_t *data, size_t len)
{
	const int TIMEOUT_MS = 5;
	unsigned int retries = 0;
	ssize_t ret;

	if (rpc_conn->child_fd < 0 || rpc_conn->broken)
		return -EINVAL;

	do {
		int err;

		retries++;
		ret = write(rpc_conn->child_fd, data, len);
		if (ret >= 0)
			break;

		err = errno;
		/* we use non-blocking sockets */
		if (err == EAGAIN) {
			/* Wait a short moment for writeability, but not forever */
			struct pollfd pfd = { .fd = rpc_conn->child_fd,
					      .events = POLLOUT };
			int poll_ret = esdm_ppoll_ms(&pfd, 1, TIMEOUT_MS);

			if ((poll_ret > 0 && pfd.revents & POLLOUT) ||
			    (poll_ret < 0 && errno == EINTR))
				continue;

			/* Report why: the EAGAIN of the write does not say */
			if (poll_ret > 0)
				err = EPIPE;
			else
				err = poll_ret ? errno : ETIMEDOUT;
		}

		esdm_logger(
			LOGGER_VERBOSE, LOGGER_C_RPC,
			"Writing of data to file descriptor %d failed: %s\n",
			rpc_conn->child_fd, strerror(err));

		return -err;
	} while (retries <= ESDM_MAX_RX_TX_RETRIES);

	/* Writeable again and again, but never with room for the message */
	if (ret < 0) {
		esdm_logger(LOGGER_VERBOSE, LOGGER_C_RPC,
			    "Writing of data to file descriptor %d timed out\n",
			    rpc_conn->child_fd);
		return -ETIMEDOUT;
	}

	/*
	 * SOCK_SEQPACKET guarantees atomic messages - a short write is a
	 * protocol violation, not a partial transfer to be retried.
	 */
	if (ret != (ssize_t)len) {
		esdm_logger(
			LOGGER_ERR, LOGGER_C_RPC,
			"Partial write on SEQPACKET socket: %zd of %zu bytes on fd %d\n",
			ret, len, rpc_conn->child_fd);
		return -EIO;
	}

	esdm_logger(LOGGER_DEBUG2, LOGGER_C_ANY, "%zu bytes written\n", len);

	return 0;
}

/*
 * Implementation of packing data and sending it out. Properties:
 *
 * - one call to write data out to the file descriptor
 *
 * - one more copy of entire data required to linearize all data
 */
static int esdm_rpcs_pack_internal(const ProtobufCMessage *message,
				   struct esdm_rpcs_connection *rpc_conn)
{
#define ESDM_RPCS_BUF_WRITE_HEADER_SZ (sizeof(struct esdm_rpc_proto_sc_header))

	uint8_t *const payload_buf =
		esdm_rpcs_reqbuf + ESDM_RPCS_BUF_WRITE_HEADER_SZ;
	const size_t payload_max =
		sizeof(esdm_rpcs_reqbuf) - ESDM_RPCS_BUF_WRITE_HEADER_SZ;
	size_t message_length;
	int ret;
	struct esdm_rpc_proto_sc_header *sc_header;

	if (esdm_rpc_is_fast_bytes_response(message->descriptor)) {
		/*
		 * Fast path for the get_random_bytes{,_full,_pr} responses:
		 * encode the (ret, randval) message straight into the buffer,
		 * bypassing the generic descriptor walk and the per-chunk
		 * append callbacks of protobuf_c_message_pack_to_buffer().
		 * This is the encode counterpart of the client's zero-copy
		 * decode fast path. The encoder bounds its writes to
		 * payload_max, so the resulting message_length can never
		 * exceed ESDM_RPC_MAX_INTERNAL_MSG_SIZE.
		 */
		const RandValResponse *resp =
			(const RandValResponse *)message;

		ret = esdm_rpc_encode_bytes_response(payload_buf, payload_max,
						     resp->ret,
						     resp->randval.data,
						     resp->randval.len,
						     &message_length);
		if (ret) {
			esdm_logger(
				LOGGER_ERR, LOGGER_C_RPC,
				"Message too large for connection buffer\n");
			return ret;
		}
	} else {
		struct esdm_rpc_write_data_buf tmp = {
			.dst_len = payload_max,
			.dst_written = 0,
		};

		tmp.base.append = esdm_rpc_append_data;

		message_length = protobuf_c_message_get_packed_size(message);
		if (message_length > ESDM_RPC_MAX_INTERNAL_MSG_SIZE) {
			esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
				    "Unexpected message length: %zu > %zu\n",
				    message_length,
				    ESDM_RPC_MAX_INTERNAL_MSG_SIZE);
			return -EFAULT;
		}

		if (message_length > payload_max) {
			esdm_logger(
				LOGGER_ERR, LOGGER_C_RPC,
				"Message too large for connection buffer: %zu > %zu\n",
				message_length + ESDM_RPCS_BUF_WRITE_HEADER_SZ,
				sizeof(esdm_rpcs_reqbuf));
			return -EOVERFLOW;
		}

		tmp.dst_buf = payload_buf;

		if (protobuf_c_message_pack_to_buffer(message, &tmp.base) !=
		    message_length) {
			esdm_logger(LOGGER_VERBOSE, LOGGER_C_RPC,
				    "Short write of data to file descriptor\n");
			ret = -EFAULT;
			goto out;
		}
	}

	sc_header = (struct esdm_rpc_proto_sc_header *)esdm_rpcs_reqbuf;
	sc_header->status_code = le_bswap32(PROTOBUF_C_RPC_STATUS_CODE_SUCCESS);
	sc_header->method_index = le_bswap32(rpc_conn->method_index);
	sc_header->message_length = le_bswap32(message_length);
	sc_header->request_id = le_bswap32(rpc_conn->request_id);

	esdm_logger(
		LOGGER_DEBUG, LOGGER_C_RPC,
		"Server sending: server status %u, message length %u, message index %u, request ID %u\n",
		sc_header->status_code, sc_header->message_length,
		sc_header->method_index, sc_header->request_id);

	/* this message is also printed when the client closed early, don't spam logs */
	ret = esdm_rpcs_write_data(rpc_conn, esdm_rpcs_reqbuf,
				   ESDM_RPCS_BUF_WRITE_HEADER_SZ +
					   message_length);
	if (ret != 0) {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC,
			    "Submission of message data failed with error %d\n",
			    ret);
		ret = -EFAULT;
		goto out;
	}

out:
	/*
	 * Zeroization only here is not sufficient.
	 * Make sure to enable zeroize on alloc and free in your Linux kernel
	 * and clear data from ESDM in your application or patch
	 * ESDM to include a cryptographic tunnel to your application.
	 */
	memset_secure(esdm_rpcs_reqbuf, 0,
		      ESDM_RPCS_BUF_WRITE_HEADER_SZ + message_length);

	return ret;
}

/* Pack the message into a ProtobufC structure and write it to the receiver. */
static int esdm_rpcs_pack(const ProtobufCMessage *message,
			  struct esdm_rpcs_connection *rpc_conn)
{
	struct esdm_rpc_proto_sc_header sc_header;

	if (!protobuf_c_message_check(message)) {
		sc_header.status_code =
			le_bswap32(PROTOBUF_C_RPC_STATUS_CODE_SERVICE_FAILED);
		sc_header.method_index = le_bswap32(rpc_conn->method_index);
		sc_header.message_length = 0;
		sc_header.request_id = le_bswap32(rpc_conn->request_id);
		return esdm_rpcs_write_data(rpc_conn, (uint8_t *)&sc_header,
					    sizeof(sc_header));
	}

	return esdm_rpcs_pack_internal(message, rpc_conn);
}

/* Is the calling RPC client a privileged user? */
bool esdm_rpc_client_is_privileged(void *closure_data)
{
	struct esdm_rpcs_connection *rpc_conn = closure_data;
	struct ucred cred;
	socklen_t len = sizeof(cred);

	if (getsockopt(rpc_conn->child_fd, SOL_SOCKET, SO_PEERCRED, &cred,
		       &len) < 0)
		return false;

	if (cred.uid == 0) {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
			    "Remote client is privileged\n");
		return true;
	}

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
		    "Remote client is not privileged\n");
	return false;
}

static void esdm_rpcs_response_closure(const ProtobufCMessage *message,
				       void *closure_data)
{
	struct esdm_rpcs_connection *rpc_conn = closure_data;
	int ret;

	ret = esdm_rpcs_pack(message, rpc_conn);

	if (ret) {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
			    "Failed to serialize response: %d\n", ret);
		/*
		 * Whatever kept the reply from the client, it waits for one
		 * that never comes and would take the next reply for it.
		 */
		rpc_conn->broken = true;
	}

	return;
}

/* Unpack the received data and invoke the intended ProtobufC handler. */
static int esdm_rpcs_unpack(struct esdm_rpcs_connection *rpc_conn,
			    struct esdm_rpc_proto_cs *received_data)
{
	const ProtobufCMessageDescriptor *desc;
	struct esdm_rpcs *proto = rpc_conn->proto;
	ProtobufCService *service = proto->service;
	ProtobufCMessage *message = NULL;
	struct esdm_rpc_proto_cs_header *header = &received_data->header;
	uint32_t method_index = header->method_index;
	int ret = 0;

	/*
	 * Unpack the request into a thread-local scratch buffer via a bump
	 * allocator rather than malloc()/free() on every call. Each worker
	 * thread processes one request at a time, so a single reused buffer
	 * is safe. The consumed range is zeroized at the end to avoid leaving
	 * a copy of the request payload (e.g. write_data entropy) in memory.
	 */
	static __thread uint8_t unpack_buf[ESDM_RPC_MAX_UNPACK_SIZE];
	struct buffer tlh = {
		.len = sizeof(unpack_buf),
		.consumed = 0,
		.buf = unpack_buf,
	};
	ProtobufCAllocator allocator = {
		.alloc = esdm_rpc_alloc,
		.free = esdm_rpc_free,
		.allocator_data = &tlh,
	};

	CKINT(esdm_rpc_proto_get_descriptor(service, received_data, &desc));
	message = protobuf_c_message_unpack(desc, &allocator,
					    header->message_length,
					    received_data->data);

	CKNULL(message, -ENOMEM);

	rpc_conn->method_index = method_index;
	rpc_conn->request_id = header->request_id;

	/* Invoke the RPC call */
	service->invoke(service, method_index, message,
			esdm_rpcs_response_closure, rpc_conn);

out:
	if (message)
		protobuf_c_message_free_unpacked(message, &allocator);
	if (tlh.consumed)
		memset_secure(unpack_buf, 0, tlh.consumed);

	/* The reply was lost, see esdm_rpcs_response_closure() */
	if (rpc_conn->broken)
		ret = -EPIPE;

	return ret;
}

/*
 * Handle one request that was received in full into the per-worker request
 * buffer: validate its header, then unpack and dispatch it.
 */
static int esdm_rpcs_process(struct esdm_rpcs_connection *rpc_conn,
			     ssize_t received)
{
	int ret = 0;

	/* We insist on having at least a header received. */
	if (received < (ssize_t)sizeof(struct esdm_rpc_proto_cs_header)) {
		ret = -EINVAL;
		goto out;
	}

	/* Header is received, analyze it. */
	struct esdm_rpc_proto_cs_header *header =
		(struct esdm_rpc_proto_cs_header *)esdm_rpcs_reqbuf;

	/* Convert incoming data to LE */
	header->message_length = le_bswap32(header->message_length);
	header->method_index = le_bswap32(header->method_index);
	header->request_id = le_bswap32(header->request_id);

	esdm_logger(
		LOGGER_DEBUG, LOGGER_C_RPC,
		"Server received: message length %u, message index %u, request ID %u\n",
		header->message_length, header->method_index,
		header->request_id);

	/*
	 * Fail, if the buffer length the client specified
	 * contains too much buffer data. As the client also
	 * checks this, it is a clear failure.
	 */
	if (header->message_length > ESDM_RPC_MAX_INTERNAL_MSG_SIZE) {
		ret = -EINVAL;
		goto out;
	}

	/* Is data received to small? */
	if (received < (ssize_t)(sizeof(struct esdm_rpc_proto_cs_header) +
				 header->message_length)) {
		ret = -EINVAL;
		goto out;
	}

	/*
	 * We now have a filled buffer that has a header and received
	 * as much data as the header defined. We also start the
	 * processing of data and the subsequent submission of the answer here.
	 */
	CKINT(esdm_rpcs_unpack(rpc_conn,
			       (struct esdm_rpc_proto_cs *)esdm_rpcs_reqbuf));

out:
	if (received > 0) {
		memset_secure(esdm_rpcs_reqbuf, 0, (size_t)received);
	}
	return ret;
}

/* Read data from the RPC connection into a local buffer. */
static int esdm_rpcs_read(struct esdm_rpcs_connection *rpc_conn)
{
	ssize_t received;

	if (rpc_conn->child_fd < 0)
		return -EINVAL;

	/*
	 * The client uses SOCK_SEQPACKET which ensures that always the full
	 * message is submitted in one send operation.
	 */
	received = read(rpc_conn->child_fd, esdm_rpcs_reqbuf,
			sizeof(esdm_rpcs_reqbuf));
	if (received < 0)
		return -errno;

	clock_gettime(ESDM_CLOCK_COARSE, &rpc_conn->last_used);

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY, "Read %zd bytes\n", received);

	return esdm_rpcs_process(rpc_conn, received);
}

#ifdef ESDM_FUZZING
/* Documented with its declaration in esdm_rpc_server.h */
int esdm_rpcs_fuzz_request(ProtobufCService *service, bool privileged,
			   const uint8_t *data, size_t len, int out_fd)
{
	struct esdm_rpcs proto;
	struct esdm_rpcs_connection rpc_conn;

	if (!service || (len && !data))
		return -EINVAL;

	/* A read cannot deliver more than the buffer holds */
	if (len > sizeof(esdm_rpcs_reqbuf))
		len = sizeof(esdm_rpcs_reqbuf);

	memset(&proto, 0, sizeof(proto));
	proto.service = service;
	proto.server_listening_fd = -1;
	proto.privileged = privileged;

	memset(&rpc_conn, 0, sizeof(rpc_conn));
	rpc_conn.proto = &proto;
	rpc_conn.child_fd = out_fd;

	memcpy(esdm_rpcs_reqbuf, data, len);

	return esdm_rpcs_process(&rpc_conn, (ssize_t)len);
}
#endif /* ESDM_FUZZING */

static void esdm_rpcs_release_conn(struct esdm_rpcs_connection *rpc_conn)
{
	if (!rpc_conn)
		return;
	if (rpc_conn->child_fd >= 0) {
		shutdown(rpc_conn->child_fd, SHUT_RDWR);
		close(rpc_conn->child_fd);
		rpc_conn->child_fd = -1;
	}
	/*
	 * No per-connection request buffer to wipe here anymore - the shared
	 * per-worker esdm_rpcs_reqbuf is zeroized after every request in
	 * esdm_rpcs_read()/esdm_rpcs_pack_internal().
	 */
	free(rpc_conn);
}

static bool esdm_time_after(struct timespec *curr, struct timespec *timeout)
{
	if (curr == NULL || timeout == NULL)
		return false;

	if (curr->tv_sec > timeout->tv_sec)
		return true;
	if (curr->tv_sec == timeout->tv_sec && curr->tv_nsec > timeout->tv_nsec)
		return true;

	return false;
}

/*
 * How long the listener stays disarmed after an accept failed for want of a
 * descriptor or memory: the pending client keeps it readable, and accepting
 * again at once would spin the worker.
 */
#define ESDM_RPCS_ACCEPT_RETRY_MS 250

static uint64_t esdm_rpcs_now_ms(void)
{
	struct timespec ts;

	clock_gettime(ESDM_CLOCK_COARSE, &ts);

	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)(ts.tv_nsec / 1000000);
}

/* Worker side bookkeeping of the connections of one worker */
struct esdm_rpcs_worker {
	struct esdm_rpcs *proto;
	/* With the number of the connections, see esdm_rpc_thread.load */
	struct esdm_rpc_thread *thread;
	struct esdm_rpcs_connection_list conns;
	/* Re-arm the listener at this time or once a connection closed, or 0 */
	uint64_t accept_retry_at;
	int epfd;
};

static void esdm_rpcs_close_conn(struct esdm_rpcs_worker *worker,
				 struct esdm_rpcs_connection *rpc_conn,
				 const char *why)
{
	esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC, "Closing client FD %d%s\n",
		    rpc_conn->child_fd, why);

	/* Explicitly - a copy of the descriptor would keep it registered */
	if (rpc_conn->child_fd >= 0)
		epoll_ctl(worker->epfd, EPOLL_CTL_DEL, rpc_conn->child_fd,
			  NULL);
	TAILQ_REMOVE(&worker->conns, rpc_conn, tailq);
	esdm_rpcs_release_conn(rpc_conn);
	/* A descriptor became free */
	worker->accept_retry_at = 0;
	esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC, "num connections: %zu\n",
		    atomic_fetch_sub(&worker->thread->load, 1) - 1);
}

/*
 * Close a connection the idle timer found unused for an interval.
 *
 * The client may write a request until the descriptor is closed; closed with
 * it, the request is lost, and the client does not resend one that must not
 * run twice. Hence the read side is shut down first: a later write fails with
 * EPIPE and the client reconnects, while what it wrote before stays readable
 * and is served. A poll() or read() before the close() would leave the gap.
 */
static void esdm_rpcs_close_idle_conn(struct esdm_rpcs_worker *worker,
				      struct esdm_rpcs_connection *rpc_conn)
{
	/*
	 * Serve what was written before the shutdown, possibly several
	 * pipelined requests. The loop ends with the EOF, which
	 * esdm_rpcs_process() refuses, or with an undeliverable reply.
	 */
	if (!shutdown(rpc_conn->child_fd, SHUT_RD)) {
		while (!esdm_rpcs_read(rpc_conn))
			;
	}

	esdm_rpcs_close_conn(worker, rpc_conn, " after timeout");
}

/*
 * Take @rpc_conn, which is counted in the load of @worker, into its epoll set
 * and its list.
 *
 * @return 0 if the worker goes on (connection taken, or turned away for want
 *	   of resources), a negative error is fatal for the worker
 */
static int esdm_rpcs_add_conn(struct esdm_rpcs_worker *worker,
			      struct esdm_rpcs_connection *rpc_conn)
{
	struct epoll_event ev = { .events = EPOLLIN | EPOLLRDHUP,
				  .data.ptr = rpc_conn };
	int fd = rpc_conn->child_fd, errsv;

	if (epoll_ctl(worker->epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
		errsv = errno;

		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unable to add client FD %d to epoll: %s\n", fd,
			    strerror(errsv));
		esdm_rpcs_release_conn(rpc_conn);
		atomic_fetch_sub(&worker->thread->load, 1);

		/* Resource limit - reject this connection, keep running */
		if (errsv == ENOMEM || errsv == ENOSPC)
			return 0;
		return -errsv;
	}

	TAILQ_INSERT_TAIL(&worker->conns, rpc_conn, tailq);
	esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC,
		    "Processing new incoming connection for FD %d\n", fd);
	esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC, "num connections: %zu\n",
		    atomic_load(&worker->thread->load));

	return 0;
}

/*
 * Hand the new connection @rpc_conn, which @worker accepted and counts in its
 * load, to the worker of the interface with the fewest connections, if that is
 * another one: it has fewer than @worker had without this one, serves and has
 * a free slot.
 *
 * Which worker accepts a connection is decided by the kernel: all workers of
 * an interface poll its listening socket, and the first one to call accept4()
 * takes the connection - often the same few. They serve several busy clients
 * each then, which wait for each other, while other workers serve none. The
 * connections are spread by their number instead. The loads are read without
 * a lock and are a hint; the slot of the other worker is taken under its
 * handoff_lock, with the connection queued there, so that the connections
 * accepted next go elsewhere. That worker is woken by its handoff_fd and takes
 * the connection with esdm_rpcs_take_handoff(). A tie stays with the accepting
 * worker, which saves the hand-over. The least loaded worker rather than the
 * next one of a rotation: the kernel decides who accepts, so a rotation per
 * accepting worker does not even out. The privileged interface has one
 * worker.
 *
 * @return true if the connection is the other worker's from now on - it may be
 *	   served and freed there at once, @rpc_conn must not be used any more
 */
static bool esdm_rpcs_handoff(struct esdm_rpcs_worker *worker,
			      struct esdm_rpcs_connection *rpc_conn)
{
	struct esdm_rpc_thread *self = worker->thread, *best = NULL;
	struct esdm_rpcs *proto = worker->proto;
	size_t i, best_load = atomic_load(&self->load) - 1;
	int fd = rpc_conn->child_fd;
	bool handed = false;
	uint64_t val = 1;
	ssize_t v;

	for (i = 0; i < proto->num_threads; i++) {
		struct esdm_rpc_thread *thread = &proto->threads[i];
		size_t load;

		if (thread == self || !atomic_load(&thread->serving))
			continue;
		load = atomic_load(&thread->load);
		if (load < best_load) {
			best = thread;
			best_load = load;
		}
	}
	if (!best)
		return false;

	mutex_w_lock(&best->handoff_lock);
	if (atomic_load(&best->serving) &&
	    atomic_load(&best->load) < ESDM_RPCS_MAX_CONN_PER_WORKER) {
		TAILQ_INSERT_TAIL(&best->handoff, rpc_conn, tailq);
		atomic_fetch_add(&best->load, 1);
		handed = true;
	}
	mutex_w_unlock(&best->handoff_lock);
	if (!handed)
		return false;

	atomic_fetch_sub(&self->load, 1);
	v = write(best->handoff_fd, &val, sizeof(val));
	(void)v;
	esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC,
		    "Client FD %d handed from worker %u to worker %u\n", fd,
		    self->id, best->id);

	return true;
}

/*
 * Take the connections the other workers handed to @worker, see
 * esdm_rpcs_handoff(). The epoll set reports a request that the client sent
 * before its connection got here: it is level-triggered.
 *
 * @return 0 if the worker goes on, a negative error is fatal for the worker -
 *	   what is still queued then is closed by esdm_rpcs_handoff_stop()
 */
static int esdm_rpcs_take_handoff(struct esdm_rpcs_worker *worker)
{
	struct esdm_rpc_thread *thread = worker->thread;
	struct esdm_rpcs_connection *rpc_conn;
	uint64_t val;
	ssize_t v = read(thread->handoff_fd, &val, sizeof(val));
	int ret;

	(void)v;

	for (;;) {
		mutex_w_lock(&thread->handoff_lock);
		rpc_conn = TAILQ_FIRST(&thread->handoff);
		if (rpc_conn)
			TAILQ_REMOVE(&thread->handoff, rpc_conn, tailq);
		mutex_w_unlock(&thread->handoff_lock);
		if (!rpc_conn)
			return 0;

		ret = esdm_rpcs_add_conn(worker, rpc_conn);
		if (ret)
			return ret;
	}
}

/*
 * The worker @thread leaves: no connection is handed to it from now on, and
 * those queued for it are closed - they would wait for a worker that is gone.
 */
static void esdm_rpcs_handoff_stop(struct esdm_rpc_thread *thread)
{
	struct esdm_rpcs_connection *rpc_conn;

	mutex_w_lock(&thread->handoff_lock);
	atomic_store(&thread->serving, false);
	while ((rpc_conn = TAILQ_FIRST(&thread->handoff))) {
		TAILQ_REMOVE(&thread->handoff, rpc_conn, tailq);
		esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC,
			    "Closing client FD %d at exit\n",
			    rpc_conn->child_fd);
		esdm_rpcs_release_conn(rpc_conn);
		atomic_fetch_sub(&thread->load, 1);
	}
	mutex_w_unlock(&thread->handoff_lock);
}

/*
 * Accept one connection.
 *
 * @return 0 if the worker goes on (connection taken, handed to another worker,
 *	   turned away, another worker was faster, or retried later for want
 *	   of resources), a negative error is fatal for the worker
 */
static int esdm_rpcs_accept(struct esdm_rpcs_worker *worker)
{
	struct esdm_rpcs *proto = worker->proto;
	struct esdm_rpc_thread *thread = worker->thread;
	struct esdm_rpcs_connection *rpc_conn;
	int fd, errsv;

	/*
	 * The slot is taken with the connection, under the lock the other
	 * workers hand their connections over with: none of them takes the last
	 * slot between the check and the accept. And only an accepted
	 * connection is counted - a slot taken before would make every worker
	 * that woke up for the connection look loaded to the one that got it.
	 */
	mutex_w_lock(&thread->handoff_lock);
	if (atomic_load(&thread->load) >= ESDM_RPCS_MAX_CONN_PER_WORKER) {
		mutex_w_unlock(&thread->handoff_lock);
		return 0;
	}
	fd = accept4(proto->server_listening_fd, NULL, NULL,
		     SOCK_NONBLOCK | SOCK_CLOEXEC);
	errsv = errno;
	if (fd >= 0)
		atomic_fetch_add(&thread->load, 1);
	mutex_w_unlock(&thread->handoff_lock);

	if (fd < 0) {
		/* The client stays queued, see ESDM_RPCS_ACCEPT_RETRY_MS */
		if (errsv == EMFILE || errsv == ENFILE || errsv == ENOBUFS ||
		    errsv == ENOMEM)
			worker->accept_retry_at =
				esdm_rpcs_now_ms() + ESDM_RPCS_ACCEPT_RETRY_MS;
		return 0;
	}

	rpc_conn = calloc(1, sizeof(struct esdm_rpcs_connection));
	if (rpc_conn == NULL) {
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unable to alloc client conn\n");
		close(fd);
		atomic_fetch_sub(&thread->load, 1);
		return 0;
	}
	rpc_conn->child_fd = fd;
	rpc_conn->proto = proto;

	/*
	 * Start the idle clock now: the reaper otherwise sees a connection that
	 * has not sent its first request yet as idle since boot.
	 */
	clock_gettime(ESDM_CLOCK_COARSE, &rpc_conn->last_used);

	if (esdm_rpcs_handoff(worker, rpc_conn))
		return 0;

	return esdm_rpcs_add_conn(worker, rpc_conn);
}

/* Serve one event of an established connection */
static void esdm_rpcs_conn_event(struct esdm_rpcs_worker *worker,
				 struct esdm_rpcs_connection *rpc_conn,
				 uint32_t events)
{
	int ret;

	if (events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
		esdm_rpcs_close_conn(worker, rpc_conn, "");
		return;
	}

	ret = esdm_rpcs_read(rpc_conn);

	/*
	 * Decide on the returned code, not errno: logger/handler calls may
	 * have clobbered it since the failing read, and a stale EAGAIN would
	 * leave a broken connection in the list until the idle reaper.
	 */
	if (ret && ret != -EAGAIN)
		esdm_rpcs_close_conn(worker, rpc_conn, " on error");
}

/* Thread main for receiving new connections and processing them. */
static int esdm_rpcs_handler(void *args)
{
	struct esdm_rpc_thread *thread = args;
	struct esdm_rpcs_worker worker = { .epfd = -1 };
	struct esdm_rpcs_connection *tmp1;
	struct esdm_rpcs_connection *tmp2;
#define ESDM_RPCS_MAX_EVENTS 512
	struct epoll_event events[ESDM_RPCS_MAX_EVENTS];
	/*
	 * The listening socket is level-triggered: while it is armed and a
	 * connection is pending, epoll_wait keeps reporting it readable. Once the
	 * per-worker connection cap is reached the accept branch below stops
	 * accepting, so leaving it armed would spin the worker at 100% CPU. Track
	 * the arm state and disarm/re-arm the listening FD as the cap is
	 * crossed, which also gives real backpressure (pending clients stay
	 * queued in the listen backlog instead of being dropped).
	 */
	bool listen_armed = true;
	int tfd = -1;
	int ret = 0;

	if (thread == NULL) {
		ret = -EINVAL;
		goto out;
	}

	worker.proto = thread->proto;
	worker.thread = thread;
	TAILQ_INIT(&worker.conns);

	/* Each worker serves its requests from a DRNG of its own */
	esdm_config_thread_node_set(thread->id);

	thread_set_name(thread->proto->privileged ? rpc_handler_priv :
						    rpc_handler_unpriv,
			thread->id);

	worker.epfd = epoll_create1(EPOLL_CLOEXEC);
	if (worker.epfd < 0) {
		ret = -errno;
		goto out;
	}

	/* server socket */
	if (epoll_ctl(worker.epfd, EPOLL_CTL_ADD,
		      thread->proto->server_listening_fd,
		      &(struct epoll_event){
			      .events = EPOLLIN,
			      .data.ptr = NULL,
		      }) < 0) {
		ret = -errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unable to add server FD %d to epoll\n",
			    thread->proto->server_listening_fd);
		goto out;
	}

	/* cleanup timer */
	tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
	if (tfd < 0) {
		ret = -errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unable to create cleanup timer: %s\n",
			    strerror(-ret));
		goto out;
	}
	struct itimerspec its = {
		.it_interval = {
			.tv_sec = ESDM_RPC_IDLE_TIMEOUT_USEC / 1000000,
			.tv_nsec = ESDM_RPC_IDLE_TIMEOUT_USEC % 1000000 * 1000,
		 },
		.it_value = {
			.tv_sec = ESDM_RPC_IDLE_TIMEOUT_USEC / 1000000,
			.tv_nsec = ESDM_RPC_IDLE_TIMEOUT_USEC % 1000000 * 1000,
		},
	};
	if (timerfd_settime(tfd, 0, &its, NULL) < 0) {
		ret = -errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unable to arm cleanup timer: %s\n",
			    strerror(-ret));
		goto out;
	}

	/* timerfd for cleanup */
	if (epoll_ctl(worker.epfd, EPOLL_CTL_ADD, tfd,
		      &(struct epoll_event){
			      .events = EPOLLIN,
			      .data.u64 = 1 /* no ptr will have this value */
		      }) < 0) {
		ret = -errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unable to add timer FD %d to epoll\n", tfd);
		goto out;
	}

	/* eventfd for fast termination */
	if (epoll_ctl(worker.epfd, EPOLL_CTL_ADD, thread->eventfd,
		      &(struct epoll_event){
			      .events = EPOLLIN,
			      .data.u64 = 2 /* no ptr will have this value */
		      }) < 0) {
		ret = -errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unable to add event FD %d to epoll\n",
			    thread->eventfd);
		goto out;
	}

	/* eventfd of the connections handed over by the other workers */
	if (epoll_ctl(worker.epfd, EPOLL_CTL_ADD, thread->handoff_fd,
		      &(struct epoll_event){
			      .events = EPOLLIN,
			      .data.u64 = 3 /* no ptr will have this value */
		      }) < 0) {
		ret = -errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unable to add event FD %d to epoll\n",
			    thread->handoff_fd);
		goto out;
	}

	/* The other workers may hand over connections from now on */
	atomic_store(&thread->serving, true);

	while (atomic_load(&server_exit) == 0) {
		int nfds, timeout = -1;

		/* Wake up for the accept retry, no descriptor event comes */
		if (worker.accept_retry_at) {
			uint64_t now = esdm_rpcs_now_ms();

			if (now >= worker.accept_retry_at)
				worker.accept_retry_at = 0;
			else
				timeout = (int)(worker.accept_retry_at - now);
		}

		/*
		 * Reconcile the listening FD's armed state with the current
		 * connection count before blocking. Disarm at the cap, or until
		 * an accept that failed for want of resources is retried, so a
		 * pending connection cannot busy-spin epoll_wait; re-arm once a
		 * slot frees up so new connections are served again.
		 */
		bool want_armed = atomic_load(&thread->load) <
					  ESDM_RPCS_MAX_CONN_PER_WORKER &&
				  !worker.accept_retry_at;
		if (want_armed != listen_armed) {
			struct epoll_event lev = {
				.events = want_armed ? EPOLLIN : 0,
				.data.ptr = NULL,
			};
			if (epoll_ctl(worker.epfd, EPOLL_CTL_MOD,
				      thread->proto->server_listening_fd,
				      &lev) == 0)
				listen_armed = want_armed;
		}

		nfds = epoll_wait(worker.epfd, events, ESDM_RPCS_MAX_EVENTS,
				  timeout);
		/* signal? */
		if (nfds < 0 && errno == EINTR) {
			esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
				    "epoll_wait interrupted\n");
			continue;
		}

		if (nfds < 0) {
			/* Before the logger, which may change errno */
			ret = -errno;
			esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
				    "epoll_wait failed: %s\n", strerror(-ret));
			goto out;
		}

		bool do_cleanup = false;

		for (int i = 0; i < nfds; i++) {
			struct esdm_rpcs_connection *rpc_conn;

			/* timer fired */
			if (events[i].data.u64 == 1) {
				uint64_t expirations;
				ssize_t v = read(tfd, &expirations,
						 sizeof(expirations));
				do_cleanup = true;
				(void)v;
				continue;
			}

			/* event fired */
			if (events[i].data.u64 == 2) {
				uint64_t event_val;
				ssize_t v = read(thread->eventfd, &event_val,
						 sizeof(event_val));
				(void)v;
				esdm_logger(LOGGER_VERBOSE, LOGGER_C_RPC,
					    "termination event triggered\n");
				break;
			}

			/* connections handed over */
			if (events[i].data.u64 == 3) {
				ret = esdm_rpcs_take_handoff(&worker);
				if (ret) {
					esdm_logger(
						LOGGER_ERR, LOGGER_C_RPC,
						"Unable to serve the connections handed over, exiting worker\n");
					goto out;
				}
				continue;
			}

			rpc_conn = events[i].data.ptr;

			/* new connection? */
			if (rpc_conn == NULL) {
				/* At the cap, esdm_rpcs_accept() takes none */
				if (!(events[i].events & EPOLLIN))
					continue;

				ret = esdm_rpcs_accept(&worker);
				if (ret) {
					esdm_logger(
						LOGGER_ERR, LOGGER_C_RPC,
						"Unable to serve new connections, exiting worker\n");
					goto out;
				}
				continue;
			}

			esdm_rpcs_conn_event(&worker, rpc_conn,
					     events[i].events);
		}

		if (do_cleanup) {
			struct timespec timeout_threshold;
			clock_gettime(ESDM_CLOCK_COARSE, &timeout_threshold);
			timeout_threshold.tv_sec -=
				ESDM_RPC_IDLE_TIMEOUT_USEC / 1000000;

			TAILQ_FOREACH_SAFE(tmp1, &worker.conns, tailq, tmp2)
			{
				if (esdm_time_after(&timeout_threshold,
						    &tmp1->last_used)) {
					esdm_rpcs_close_idle_conn(&worker,
								  tmp1);
				}
			}
		}
	}

out:
	esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC, "Exiting worker thread\n");

	/*
	 * A failing worker ends the server, as one that failed to start does:
	 * its interface would otherwise keep listening with too few workers.
	 * esdm_rpcs_workerloop() returns the error once all are joined.
	 */
	if (ret) {
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "RPC worker thread failed: %d\n", ret);
		esdm_rpc_server_signal_exit();
	}

	if (thread)
		esdm_rpcs_handoff_stop(thread);

	TAILQ_FOREACH_SAFE(tmp1, &worker.conns, tailq, tmp2)
	{
		esdm_rpcs_close_conn(&worker, tmp1, " at exit");
	}

	if (tfd >= 0) {
		close(tfd);
	}
	if (worker.epfd >= 0) {
		close(worker.epfd);
	}

	return ret;
}

/* The ESDM RPC server main worker loop. */
static int esdm_rpcs_workerloop(struct esdm_rpcs *proto)
{
	struct esdm_rpc_thread *threads = NULL;
	size_t num_threads = 0;
	int ret = 0, tret;
	uint32_t t, num_locks = 0;

	if (proto->server_listening_fd < 0)
		return -EINVAL;

	CKNULL(proto->service, -EINVAL);

	if (proto->privileged) {
		num_threads = 1;
	} else {
		num_threads = min_size(esdm_config_online_nodes(),
				       THREADING_MAX_WORKER_THREADS);
	}

	threads = calloc(num_threads, sizeof(struct esdm_rpc_thread));
	if (threads == NULL) {
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unable to allocate thread structures in memory\n");
		ret = -errno;
		goto out;
	}

	esdm_logger(LOGGER_STATUS, LOGGER_C_RPC,
		    "Using %zu %sprivileged RPC worker threads\n", num_threads,
		    proto->privileged ? "" : "un");

	for (t = 0; t < num_threads; ++t) {
		threads[t].eventfd = -1;
		threads[t].handoff_fd = -1;
	}

	/*
	 * Every eventfd and lock before the first worker: a worker uses the
	 * entries of threads - its own, and those of the others to hand
	 * connections to them - and the caller's proto until it is joined, so
	 * once one runs, this function must not return before the exit.
	 */
	for (t = 0; t < num_threads; ++t) {
		threads[t].proto = proto;
		threads[t].id = t;
		TAILQ_INIT(&threads[t].handoff);
		CKINT(mutex_w_init(&threads[t].handoff_lock, 0, 0));
		num_locks = t + 1;
		threads[t].eventfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (threads[t].eventfd >= 0)
			threads[t].handoff_fd =
				eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		if (threads[t].handoff_fd < 0) {
			ret = -errno;
			goto out;
		}
	}
	proto->threads = threads;
	proto->num_threads = num_threads;

	for (t = 0; t < num_threads; ++t) {
		esdm_logger(LOGGER_STATUS, LOGGER_C_RPC,
			    "Starting %sprivileged RPC worker thread %u\n",
			    proto->privileged ? "" : "un", t);
		ret = thread_start(esdm_rpcs_handler, &threads[t], 0, NULL);
		if (ret) {
			esdm_logger(
				LOGGER_ERR, LOGGER_C_RPC,
				"Starting RPC worker thread %u failed: %d\n", t,
				ret);
			esdm_rpc_server_signal_exit();
			break;
		}
		esdm_logger(LOGGER_STATUS, LOGGER_C_RPC,
			    "Started %sprivileged RPC worker thread %u\n",
			    proto->privileged ? "" : "un", t);
	}

	thread_wait_event(&esdm_rpc_thread_init_wait,
			  (atomic_load(&server_exit) != 0));

	for (t = 0; t < num_threads; ++t) {
		uint64_t val = 1;
		ssize_t v = write(threads[t].eventfd, &val, sizeof(val));
		(void)v;
	}

	/* A failed start stays the result */
	tret = thread_wait(true);
	if (!ret)
		ret = tret;

out:
	if (threads != NULL) {
		for (t = 0; t < num_threads; ++t) {
			if (threads[t].eventfd >= 0)
				close(threads[t].eventfd);
			if (threads[t].handoff_fd >= 0)
				close(threads[t].handoff_fd);
		}
		for (t = 0; t < num_locks; ++t)
			mutex_w_destroy(&threads[t].handoff_lock);
		proto->threads = NULL;
		proto->num_threads = 0;
		free(threads);
		threads = NULL;
	}
	esdm_logger(LOGGER_STATUS, LOGGER_C_RPC,
		    "Exiting %sprivileged RPC worker loop\n",
		    proto->privileged ? "" : "un");
	return ret;
}

/* Open the socket that we want to use for receiving data. */
static int esdm_rpcs_start(const char *unix_socket, uint16_t tcp_port,
			   ProtobufCService *service, struct esdm_rpcs *proto)
{
	struct sockaddr_un addr_un;
	struct sockaddr_in addr_in;
	struct sockaddr *address;
	int errsv, fd = -1, protocol_family;
	socklen_t address_len;

	if (unix_socket) {
		protocol_family = PF_UNIX;
		addr_un.sun_family = AF_UNIX;
		snprintf(addr_un.sun_path, sizeof(addr_un.sun_path), "%s",
			 unix_socket);
		address_len = sizeof(addr_un);
		address = (struct sockaddr *)(&addr_un);

		esdm_server_remove_stale_socket(unix_socket, SOCK_SEQPACKET);
	} else if (tcp_port) {
		protocol_family = PF_INET;
		memset(&addr_in, 0, sizeof(addr_in));
		addr_in.sin_family = AF_INET;
		addr_in.sin_port = htons(tcp_port);
		address_len = sizeof(addr_in);
		address = (struct sockaddr *)(&addr_in);
	} else {
		return -EINVAL;
	}

	/*
	 * The use of SOCK_SEQPACKET is intended to guarantee that the entire
	 * message is sent and that the receiving client will only receive
	 * the full message. Short reads will therefore not happen on the client
	 * side.
	 */
	fd = socket(protocol_family,
		    SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		errsv = errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "RPC Server: cannot create socket: %s\n",
			    strerror(errsv));
		return -errsv;
	}

	if (bind(fd, address, address_len) < 0) {
		errsv = errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "RPC Server: cannot bind to socket: %s\n",
			    strerror(errsv));
		if (errsv == EADDRINUSE && unix_socket)
			esdm_logger(
				LOGGER_ERR, LOGGER_C_RPC,
				"RPC Server: another process is listening on %s - is its systemd socket unit already started?\n",
				unix_socket);
		close(fd);
		return -errsv;
	}

	if (listen(fd, 4096) < 0) {
		errsv = errno;
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "RPC Server: cannot listen on socket: %s\n",
			    strerror(errsv));
		close(fd);
		return -errsv;
	}

	proto->server_listening_fd = fd;
	proto->service = service;

	return 0;
}

/* Use the socket that we want to use for receiving data. */
static int esdm_rpcs_start_systemd(const char *socket_name,
				   ProtobufCService *service,
				   struct esdm_rpcs *proto)
{
#ifdef ESDM_SYSTEMD_SUPPORT
	int fd = -1;
	int type;
	socklen_t length = sizeof(type);

	if (systemd_listen_fds() > 0) {
		fd = systemd_listen_fd_for_name(socket_name);
	}
	if (fd >= 0) {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_SERVER,
			    "use systemd provided socket %s = %i\n",
			    socket_name, fd);

		if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) == -1) {
			esdm_logger(
				LOGGER_ERR, LOGGER_C_SERVER,
				"unable to fetch socket type of systemd provided socket");
			close(fd);
			return -ENOTSOCK;
		}

		if (type != SOCK_SEQPACKET) {
			esdm_logger(
				LOGGER_ERR, LOGGER_C_SERVER,
				"systemd provided socket is not of type SOCK_SEQPACKET");
			close(fd);
			return -EPROTOTYPE;
		}

		(void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
		int flags = fcntl(fd, F_GETFL);
		if (!(flags & O_NONBLOCK)) {
			esdm_logger(
				LOGGER_STATUS, LOGGER_C_SERVER,
				"systemd provided socket cannot be set to non-blocking");
			close(fd);
			return -EINVAL;
		}

		proto->server_listening_fd = fd;
		proto->service = service;
		return 0;
	}

	esdm_logger(LOGGER_WARN, LOGGER_C_SERVER,
		    "unable to find systemd provided socket %s\n", socket_name);
	return -ENOENT;
#else
	(void)socket_name;
	(void)service;
	(void)proto;
	return -ENOENT;
#endif
}

/*
 * Set to true once a socket had to be bound by us despite a socket activation
 * environment being present: the sockets are then ours and have to be removed
 * at shutdown like in a non-activated run. A PID namespace supervisor forked
 * before the sockets were set up never observes this and keeps treating them as
 * systemd-owned - the conservative choice, as removing a socket systemd still
 * listens on would break every future activation.
 */
static atomic_bool esdm_rpcs_self_bound_socket = false;

/*
 * Obtain the listening socket, preferring one handed over by systemd.
 *
 * @systemd_socket is set to true when systemd owns the socket, in which case
 * its lifecycle and its access mode are systemd's business, not ours.
 */
static int esdm_rpcs_start_socket(const char *socket_name,
				  const char *socket_path,
				  ProtobufCService *service,
				  struct esdm_rpcs *proto, bool *systemd_socket)
{
	int ret;

	*systemd_socket = false;

	if (systemd_listen_fds() > 0) {
		ret = esdm_rpcs_start_systemd(socket_name, service, proto);
		if (!ret) {
			*systemd_socket = true;
			return 0;
		}

		/*
		 * A socket that was handed over but is unusable is a hard
		 * error: systemd is listening on it, so binding it ourselves
		 * would only fail with EADDRINUSE and hide the real cause.
		 */
		if (ret != -ENOENT)
			return ret;

		/*
		 * LISTEN_FDS is set, but none of the descriptors is ours - the
		 * environment was inherited from an unrelated socket activated
		 * context. Bind the socket ourselves instead of refusing to
		 * start.
		 */
		esdm_logger(
			LOGGER_WARN, LOGGER_C_SERVER,
			"No systemd socket named %s handed over - binding %s directly\n",
			socket_name, socket_path);
		atomic_store(&esdm_rpcs_self_bound_socket, true);
	}

	return esdm_rpcs_start(socket_path, 0, service, proto);
}

/* Terminating the RPC server. */
static void eesdm_rpcs_stop(struct esdm_rpcs *proto)
{
	if (proto->server_listening_fd >= 0) {
		close(proto->server_listening_fd);
		proto->server_listening_fd = -1;
	}
}

/* Initialize one thread handling an unprivileged interface instance */
static int esdm_rpcs_unpriv_init(void *args)
{
	struct esdm_rpcs unpriv_proto;
	ProtobufCService *unpriv_service =
		(ProtobufCService *)&unpriv_access_service;
	bool systemd_socket;
	int ret;

	(void)args;

	thread_set_name(rpc_unpriv_server, 0);
	memset(&unpriv_proto, 0, sizeof(unpriv_proto));

	unpriv_proto.server_listening_fd = -1;
	unpriv_proto.privileged = false;

	/* Create server handler for privileged interface in main thread */
	CKINT(esdm_rpcs_start_socket("ESDM_RPC_UNPRIV_SOCKET",
				     ESDM_RPC_UNPRIV_SOCKET, unpriv_service,
				     &unpriv_proto, &systemd_socket));

	/*
	 * Make unprivileged socket available for all users. A socket handed
	 * over by systemd carries the access mode of its .socket unit
	 * (SocketMode=); overriding that here would silently ignore the
	 * administrator's configuration.
	 */
	if (!systemd_socket && chmod(ESDM_RPC_UNPRIV_SOCKET,
				     S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP |
					     S_IROTH | S_IWOTH) == -1) {
		ret = -errno;

		esdm_logger(
			LOGGER_ERR, LOGGER_C_ANY,
			"Failed to set permissions for Unix domain socket %s: %s\n",
			ESDM_RPC_UNPRIV_SOCKET, strerror(errno));

		goto out;
	}

	/* Notify the mother that the unprivileged thread is initialized. */
	atomic_store(&esdm_rpc_init_state, esdm_rpcs_state_unpriv_init);
	thread_wake_all(&esdm_rpc_thread_init_wait);

	if (atomic_load(&server_exit) != 0) {
		goto out;
	}

	/* Wait for the mother to drop the privileges. */
	thread_wait_event(&esdm_rpc_thread_init_wait,
			  (atomic_load(&esdm_rpc_init_state) ==
			   esdm_rpcs_state_perm_dropped) ||
				  (atomic_load(&server_exit) != 0));

	/*
	 * Shutdown - also how a failed privilege drop ends: never serve with
	 * the privileges it may have left.
	 */
	if (atomic_load(&server_exit) != 0)
		goto out;

	esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC,
		    "Unprivileged server thread for %s available\n",
		    ESDM_RPC_UNPRIV_SOCKET);

	/* Server handing unprivileged interface in current thread */
	ret = esdm_rpcs_workerloop(&unpriv_proto);

out:
	eesdm_rpcs_stop(&unpriv_proto);

	/* The mother waits for the outcome of the initialization - report it */
	if (ret &&
	    atomic_load(&esdm_rpc_init_state) < esdm_rpcs_state_unpriv_init) {
		atomic_store(&esdm_rpcs_unpriv_init_ret, ret);
		atomic_store(&esdm_rpc_init_state,
			     esdm_rpcs_state_unpriv_failed);
		thread_wake_all(&esdm_rpc_thread_init_wait);
	} else if (ret) {
		/* Fails the server: esdm_rpcs_interfaces_init() returns ret */
		atomic_store(&esdm_rpcs_unpriv_init_ret, ret);
		esdm_rpc_server_signal_exit();
	}

	atomic_store(&esdm_rpcs_unpriv_running, false);
	thread_wake_all(&esdm_rpc_thread_init_wait);

	return ret;
}

#if defined(ESDM_FUZZING) || defined(ESDM_TESTMODE)
/* Documented with its declaration in esdm_rpc_server.h */
int esdm_rpcs_serve_in_process(const char *socket_path,
			       ProtobufCService *service, bool privileged)
{
	struct esdm_rpcs proto;
	int ret;

	if (!socket_path || !service)
		return -EINVAL;

	memset(&proto, 0, sizeof(proto));
	proto.server_listening_fd = -1;
	proto.privileged = privileged;

	/*
	 * The socket rather than esdm_rpcs_start_socket(): a harness or test is
	 * not socket activated, and a stray LISTEN_FDS in its environment would
	 * otherwise take it to a descriptor that is not its own.
	 */
	CKINT(esdm_rpcs_start(socket_path, 0, service, &proto));

	/*
	 * What is skipped compared to the interface initialization below is the
	 * privilege drop and the notifications around it, neither of which a
	 * harness or test can do - it does not run as root, and dropping to
	 * nobody is permanent.
	 */
	ret = esdm_rpcs_workerloop(&proto);

out:
	eesdm_rpcs_stop(&proto);

	return ret;
}
#endif /* ESDM_FUZZING || ESDM_TESTMODE */

/*
 * Initialize the RPC server interfaces:
 *	* The current thread processes the privileged RPC interface.
 *	* A newly started thread processes the unprivileged RPC interface.
 */
static int esdm_rpcs_interfaces_init(const char *username,
				     const char *groupname)
{
	struct esdm_rpcs priv_proto;
	ProtobufCService *priv_service =
		(ProtobufCService *)&priv_access_service;
	bool systemd_socket;
	int ret;

	thread_set_name(rpc_priv_server, 0);
	memset(&priv_proto, 0, sizeof(priv_proto));

	priv_proto.server_listening_fd = -1;
	priv_proto.privileged = true;

	/* Create server handler for privileged interface in main thread */
	CKINT(esdm_rpcs_start_socket("ESDM_RPC_PRIV_SOCKET",
				     ESDM_RPC_PRIV_SOCKET, priv_service,
				     &priv_proto, &systemd_socket));

	/* Make privileged socket available for root only - see above on the
	 * socket activation case. */
	if (!systemd_socket &&
	    chmod(ESDM_RPC_PRIV_SOCKET, S_IRUSR | S_IWUSR) == -1) {
		int errsv = errno;

		esdm_logger(
			LOGGER_ERR, LOGGER_C_ANY,
			"Failed to set permissions for Unix domain socket %s: %s\n",
			ESDM_RPC_PRIV_SOCKET, strerror(errsv));
		ret = -errsv;
		goto out;
	}

	/*
	 * Create the optional EGD compatibility socket while the privileges to
	 * bind it and to make it accessible to all users are still held. Its
	 * worker is only started after the privilege drop below.
	 */
	CKINT(esdm_egd_server_socket_init());

	/*
	 * Spawn the thread handling the unprivileged interface, marked as
	 * running before so that esdm_rpc_server_fini() cannot miss it.
	 */
	atomic_store(&esdm_rpcs_unpriv_running, true);
	ret = thread_start(esdm_rpcs_unpriv_init, NULL,
			   ESDM_THREAD_RPC_UNPRIV_GROUP, NULL);
	if (ret < 0) {
		atomic_store(&esdm_rpcs_unpriv_running, false);
		esdm_logger(LOGGER_ERR, LOGGER_C_ANY,
			    "Starting server thread failed\n");
		goto out;
	}

	if (atomic_load(&server_exit) != 0) {
		goto out;
	}

	/* Wait for the unprivileged thread to complete initialization. */
	thread_wait_event(&esdm_rpc_thread_init_wait,
			  (atomic_load(&esdm_rpc_init_state) ==
			   esdm_rpcs_state_unpriv_init) ||
				  (atomic_load(&esdm_rpc_init_state) ==
				   esdm_rpcs_state_unpriv_failed) ||
				  (atomic_load(&server_exit) != 0));

	if (atomic_load(&esdm_rpc_init_state) ==
	    esdm_rpcs_state_unpriv_failed) {
		ret = atomic_load(&esdm_rpcs_unpriv_init_ret);
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Unprivileged RPC interface failed: %s\n",
			    strerror(-ret));
		goto out;
	}
	if (atomic_load(&server_exit) != 0)
		goto out;

	/* Permanently drop all privileges */
	CKINT(drop_privileges_permanent(username ? username : "nobody",
					groupname ? groupname : NULL));

	/*
	 * The change of the IDs cleared the parent-death signal of a daemon
	 * under a PID namespace supervisor. Armed in this thread, the main
	 * one: the setting ends with its thread.
	 */
	linux_pidns_arm_parent_death();

	/* Notify all unpriv handler threads that they can become active */
	atomic_store(&esdm_rpc_init_state, esdm_rpcs_state_perm_dropped);
	thread_wake_all(&esdm_rpc_thread_init_wait);
	esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC,
		    "Privileged server thread for %s available\n",
		    ESDM_RPC_PRIV_SOCKET);

	/*
	 * Serve the optional EGD interface. Started only now so that all
	 * handling of the data its clients supply happens unprivileged.
	 */
	CKINT(esdm_egd_server_start());

	systemd_notify_status("ESDM ready, all sockets allocated");
	systemd_notify_ready();
	systemd_notify_status("Running");

	/* Server handing privileged interface in current thread */
	CKINT(esdm_rpcs_workerloop(&priv_proto));

	/* Set if a failure of the unprivileged interface ended the server */
	return atomic_load(&esdm_rpcs_unpriv_init_ret);

out:
	eesdm_rpcs_stop(&priv_proto);
	return ret;
}

#else /* ESDM_SERVER_RPC */

/*
 * Without the RPC interface the EGD worker serves the only interface; the
 * current thread just waits for the request to exit.
 */
static int esdm_rpcs_interfaces_init(const char *username,
				     const char *groupname)
{
	int ret;

	/* Bind the EGD sockets while the privileges for it are still held */
	CKINT(esdm_egd_server_socket_init());

	if (atomic_load(&server_exit) != 0)
		goto out;

	CKINT(drop_privileges_permanent(username ? username : "nobody",
					groupname ? groupname : NULL));

	/* As with the RPC interface: cleared by the drop, the main thread */
	linux_pidns_arm_parent_death();

	atomic_store(&esdm_rpc_init_state, esdm_rpcs_state_perm_dropped);

	/* Only now, so that all client supplied data is handled unprivileged */
	CKINT(esdm_egd_server_start());

	systemd_notify_status("ESDM ready, all sockets allocated");
	systemd_notify_ready();
	systemd_notify_status("Running");

	/*
	 * A signal handler only stores the exit request: the bounded re-poll
	 * of thread_wait_event() is what notices it here.
	 */
	thread_wait_event(&esdm_rpc_thread_init_wait,
			  (atomic_load(&server_exit) != 0));

	/* Set if a failure of the EGD worker ended the server */
	ret = esdm_egd_server_worker_ret();

out:
	return ret;
}

#endif /* ESDM_SERVER_RPC */

static void esdm_rpc_priv_init_complete(void)
{
	if (atomic_load(&esdm_rpc_init_state) != esdm_rpcs_state_uninitialized)
		return;

	esdm_logger(LOGGER_DEBUG, LOGGER_C_SERVER,
		    "Privileged initialization complete\n");
	/* Notification that the privileged initialization is complete. */
	atomic_store(&esdm_rpc_init_state, esdm_rpcs_state_priv_init_complete);
	thread_wake_all(&esdm_rpc_thread_init_wait);
}

static int esdm_rpc_server_es_monitor(void __unused *unused)
{
	thread_set_name(es_monitor, 0);

	return esdm_init_monitor(esdm_rpc_priv_init_complete);
}

int esdm_rpc_server_init(const char *username, const char *groupname)
{
	int ret = 0;

	pthread_setname_np(pthread_self(), "ESDM master");

	/*
	 * Jail the process before its first thread exists: unshare() moves only
	 * the calling thread, and threads inherit their creator's namespaces.
	 * Binding the sockets later from inside works: the mount namespace is a
	 * copy and Unix path sockets are not tied to a network namespace.
	 */
	CKINT(linux_isolate_namespace());

	/* Main ESDM Init DRNG state, ES', ... */
	CKINT(esdm_init());

	/* Initialize test pertubation support */
	CKINT(esdm_test_shm_status_init());

	/* One thread group */
	CKINT(thread_init(1));

	/*
	 * Create thread for entropy source monitor. This is fatal if it fails:
	 * the monitor thread is the only producer of the priv_init_complete
	 * notification (via esdm_rpc_priv_init_complete()), so the
	 * thread_wait_event() below would otherwise block forever waiting for a
	 * completion that can never arrive (short of a SIGTERM setting
	 * server_exit). Bail out instead of hanging startup.
	 */
	ret = thread_start(esdm_rpc_server_es_monitor, NULL,
			   ESDM_THREAD_ES_MONITOR, NULL);
	if (ret) {
		esdm_logger(LOGGER_ERR, LOGGER_C_RPC,
			    "Starting ES monitor thread failed\n");
		goto out;
	}

	if (atomic_load(&server_exit) != 0) {
		goto out;
	}

	/* Wait for the privileged initialization to complete. */
	thread_wait_event(&esdm_rpc_thread_init_wait,
			  (atomic_load(&esdm_rpc_init_state) ==
			   esdm_rpcs_state_priv_init_complete) ||
				  (atomic_load(&server_exit) != 0));

#ifdef ESDM_SERVER_RPC
	esdm_logger(LOGGER_WARN, LOGGER_C_RPC, "RPC server started\n");
#else
	esdm_logger(LOGGER_WARN, LOGGER_C_SERVER, "ESDM server started\n");
#endif

	/* start the threads of the server interfaces */
	ret = esdm_rpcs_interfaces_init(username, groupname);

out:
	return ret;
}

/*
 * Async-signal-safe shutdown trigger. Only sets the exit flag and wakes
 * waiting threads. Does NOT join threads, acquire mutexes, or free memory.
 */
void esdm_rpc_server_signal_exit_safe(void)
{
	/*
	 * Async-signal-safe: the atomic store is just a barrier + store. No condvar
	 * broadcast here - pthread_cond_broadcast is not async-signal-safe and
	 * could self-deadlock if the interrupted thread held the condvar's
	 * internal lock. thread_wait_event()'s bounded re-poll makes blocked
	 * waiters observe server_exit within the backstop interval.
	 */
	atomic_store(&server_exit, 1);

	/* Also an atomic store only, hence equally async-signal-safe. */
	esdm_egd_server_signal_exit_safe();
}

void esdm_rpc_server_signal_exit(void)
{
	esdm_rpc_server_signal_exit_safe();
	thread_wake_all(&esdm_rpc_thread_init_wait);
}

void esdm_rpc_server_fini(void)
{
	esdm_rpc_server_signal_exit();

#ifdef ESDM_SERVER_RPC
	/* Before any join, see esdm_rpcs_unpriv_running; it leaves on exit */
	thread_wait_event(&esdm_rpc_thread_init_wait,
			  !atomic_load(&esdm_rpcs_unpriv_running));
#endif

	/*
	 * Terminate the EGD worker before the ESDM is finalized - it is a
	 * special thread and therefore not covered by thread_wait_all(false).
	 */
	esdm_egd_server_fini();

	thread_wait_all(false);

	/* Terminate test pertubation support */
	esdm_test_shm_status_fini();
}

#ifdef ESDM_SERVER_RPC
static void esdm_rpcs_cleanup_socket(const char *path)
{
	if (unlink(path) < 0) {
		if (errno != ENOENT) {
			esdm_logger(
				LOGGER_VERBOSE, LOGGER_C_RPC,
				"ESDM Unix domain socket %s cannot be deleted: %s\n",
				path, strerror(errno));
		}
	} else {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_RPC,
			    "ESDM Unix domain socket %s deleted\n", path);
	}
}
#endif /* ESDM_SERVER_RPC */

void esdm_rpc_server_cleanup(void)
{
	if (!esdm_config_ipc_cleanup())
		return;

#ifdef ESDM_SERVER_RPC
	/*
	 * Sockets passed in by systemd socket activation are created and
	 * removed by systemd - leave their lifecycle to it. Removing a socket
	 * systemd still listens on would leave the .socket unit bound to an
	 * unlinked inode and silently break every future activation.
	 *
	 * systemd_listen_fds() reports the state latched by
	 * systemd_listen_fds_init() before the server forked, so this decision
	 * cannot disagree with the one taken when the sockets were set up -
	 * not even in the PID namespace supervisor, which performs the cleanup
	 * on behalf of the daemon that dropped its privileges.
	 */
	if (systemd_listen_fds() <= 0 ||
	    atomic_load(&esdm_rpcs_self_bound_socket)) {
		esdm_rpcs_cleanup_socket(ESDM_RPC_UNPRIV_SOCKET);
		esdm_rpcs_cleanup_socket(ESDM_RPC_PRIV_SOCKET);
	}
#endif

	/*
	 * esdm_egd_server_cleanup() decides per EGD socket and leaves one of
	 * systemd in place, so it is called outside of the check above;
	 * --keep_ipc is evaluated at the top of this function.
	 */
	esdm_egd_server_cleanup();

	esdm_shm_status_cleanup_ipc();
}
