/*
 * Client for the EGD (Entropy Gathering Daemon) interface of the ESDM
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

#ifndef ESDM_EGD_CLIENT_H
#define ESDM_EGD_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Client of the ESDM's EGD interface
 *
 * A client owns exactly one connection to the EGD socket. The protocol carries
 * no request identifiers - responses are matched to requests by their order on
 * the stream alone - so all operations of one client are serialized and one
 * request is in flight at a time; a caller wanting concurrency uses several
 * clients. The lock behind that is robust, so a thread killed mid operation
 * hands the client on rather than wedging it for the process' lifetime.
 *
 * All operations are thread safe and reconnect on their own:
 *
 *  - The connection is established by esdm_egd_client_alloc() and released by
 *    esdm_egd_client_free(). A client whose initial connect failed stays usable
 *    and connects on first use.
 *
 *  - A transfer failing halfway leaves the peer's parser at an unknown offset,
 *    so the connection is dropped and the operation retried once on a fresh
 *    one. A daemon restart between two requests is thus invisible.
 *
 *  - A descriptor inherited across fork() refers to the parent's connection,
 *    which two processes interleaving commands would desynchronize. A fork
 *    handler closes every inherited connection in the child; should the fork
 *    bypass it - a direct clone(2) - the client notices at its next use.
 *
 * Compared to the RPC client this needs nothing but a single Unix domain stream
 * socket, which makes it reachable from places the RPC interface is not, such
 * as a chroot. The price is a legacy protocol that can express neither
 * prediction resistance nor transfers above 255 bytes (split transparently);
 * the ESDM's extensions add both, see esdm_egd_client_get_state().
 *
 * Syscall discipline
 * ------------------
 * Once connected, the operations stay within read(2), write(2), ppoll(2),
 * close(2), getpid(2), getpeername(2), rt_sigprocmask(2), clock_gettime(2) and
 * nanosleep(2) - the set a seccomp confined process is typically still allowed,
 * OpenSSH's pre-auth sandbox being the reference case. send(2)/recv(2) are
 * avoided as they are sendto(2)/recvfrom(2), which that filter answers with
 * SECCOMP_RET_KILL, so MSG_NOSIGNAL is unavailable: a write blocks SIGPIPE for
 * its thread instead, and only once the peer is gone takes the signal off with
 * rt_sigtimedwait(2) - where a reconnect would follow anyway.
 *
 * Connecting needs socket(2) and connect(2), which such a sandbox kills the
 * process for. A client serving a sandboxed process must therefore be connected
 * before the sandbox is entered - and a process that forks into one cannot be
 * served at all, since the fork forces a reconnect.
 */
struct esdm_egd_client;

/**
 * @brief Allocate a client and connect it
 *
 * The connection is established here, which is what a caller serving a
 * sandboxed process needs - connecting is exactly what such a process may no
 * longer do, see the syscall discipline above. Failing to connect is not an
 * allocation failure: the client is handed back usable and every operation
 * retries, so a consumer initialized before the ESDM is up keeps working once
 * the daemon arrives.
 *
 * @param [out] client Allocated client, to be released with
 *		       esdm_egd_client_free()
 * @param [in] socket_path Path of the EGD socket. NULL or the empty string
 *			   selects the path from the ESDM_EGD_SOCKET
 *			   environment variable, and failing that the socket
 *			   path this ESDM was built with.
 * @param [in] timeout_ms Bound in milliseconds on one step - the connection
 *			  setup, or one transfer. Every wait is a poll of its
 *			  own, so this covers the connect as well, which a
 *			  receive timeout cannot. 0 selects a default generous
 *			  enough for a blocking read to wait for a not yet
 *			  operational ESDM; large values are capped.
 *
 * @return 0 on success, < 0 when no client could be allocated - a failure to
 *	   connect is reported through the ESDM logger, not here
 */
int esdm_egd_client_alloc(struct esdm_egd_client **client,
			  const char *socket_path, unsigned int timeout_ms);

/**
 * @brief Close the connection and release the client
 *
 * @param [in] client Client to release, may be NULL
 */
void esdm_egd_client_free(struct esdm_egd_client *client);

/**
 * @brief Path of the EGD socket this client talks to
 *
 * @param [in] client Client to query
 *
 * @return The path, owned by the client
 */
const char *esdm_egd_client_socket_path(const struct esdm_egd_client *client);

/**
 * @brief Obtain random data, waiting for the ESDM to become operational
 *
 * Requests larger than one protocol transfer are split transparently. On
 * failure @buf is cleansed, so a partial transfer can never be mistaken for a
 * complete one.
 *
 * @param [in] client Client to use
 * @param [out] buf Buffer to fill
 * @param [in] buflen Number of bytes to obtain
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_get_random(struct esdm_egd_client *client, uint8_t *buf,
			       size_t buflen);

/**
 * @brief Obtain random data without waiting
 *
 * The ESDM answers with as much data as it can deliver without blocking,
 * which is nothing at all while it is not operational yet. While its DRNGs
 * wait for a reseed, it holds the answer back for up to a second. Use this only where a short
 * answer is acceptable - a seed consumer wants esdm_egd_client_get_random().
 *
 * @param [in] client Client to use
 * @param [out] buf Buffer to fill
 * @param [in] buflen Number of bytes to ask for, at most
 *		      ESDM_EGD_MAX_TRANSFER
 * @param [out] generated Number of bytes actually delivered
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_get_random_nonblock(struct esdm_egd_client *client,
					uint8_t *buf, size_t buflen,
					size_t *generated);

/**
 * @brief Query the amount of entropy the ESDM currently holds
 *
 * @param [in] client Client to use
 * @param [out] entropy_bits Available entropy in bits
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_entropy_count(struct esdm_egd_client *client,
				  uint32_t *entropy_bits);

/**
 * @brief Query the state of the ESDM
 *
 * @param [in] client Client to use
 * @param [out] flags ESDM_EGD_STATE_FLAG_* of esdm_egd_protocol.h
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_get_state_flags(struct esdm_egd_client *client,
				    uint32_t *flags);

/**
 * @brief Extensions of the ESDM to the EGD protocol
 *
 * The functions from here to esdm_egd_client_insert_entropy() use the ESDM's
 * commands of esdm_egd_protocol.h. A peer that does not know a command closes
 * the connection: the function fails with -EPIPE, or with -ECONNRESET while
 * still sending, after its one retry.
 *
 * The privileged commands are carried out for a peer with UID 0 only; any other
 * caller gets -EPERM and the connection stays usable.
 */

/**
 * @brief The state of the ESDM as the get state command reports it
 */
struct esdm_egd_client_state {
	/** ESDM_EGD_STATE_FLAG_* of esdm_egd_protocol.h */
	uint32_t flags;
	/** Entropy of the auxiliary pool in bits */
	uint32_t entropy_count;
	/** Size of the auxiliary pool in bits */
	uint32_t poolsize;
	/** Write wakeup threshold in bits */
	uint32_t write_wakeup;
	/** Maximum time between two reseeds of a DRNG in seconds */
	uint32_t min_reseed_secs;
};

/**
 * @brief Query the state of the ESDM with all of its fields
 *
 * @param [in] client Client to use
 * @param [out] state The state, see struct esdm_egd_client_state
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_get_state(struct esdm_egd_client *client,
			      struct esdm_egd_client_state *state);

/**
 * @brief Obtain random data with prediction resistance, waiting for it
 *
 * As esdm_egd_client_get_random(), but from the prediction resistance DRNG
 * whatever the socket: each request reseeds from the entropy sources first and
 * delivers no more than they produced, so it waits for that entropy.
 *
 * @param [in] client Client to use
 * @param [out] buf Buffer to fill
 * @param [in] buflen Number of bytes to obtain
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_get_random_pr(struct esdm_egd_client *client, uint8_t *buf,
				  size_t buflen);

/**
 * @brief Obtain random data with prediction resistance without waiting
 *
 * As esdm_egd_client_get_random_nonblock(), but from the prediction resistance
 * DRNG whatever the socket.
 *
 * @param [in] client Client to use
 * @param [out] buf Buffer to fill
 * @param [in] buflen Number of bytes to ask for, at most ESDM_EGD_MAX_TRANSFER
 * @param [out] generated Number of bytes actually delivered
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_get_random_pr_nonblock(struct esdm_egd_client *client,
					   uint8_t *buf, size_t buflen,
					   size_t *generated);

/**
 * @brief Obtain random data without waiting for the DRNGs to be fully seeded
 *
 * The semantics of /dev/urandom: the DRNG may not be fully seeded yet. The
 * answer is empty before the ESDM is operational; otherwise it is short only
 * when the DRNG reached its limit without a full reseed, or on an ESDM error.
 *
 * @param [in] client Client to use
 * @param [out] buf Buffer to fill
 * @param [in] buflen Number of bytes to ask for, at most ESDM_EGD_MAX_TRANSFER
 * @param [out] generated Number of bytes actually delivered
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_get_random_unseeded(struct esdm_egd_client *client,
					uint8_t *buf, size_t buflen,
					size_t *generated);

/**
 * @brief Obtain up to ESDM_EGD_MAX_BULK bytes of random data in one transfer
 *
 * Stands for one of the reads that do not wait and is answered as that read,
 * without the limit of 255 bytes per transfer.
 *
 * @param [in] client Client to use
 * @param [in] read_cmd The read it stands for: ESDM_EGD_CMD_READ_NONBLOCK,
 *			ESDM_EGD_CMD_ESDM_PR_READ_NONBLOCK or
 *			ESDM_EGD_CMD_ESDM_READ_UNSEEDED
 * @param [out] buf Buffer to fill
 * @param [in] buflen Number of bytes to ask for, at most ESDM_EGD_MAX_BULK
 * @param [out] generated Number of bytes actually delivered
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_get_random_bulk(struct esdm_egd_client *client,
				    uint8_t read_cmd, uint8_t *buf,
				    size_t buflen, size_t *generated);

/**
 * @brief Obtain the status report of the ESDM as text
 *
 * @param [in] client Client to use
 * @param [out] buf Buffer for the NUL terminated report, cut short if it does
 *		    not fit; ESDM_EGD_MAX_STATUS + 1 bytes hold every report
 * @param [in] buflen Size of the buffer
 *
 * @return 0 on success, -ENODATA when the ESDM could not produce the report,
 *	   < 0 on other errors
 */
int esdm_egd_client_status(struct esdm_egd_client *client, char *buf,
			   size_t buflen);

/**
 * @brief Obtain the status of the ESDM as JSON document
 *
 * @param [in] client Client to use
 * @param [out] buf Buffer for the document, which is NUL terminated.
 *		    ESDM_EGD_MAX_STATUS + 1 bytes hold every document.
 * @param [in] buflen Size of the buffer
 *
 * @return 0 on success, -EMSGSIZE when the document does not fit the buffer -
 *	   nothing is returned then -, -ENODATA when the ESDM could not produce
 *	   it or it exceeds ESDM_EGD_MAX_STATUS, < 0 on other errors
 */
int esdm_egd_client_status_json(struct esdm_egd_client *client, char *buf,
				size_t buflen);

/**
 * @brief Credit entropy to the auxiliary pool (privileged)
 *
 * The counterpart of the RNDADDTOENTCNT ioctl. The ESDM never credits more
 * than the pool can hold.
 *
 * Unlike the other privileged commands, this one is not repeated when the
 * transfer fails after it was sent, as a second one could credit twice: the
 * caller cannot tell then whether the entropy was credited.
 *
 * @param [in] client Client to use
 * @param [in] entropy_bits Entropy to credit in bits
 *
 * @return 0 on success, -EPERM for an unprivileged caller, < 0 on other errors
 */
int esdm_egd_client_add_to_entropy_count(struct esdm_egd_client *client,
					 uint32_t entropy_bits);

/**
 * @brief Set the entropy of the auxiliary pool to zero (privileged)
 *
 * The counterpart of the RNDZAPENTCNT and RNDCLEARPOOL ioctls.
 *
 * @param [in] client Client to use
 *
 * @return 0 on success, -EPERM for an unprivileged caller, < 0 on other errors
 */
int esdm_egd_client_clear_pool(struct esdm_egd_client *client);

/**
 * @brief Have the DRNGs reseeded at their next use (privileged)
 *
 * The counterpart of the RNDRESEEDCRNG ioctl.
 *
 * @param [in] client Client to use
 *
 * @return 0 on success, -EPERM for an unprivileged caller, < 0 on other errors
 */
int esdm_egd_client_reseed(struct esdm_egd_client *client);

/**
 * @brief Set the write wakeup threshold (privileged)
 *
 * The counterpart of /proc/sys/kernel/random/write_wakeup_threshold.
 *
 * @param [in] client Client to use
 * @param [in] bits Threshold in bits
 *
 * @return 0 on success, -EPERM for an unprivileged caller, < 0 on other errors
 */
int esdm_egd_client_set_write_wakeup(struct esdm_egd_client *client,
				     uint32_t bits);

/**
 * @brief Set the maximum time between two reseeds of a DRNG (privileged)
 *
 * The counterpart of /proc/sys/kernel/random/urandom_min_reseed_secs. The ESDM
 * may adjust the value; esdm_egd_client_get_state() reports the one in effect.
 *
 * @param [in] client Client to use
 * @param [in] seconds Time in seconds
 *
 * @return 0 on success, -EPERM for an unprivileged caller, < 0 on other errors
 */
int esdm_egd_client_set_min_reseed_secs(struct esdm_egd_client *client,
					uint32_t seconds);

/**
 * @brief Insert up to ESDM_EGD_MAX_BULK bytes into the auxiliary pool
 *
 * The data is inserted without entropy credit, for every caller, and the ESDM
 * confirms the insertion, unlike esdm_egd_client_write_entropy(). A privileged
 * caller credits entropy to its data with esdm_egd_client_insert_entropy().
 *
 * @param [in] client Client to use
 * @param [in] buf Data to insert, at most ESDM_EGD_MAX_BULK bytes
 * @param [in] buflen Length of the data
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_insert(struct esdm_egd_client *client, const uint8_t *buf,
			   size_t buflen);

/**
 * @brief Insert data into the auxiliary pool and credit entropy to it
 *	  (privileged)
 *
 * esdm_egd_client_insert() and esdm_egd_client_add_to_entropy_count() as one
 * operation on one connection. Called one after the other, they reconnect each
 * on its own: an ESDM restarted in between is credited entropy for data it
 * never received. Here a transfer that fails before the credit was sent
 * repeats data and credit on the fresh connection. A credit that was sent is
 * not repeated, see esdm_egd_client_add_to_entropy_count().
 *
 * A credit of zero goes first, so that an unprivileged caller is refused before
 * any data is inserted.
 *
 * @param [in] client Client to use
 * @param [in] buf Data to insert, of any length
 * @param [in] buflen Length of the data
 * @param [in] entropy_bits Entropy to credit in bits, at most 8 * @buflen
 *
 * @return 0 on success, -EPERM for an unprivileged caller, < 0 on other errors
 */
int esdm_egd_client_insert_entropy(struct esdm_egd_client *client,
				   const uint8_t *buf, size_t buflen,
				   uint32_t entropy_bits);

/**
 * @brief Insert data into the ESDM's auxiliary pool
 *
 * The protocol allows attaching an entropy claim to the data, which the ESDM
 * only honors for a privileged (UID 0) caller. An unprivileged caller passing
 * a non-zero @entropy_bits is not an error - the claim is simply dropped.
 *
 * @param [in] client Client to use
 * @param [in] buf Data to insert, at most ESDM_EGD_MAX_TRANSFER bytes
 * @param [in] buflen Length of the data
 * @param [in] entropy_bits Claimed entropy of the data in bits
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_write_entropy(struct esdm_egd_client *client,
				  const uint8_t *buf, size_t buflen,
				  uint32_t entropy_bits);

/**
 * @brief Query the PID of the daemon serving the socket
 *
 * @param [in] client Client to use
 * @param [out] pid PID reported by the peer
 *
 * @return 0 on success, < 0 on error
 */
int esdm_egd_client_get_pid(struct esdm_egd_client *client, pid_t *pid);

#ifdef __cplusplus
}
#endif

#endif /* ESDM_EGD_CLIENT_H */
