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

#ifndef ESDM_RPC_CLIENT_H
#define ESDM_RPC_CLIENT_H

#include <protobuf-c/protobuf-c.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>
#include <stdbool.h>
#include <time.h>
#include <errno.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief esdm_rpcc_interrupt_func_t - Consumer interrupt function
 *
 * Optional interrupt function which a caller can register. This function
 * allows a consuming application to notify the ESDM library whether it shall
 * interrupt an ongoing RPC connection.
 *
 * Without interruption, a request fails with -ETIMEDOUT after a few seconds
 * of server silence; calls that wait for seeding wait only while it answers.
 *
 * @param [in] interrupt_data This data is opaque to ESDM. It is provided by
 *			      the consuming application when using the different
 *			      *_int functions listed below.
 *
 * @return 0 if no interruption is raised and != 0 for any interruption.
 */
typedef int (*esdm_rpcc_interrupt_func_t)(void *interrupt_data);

/**
 * @brief esdm_rpc_client_connection_t
 *
 * Opaque data structure referencing a client connection.
 */
typedef struct esdm_rpc_client_connection esdm_rpc_client_connection_t;

/******************************************************************************
 * General service handlers
 ******************************************************************************/

/**
 * @brief Set maximum number of online nodes
 *
 * The number of online nodes imply the number of parallel service requests.
 * During initialization of the services with esdm_rpcc_init_unpriv_service
 * and esdm_rpcc_init_priv_service, the memory allowing as many parallel
 * requests to be processed as CPUs are available to be allocated. To limit
 * this, set maximum number of online nodes here.
 *
 * The limit can only be lowered - every call keeps the smaller of the current
 * and the requested value. It must be set before the service is initialized:
 * the connections of an already initialized service are not resized any more,
 * as releasing them would break the callers currently using them.
 *
 * @param [in] nodes Number of maximum online nodes
 *
 * @return 0 on success, < 0 on error
 */
int esdm_rpcc_set_max_online_nodes(uint32_t nodes);

/******************************************************************************
 * Unprivileged ESDM interface
 ******************************************************************************/

/**
 * @brief Check out a client connection handle
 *
 * The service must have been set up with esdm_rpcc_init_unpriv_service before -
 * this call does not establish it and fails with -EFAULT if it was never
 * initialized. Return the handle with esdm_rpcc_put_unpriv_service as soon as
 * the request completed: it is checked out exclusively and blocks another
 * caller from using that connection until then.
 *
 * A thread is handed the connection it checked out last, and the one of the
 * CPU it runs on at its first call. If that connection is checked out or
 * another thread waits for it, the thread is handed another one that is free
 * and that no thread waits for, and keeps it from then on. If there is none,
 * the call waits for the connection it started with.
 *
 * @param [out] rpc_conn Set to the connection handle to be used. The handle
 *			 points into the connection pool of the service and is
 *			 owned by it - do not free it. It stays valid until the
 *			 matching esdm_rpcc_put_unpriv_service.
 * @param [in] int_data Opaque data pointer used when invoking the interrupt
 *			function. This may be NULL.
 *
 * @return 0 on success, < 0 on error (-EFAULT if the service is not
 *	   initialized, -ESHUTDOWN if it is being torn down)
 */
int esdm_rpcc_get_unpriv_service(esdm_rpc_client_connection_t **rpc_conn,
				 void *int_data);

/**
 * @brief Release the client connection handle
 *
 * Release for the next service request.
 *
 * @param [in] rpc_conn Connection handle obtained from
 *			esdm_rpcc_get_unpriv_service. Passing NULL is a no-op,
 *			so an error path may call this unconditionally.
 */
void esdm_rpcc_put_unpriv_service(esdm_rpc_client_connection_t *rpc_conn);

/**
 * @brief Initiate the memory for accessing the unprivileged RPC connection.
 *
 * The call may be issued multiple times within one process, e.g. by an
 * application and a preloaded library independently of each other. The
 * connection is reference counted: only the first call sets it up and it is
 * released once esdm_rpcc_fini_unpriv_service was called as often as this
 * function returned successfully.
 *
 * @param [in] interrupt_func Function pointer invoked to check when the
 *			      operation shall be interrupted. It is only
 *			      registered by the call actually establishing the
 *			      connection.
 *
 * @return 0 on success, < 0 on error
 */
int esdm_rpcc_init_unpriv_service(esdm_rpcc_interrupt_func_t interrupt_func);

/**
 * @brief Drop one reference obtained with esdm_rpcc_init_unpriv_service.
 *
 * All resources around the RPC connection are released once the last reference
 * is dropped. The call is a no-op if no reference is held.
 */
void esdm_rpcc_fini_unpriv_service(void);

/**
 * @brief Release all resources around the RPC connection unconditionally.
 *
 * Unlike esdm_rpcc_fini_unpriv_service, the connection is torn down even while
 * other users hold a reference - their later requests fail with -EFAULT and
 * their fini calls become a no-op. Use this only where the connection must be
 * gone irrespective of the remaining users. A handle checked out with
 * esdm_rpcc_get_unpriv_service is deliberately not freed, so its owner can
 * complete and release it safely.
 */
void esdm_rpcc_force_fini_unpriv_service(void);

/******************************************************************************
 * Privileged ESDM interface
 ******************************************************************************/

/**
 * @brief Check out a client connection handle
 *
 * The service must have been set up with esdm_rpcc_init_priv_service before -
 * this call does not establish it and fails with -EFAULT if it was never
 * initialized. Return the handle with esdm_rpcc_put_priv_service as soon as the
 * request completed: it is checked out exclusively and blocks another caller
 * from using that connection until then.
 *
 * @param [out] rpc_conn Set to the connection handle to be used. The handle
 *			 points into the connection pool of the service and is
 *			 owned by it - do not free it. It stays valid until the
 *			 matching esdm_rpcc_put_priv_service.
 * @param [in] int_data Opaque data pointer used when invoking the interrupt
 *			function. This may be NULL.
 *
 * @return 0 on success, < 0 on error (-EFAULT if the service is not
 *	   initialized, -ESHUTDOWN if it is being torn down)
 */
int esdm_rpcc_get_priv_service(esdm_rpc_client_connection_t **rpc_conn,
			       void *int_data);

/**
 * @brief Release the client connection handle
 *
 * Release for the next service request.
 *
 * @param [in] rpc_conn Connection handle obtained from
 *			esdm_rpcc_get_priv_service. Passing NULL is a no-op, so
 *			an error path may call this unconditionally.
 */
void esdm_rpcc_put_priv_service(esdm_rpc_client_connection_t *rpc_conn);

/**
 * @brief Initiate the memory for accessing the privileged RPC connection.
 *
 * The call may be issued multiple times within one process, e.g. by an
 * application and a preloaded library independently of each other. The
 * connection is reference counted: only the first call sets it up and it is
 * released once esdm_rpcc_fini_priv_service was called as often as this
 * function returned successfully.
 *
 * @param [in] interrupt_func Function pointer invoked to check when the
 *			      operation shall be interrupted. It is only
 *			      registered by the call actually establishing the
 *			      connection.
 *
 * @return 0 on success, < 0 on error
 */
int esdm_rpcc_init_priv_service(esdm_rpcc_interrupt_func_t interrupt_func);

/**
 * @brief Drop one reference obtained with esdm_rpcc_init_priv_service.
 *
 * All resources around the RPC connection are released once the last reference
 * is dropped. The call is a no-op if no reference is held.
 */
void esdm_rpcc_fini_priv_service(void);

/**
 * @brief Release all resources around the RPC connection unconditionally.
 *
 * Unlike esdm_rpcc_fini_priv_service, the connection is torn down even while
 * other users hold a reference - their later requests fail with -EFAULT and
 * their fini calls become a no-op. Use this only where the connection must be
 * gone irrespective of the remaining users. A handle checked out with
 * esdm_rpcc_get_priv_service is deliberately not freed, so its owner can
 * complete and release it safely.
 */
void esdm_rpcc_force_fini_priv_service(void);

/******************************************************************************
 * RPC Service Call APIs
 ******************************************************************************/

/**
 * @brief RPC-version of esdm_status
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * @param [out] buf Buffer to be filled with human-readable status information.
 *		    The string will be NULL-terminated.
 * @param [in] buflen Size of the buffer provided by the caller.
 *
 * A report that does not fit into the buffer is left as far as it got - it
 * stays readable - and reported with -EMSGSIZE rather than passed off as
 * complete.
 *
 * @return: 0 on success, -EMSGSIZE if the report does not fit into the buffer,
 *	    < 0 on other errors (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_status(char *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_status
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_status_int(char *buf, size_t buflen, void *int_data);

/**
 * @brief RPC-version of esdm_status_json
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * A document that does not fit into the buffer is not handed out truncated:
 * one that is cut in half is no JSON document, and a consumer receiving it
 * cannot tell that from what the ESDM meant to send. The buffer is left empty
 * and -EMSGSIZE is returned instead.
 *
 * @param [out] buf Buffer to be filled with the status information rendered as
 *		    a JSON object. The string will be NULL-terminated.
 * @param [in] buflen Size of the buffer provided by the caller.
 *
 * @return: 0 on success, -EMSGSIZE if the document does not fit into the
 *	    buffer, < 0 on other errors (-EINTR means connection was
 *	    interrupted and the caller may try again)
 */
int esdm_rpcc_status_json(char *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_status_json
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_status_json_int(char *buf, size_t buflen, void *int_data);

/**
 * @brief RPC-version of esdm_status_drng_json
 * @param [in] node Node whose DRNG instance is asked for
 * @param [out] buf Buffer to be filled with the DRNG status rendered as a JSON
 * 	object on one line. The string will be NULL-terminated.
 * @param [in] buflen Size of the buffer provided by the caller.
 * @return: 0 on success, -ENODEV if the node has no DRNG instance, -EMSGSIZE if
 * 	the document does not fit into the buffer, < 0 on other errors (-EINTR means
 * 	connection was interrupted and the caller may try again)
 */
int esdm_rpcc_drng_status_json(uint32_t node, char *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_drng_status_json
 */
int esdm_rpcc_drng_status_json_int(uint32_t node, char *buf, size_t buflen,
				   void *int_data);

/**
 * @brief RPC-version of esdm_status_drng_pr_json
 * @param [out] buf Buffer to be filled with the DRNG status rendered as a JSON
 * 	object on one line. The string will be NULL-terminated.
 * @param [in] buflen Size of the buffer provided by the caller.
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 * 	and the caller may try again)
 */
int esdm_rpcc_drng_status_pr_json(char *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_drng_status_pr_json
 */
int esdm_rpcc_drng_status_pr_json_int(char *buf, size_t buflen, void *int_data);

/**
 * @brief RPC-version of esdm_avail_entropy
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * @param [out] entlvl overall available entropy in ESDM server
 *
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_get_ent_lvl(unsigned int *entlvl);

/**
 * @brief See esdm_rpcc_get_ent_lvl
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_get_ent_lvl_int(unsigned int *entlvl, void *int_data);

/**
 * @brief RPC-version of esdm_state_fully_seeded
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * @param [out] fully_seeded true, if ESDM server is fully seeded
 *
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_is_fully_seeded(bool *fully_seeded);

/**
 * @brief See esdm_rpcc_is_fully_seeded
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_is_fully_seeded_int(bool *fully_seeded, void *int_data);

/**
 * @brief RPC-version of esdm_get_random_bytes_full
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * This function blocks until the ESDM is fully seeded.
 *
 * @param [out] buf Buffer to be filled with random bits.
 * @param [in] buflen Size of the buffer to be filled.
 *
 * @return: read data length on success, < 0 on error (-EINTR means connection
 *	    was interrupted and the caller may try again)
 */
ssize_t esdm_rpcc_get_random_bytes_full(uint8_t *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_get_random_bytes_full
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
ssize_t esdm_rpcc_get_random_bytes_full_int(uint8_t *buf, size_t buflen,
					    void *int_data);

/**
 * @brief esdm_rpcc_get_random_bytes_full with a timeout
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * This function blocks until the ESDM is fully seeded.
 *
 * @param [out] buf Buffer to be filled with random bits.
 * @param [in] buflen Size of the buffer to be filled.
 * @param [in] ts maximum timeout after which the waiting will be stopped
 *
 * @return: read data length on success, < 0 on error (-EINTR means connection
 *	    was interrupted and the caller may try again)
 */
ssize_t esdm_rpcc_get_random_bytes_full_timeout(uint8_t *buf, size_t buflen,
						struct timespec *ts);

/**
 * @brief See esdm_rpcc_get_random_bytes_full_timeout
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
ssize_t esdm_rpcc_get_random_bytes_full_timeout_int(uint8_t *buf, size_t buflen,
						    struct timespec *ts,
						    void *int_data);

/**
 * @brief RPC-version of esdm_get_random_bytes_pr
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * This function blocks until the ESDM is fully seeded. It causes a reseed of
 * the ESDM and only returns at most the amount of data equal to the entropy
 * gathered from the entropy sources.
 *
 * @param [out] buf Buffer to be filled with random bits.
 * @param [in] buflen Size of the buffer to be filled.
 *
 * @return: read data length on success, < 0 on error (-EINTR means connection
 *	    was interrupted and the caller may try again)
 */
ssize_t esdm_rpcc_get_random_bytes_pr(uint8_t *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_get_random_bytes_pr
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
ssize_t esdm_rpcc_get_random_bytes_pr_int(uint8_t *buf, size_t buflen,
					  void *int_data);

/**
 * @brief RPC-version of esdm_get_random_bytes
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * The server does not wait for seeding. A nonempty request returns
 * -EOPNOTSUPP while the ESDM is not operational.
 *
 * @param [out] buf Buffer to be filled with random bits.
 * @param [in] buflen Size of the buffer to be filled.
 *
 * @return: read data length on success, short while all DRNGs await their
 *	    reseed, < 0 on error (-EAGAIN if that yields nothing, -EINTR means
 *	    connection was interrupted and the caller may try again)
 */
ssize_t esdm_rpcc_get_random_bytes(uint8_t *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_get_random_bytes
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
ssize_t esdm_rpcc_get_random_bytes_int(uint8_t *buf, size_t buflen,
				       void *int_data);

/**
 * @brief Single attempt of esdm_rpcc_get_random_bytes_full
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * One request to the ESDM server, never waiting for it to become fully
 * seeded. For callers that must not block or that wait their own way (e.g.
 * honoring their own interruption) between attempts.
 *
 * @param [out] buf Buffer to be filled with random bits.
 * @param [in] buflen Size of the buffer to be filled.
 *
 * @return: read data length on success, which may be less than @p buflen,
 *	    -EAGAIN if the ESDM is not fully seeded, < 0 on other errors
 *	    (-EINTR means connection was interrupted and the caller may try
 *	    again)
 */
ssize_t esdm_rpcc_get_random_bytes_full_noblock(uint8_t *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_get_random_bytes_full_noblock
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
ssize_t esdm_rpcc_get_random_bytes_full_noblock_int(uint8_t *buf, size_t buflen,
						    void *int_data);

/**
 * @brief Single attempt of esdm_rpcc_get_random_bytes_pr
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * One request for at most one chunk of prediction resistant data, never
 * waiting for full seeding or for another prediction resistant request.
 *
 * @param [out] buf Buffer to be filled with random bits.
 * @param [in] buflen Size of the buffer to be filled.
 *
 * @return: read data length on success, which may be less than @p buflen,
 *	    -EAGAIN if the ESDM is not fully seeded, busy with another
 *	    prediction resistant request or has no entropy at hand, < 0 on
 *	    other errors (-EINTR means connection was interrupted and the
 *	    caller may try again)
 */
ssize_t esdm_rpcc_get_random_bytes_pr_noblock(uint8_t *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_get_random_bytes_pr_noblock
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
ssize_t esdm_rpcc_get_random_bytes_pr_noblock_int(uint8_t *buf, size_t buflen,
						  void *int_data);

/* Shared by esdm.h and esdm_rpc_client.h. */
#ifndef ESDM_GET_SEED_FLAGS_DEFINED
#define ESDM_GET_SEED_FLAGS_DEFINED
enum esdm_get_seed_flags {
	ESDM_GET_SEED_NONBLOCK = 0x0001, /**< Do not block the call */
	ESDM_GET_SEED_FULLY_SEEDED = 0x0002, /**< DRNG is fully seeded */
};
#endif

/**
 * @brief RPC-version of esdm_get_seed
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * See esdm_get_seed for details.
 *
 * @param [out] buf Buffer to be filled with random bits.
 * @param [in] buflen Size of the buffer to be filled.
 * @param [in] flags Flags information
 *
 * @return: read data length on success, < 0 on error (-EINTR means connection
 *	    was interrupted and the caller may try again)
 */
ssize_t esdm_rpcc_get_seed(uint8_t *buf, size_t buflen, unsigned int flags);

/**
 * @brief See esdm_rpcc_get_seed_int
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
ssize_t esdm_rpcc_get_seed_int(uint8_t *buf, size_t buflen, unsigned int flags,
			       void *int_data);

/**
 * @brief RPC-version of writing data into ESDM auxiliary pool
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * @param [in] data_buf Buffer with data
 * @param [in] data_buf_len Length of data buffer
 *
 * @return: 0 on success, < 0 on error (-ETIMEDOUT also when interrupted once
 *	    the request was sent: the server may have run it, do not repeat it)
 */
int esdm_rpcc_write_data(const uint8_t *data_buf, size_t data_buf_len);

/**
 * @brief See esdm_rpcc_write_data
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_write_data_int(const uint8_t *data_buf, size_t data_buf_len,
			     void *int_data);

/******************************************************************************
 * IOCTL handlers
 ******************************************************************************/
/**
 * @brief RNDGETENTCNT IOCTL
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_rnd_get_ent_cnt(unsigned int *entcnt);

/**
 * @brief See esdm_rpcc_rnd_get_ent_cnt
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_rnd_get_ent_cnt_int(unsigned int *entcnt, void *int_data);

/**
 * @brief RNDADDTOENTCNT IOCTL
 *
 * This call uses the privileged RPC endpoint of the ESDM server. It therefore
 * can only be used by a user that can open the privileged Unix domain socket.
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-ETIMEDOUT also when interrupted once
 *	    the request was sent: the server may have run it, do not repeat it)
 */
int esdm_rpcc_rnd_add_to_ent_cnt(unsigned int entcnt);

/**
 * @brief See esdm_rpcc_rnd_add_to_ent_cnt
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_rnd_add_to_ent_cnt_int(unsigned int entcnt, void *int_data);

/**
 * @brief RNDADDENTROPY IOCTL
 *
 * This call uses the privileged RPC endpoint of the ESDM server. It therefore
 * can only be used by a user that can open the privileged Unix domain socket.
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-ETIMEDOUT also when interrupted once
 *	    the request was sent: the server may have run it, do not repeat it)
 */
int esdm_rpcc_rnd_add_entropy(const uint8_t *entropy_buf,
			      size_t entropy_buf_len, uint32_t entropy_cnt);

/**
 * @brief See esdm_rpcc_rnd_add_entropy
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_rnd_add_entropy_int(const uint8_t *entropy_buf,
				  size_t entropy_buf_len, uint32_t entropy_cnt,
				  void *int_data);

/**
 * @brief RNDCLEARPOOL / RNDZAPENTCNT IOCTL
 *
 * This call uses the privileged RPC endpoint of the ESDM server. It therefore
 * can only be used by a user that can open the privileged Unix domain socket.
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-ETIMEDOUT also when interrupted once
 *	    the request was sent: the server may have run it, do not repeat it)
 */
int esdm_rpcc_rnd_clear_pool(void);

/**
 * @brief See esdm_rpcc_rnd_clear_pool
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_rnd_clear_pool_int(void *int_data);

/**
 * @brief RNDRESEEDCRNG IOCTL
 *
 * This call uses the privileged RPC endpoint of the ESDM server. It therefore
 * can only be used by a user that can open the privileged Unix domain socket.
 *
 * NOTE: The requirement for the privilege is kept to be ABI-compliant to the
 *	 Linux kernel /dev/random IOCTL. Yet, a reseed is triggered also with
 *	 esdm_rpcc_write_data() which can be called by any user.
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-ETIMEDOUT also when interrupted once
 *	    the request was sent: the server may have run it, do not repeat it)
 */
int esdm_rpcc_rnd_reseed_crng(void);

/**
 * @brief See esdm_rpcc_rnd_reseed_crng
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_rnd_reseed_crng_int(void *int_data);

/******************************************************************************
 * /proc handlers
 ******************************************************************************/

/**
 * @brief poolsize /proc handler
 *
 * The call returns the poolsize of the ESDM that can be filled by callers
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_get_poolsize(unsigned int *poolsize);

/**
 * @brief See esdm_rpcc_get_poolsize
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_get_poolsize_int(unsigned int *poolsize, void *int_data);

/**
 * @brief write_wakeup_thresh /proc read handler
 *
 * The call returns the write_wakeup_thresh of the ESDM
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_get_write_wakeup_thresh(unsigned int *write_wakeup_thresh);

/**
 * @brief See esdm_rpcc_get_write_wakeup_thresh
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_get_write_wakeup_thresh_int(unsigned int *write_wakeup_thresh,
					  void *int_data);

/**
 * @brief write_wakeup_thresh /proc write handler
 *
 * The call sets the write_wakeup_thresh of the ESDM to the given bit value
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_set_write_wakeup_thresh(unsigned int write_wakeup_thresh);

/**
 * @brief See esdm_rpcc_set_write_wakeup_thresh
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_set_write_wakeup_thresh_int(unsigned int write_wakeup_thresh,
					  void *int_data);

/**
 * @brief urandom_min_reseed_secs /proc read handler
 *
 * The call returns the urandom_min_reseed_secs of the ESDM
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_get_min_reseed_secs(unsigned int *seconds);

/**
 * @brief See urandom_min_reseed_secs
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_get_min_reseed_secs_int(unsigned int *seconds, void *int_data);

/**
 * @brief urandom_min_reseed_secs /proc write handler
 *
 * The call sets the urandom_min_reseed_secs of the ESDM to the given bit value
 * where zero asks for a reseed before every request
 *
 * See random(4) for documentation.
 *
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_set_min_reseed_secs(unsigned int seconds);

/**
 * @brief See esdm_rpcc_set_min_reseed_secs
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_set_min_reseed_secs_int(unsigned int seconds, void *int_data);

/******************************************************************************
 * entropy source specific handlers
 ******************************************************************************/

/**
 * @brief State a self test is in
 */
enum esdm_rpcc_selftest_state {
	/** The test has not run */
	esdm_rpcc_selftest_undone = 0,
	/** The test passed */
	esdm_rpcc_selftest_passed = 1,
	/** The test failed */
	esdm_rpcc_selftest_failed = 2,
};

/**
 * @brief Outcome of a self test run - see esdm_rpcc_selftest
 */
struct esdm_rpcc_selftest_result {
	/** State of the self tests of the hash and the DRNG */
	enum esdm_rpcc_selftest_state crypto_state;
	/** State of the self tests of the entropy sources */
	enum esdm_rpcc_selftest_state es_state;
	/** Number of entropy sources the pass tested */
	uint32_t es_sources;
	/** Number of entropy sources that failed their self test */
	uint32_t es_failures;
};

/**
 * @brief Run the self tests of the ESDM server now and report the outcome
 * @param [out] result Outcome of the run, or NULL if only the verdict below is
 * 	of interest. It is filled in on error too, then with what the server
 * 	reported or with the undone states if nothing was received.
 * @return: 0 if every self test passed and the ESDM hands out random bits, < 0
 * 	otherwise - the error of the failing test, -EOPNOTSUPP where an earlier self
 * 	test failed and still holds the output back, -ETIMEDOUT also when
 * 	interrupted once the request was sent (the tests may have run)
 */
int esdm_rpcc_selftest(struct esdm_rpcc_selftest_result *result);

/**
 * @brief Set the entropy rate of an entropy source - servers built in test
 *	mode or with buildtype=debug only
 *
 * It takes entropy away from the ESDM, e.g. to check that the output stops
 * once no source is credited any more.
 *
 * @param [in] es Name of the entropy source as the status reports it, case
 *	insensitive, or "all" for every source but the auxiliary pool
 * @param [in] rate Entropy rate in bits per 256 data bits, capped by the ESDM
 * @return: 0 on success, -EINVAL for an unknown entropy source, -EOPNOTSUPP
 *	from a server built neither in test mode nor with buildtype=debug,
 *	-EPERM without root, -EINTR where the connection was interrupted and
 *	the caller may try again
 */
int esdm_rpcc_set_es_rate(const char *es, uint32_t rate);

/**
 * @brief See esdm_rpcc_set_es_rate
 */
int esdm_rpcc_set_es_rate_int(const char *es, uint32_t rate, void *int_data);

/**
 * @brief See esdm_rpcc_selftest
 */
int esdm_rpcc_selftest_int(struct esdm_rpcc_selftest_result *result,
			   void *int_data);

/**
 * @brief RPC-version of esdm_jent_status
 *
 * This call uses the unprivileged RPC endpoint of the ESDM server. It therefore
 * can be invoked by any user.
 *
 * @param [out] buf Buffer to be filled with human-readable status information.
 *		    The string will be NULL-terminated.
 * @param [in] buflen Size of the buffer provided by the caller.
 *
 * @return: 0 on success, < 0 on error (-EINTR means connection was interrupted
 *	    and the caller may try again)
 */
int esdm_rpcc_jent_status(char *buf, size_t buflen);

/**
 * @brief See esdm_rpcc_jent_status
 *
 * The function allows specifying an interrupt callback data structure that
 * is used when invoking the interrupt check function registered with
 * esdm_rpcc_init_priv_service / esdm_rpcc_init_unpriv_service
 */
int esdm_rpcc_jent_status_int(char *buf, size_t buflen, void *int_data);

/**
 * @brief Invoke a function up to 5 times if EINTR was returned
 *
 * This macro is intended to be used with the RPC calls above to repeat a call
 * when the connection cannot be initially established.
 */
#define esdm_invoke(x)                                                         \
	do {                                                                   \
		unsigned int __ctr = 0;                                        \
                                                                               \
		do {                                                           \
			ret = x;                                               \
		} while (ret == -EINTR && __ctr++ < 5);                        \
	} while (0)

#ifdef __cplusplus
}
#endif

#endif /* ESDM_RPC_CLIENT_H */
