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

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/shm.h>
#include <unistd.h>

#include "esdm_rpc_service.h"
#include "helper.h"
#include "esdm_logger.h"
#include "mutex_w.h"
#include "ret_checkers.h"
#include "test_pertubation.h"

uint32_t seed_entropy[7];
atomic_int seed_entropy_ptr = -1;

void esdm_test_seed_entropy(uint32_t ent)
{
	int idx = atomic_fetch_add(&seed_entropy_ptr, 1) + 1;

	if (idx < 0 || idx >= (int)ARRAY_SIZE(seed_entropy))
		return;

	seed_entropy[idx] = ent;
}

/******************************************************************************/

static atomic_uint jent_fail_sync_reads = 0;
static atomic_uint cpu_fail_reads = 0;
static atomic_uint drng_fail_seeds = 0;

/* Count @left down: true while it was above 0 */
static bool esdm_test_countdown(atomic_uint *left)
{
	unsigned int n = atomic_load(left);

	while (n) {
		if (atomic_compare_exchange_weak(left, &n, n - 1))
			return true;
	}

	return false;
}

void esdm_test_jent_fail_sync_reads(unsigned int reads)
{
	atomic_store(&jent_fail_sync_reads, reads);
}

bool esdm_test_jent_sync_read_fails(void)
{
	return esdm_test_countdown(&jent_fail_sync_reads);
}

void esdm_test_cpu_fail_reads(unsigned int reads)
{
	atomic_store(&cpu_fail_reads, reads);
}

bool esdm_test_cpu_read_fails(void)
{
	return esdm_test_countdown(&cpu_fail_reads);
}

void esdm_test_drng_fail_seeds(unsigned int ops)
{
	atomic_store(&drng_fail_seeds, ops);
}

bool esdm_test_drng_seed_fails(void)
{
	return esdm_test_countdown(&drng_fail_seeds);
}

/******************************************************************************/

static int disable_fallback = 0;

void esdm_test_disable_fallback(int disable)
{
	disable_fallback = disable;
}

int esdm_test_fallback_fd(int fd)
{
	if (fd < 0 || !disable_fallback)
		return fd;

	return -1;
}

/******************************************************************************/

/* Added to by every RPC thread of servers and clients, read by tests */
struct esdm_test_shm_status {
	atomic_size_t rpc_data_client_written;
	atomic_size_t rpc_data_server_written;
};

static struct esdm_test_shm_status *esdm_test_shm_status = NULL;
static int esdm_test_shmid = -1;

/*
 * The segment is a process-global singleton with several independent users -
 * the privileged and unprivileged RPC client services, the server and the test
 * environments all init and fini it on their own. Without a reference count the
 * first fini removes the IPC object while the others still write to it through
 * esdm_test_shm_status. The lock is needed on top, as
 * esdm_rpcc_init_service() calls the init under the connection lock while
 * esdm_rpcc_fini_service() calls the fini outside of it.
 */
static uint32_t esdm_test_shm_status_ref = 0;
static DEFINE_MUTEX_W_UNLOCKED(esdm_test_shm_status_lock);

#define ESDM_TEST_SHM_NAME "/"
#define ESDM_TEST_SHM_STATUS 99887766

static void esdm_test_shm_status_delete_shm(void)
{
	if (esdm_test_shm_status) {
		shmdt(esdm_test_shm_status);
		esdm_test_shm_status = NULL;
	}

	if (esdm_test_shmid >= 0) {
		shmctl(esdm_test_shmid, IPC_RMID, NULL);
		esdm_test_shmid = -1;
	}
}

static int esdm_test_shm_status_create_shm(void)
{
	int errsv, create_shm;
	void *tmp;
	key_t key = esdm_ftok(ESDM_TEST_SHM_NAME, ESDM_TEST_SHM_STATUS);
	int ret = 0;

	if (esdm_test_shm_status)
		return 0;

	esdm_test_shmid = shmget(key, sizeof(struct esdm_test_shm_status),
				 S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP |
					 S_IROTH | S_IWOTH);
	create_shm = (errno == ENOENT) ? 1 : 0;

	if (esdm_test_shmid >= 0) {
		struct shmid_ds buf;

		if (shmctl(esdm_test_shmid, IPC_STAT, &buf) < 0) {
			errsv = errno;
			esdm_test_shm_status_delete_shm();
			return -errsv;
		}

		if (buf.shm_nattch == 0) {
			esdm_test_shm_status_delete_shm();
			create_shm = 1;
		}
	}

	if (esdm_test_shmid < 0) {
		if (create_shm) {
			esdm_test_shmid =
				shmget(key, sizeof(struct esdm_test_shm_status),
				       IPC_CREAT | S_IRUSR | S_IWUSR | S_IRGRP |
					       S_IWGRP | S_IROTH | S_IWOTH);
			errsv = errno;

			if (esdm_test_shmid >= 0) {
				esdm_test_shm_status_reset();
				esdm_logger(
					LOGGER_DEBUG, LOGGER_C_ANY,
					"ESDM test shared memory segment created\n");
			}
		}
		if (esdm_test_shmid < 0) {
			errsv = errno;
			esdm_logger(
				LOGGER_ERR, LOGGER_C_ANY,
				"ESDM test shared memory segment creation failed: %s\n",
				strerror(errsv));
			ret = -errsv;
			goto out;
		}
	}

	tmp = shmat(esdm_test_shmid, NULL, 0);
	if (tmp == (void *)-1) {
		errsv = errno;
		esdm_logger(
			LOGGER_ERR, LOGGER_C_ANY,
			"Attaching to ESDM shared memory segment failed: %s\n",
			strerror(errsv));
		esdm_test_shm_status_delete_shm();
		return -errsv;
	}
	esdm_test_shm_status = tmp;

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
		    "ESDM test shared memory segment initialized\n");

out:
	return ret;
}

void esdm_test_shm_status_reset(void)
{
	if (!esdm_test_shm_status)
		return;

	esdm_test_shm_status->rpc_data_client_written = 0;
	esdm_test_shm_status->rpc_data_server_written = 0;
}

int esdm_test_shm_status_init(void)
{
	int ret = 0;

	mutex_w_lock(&esdm_test_shm_status_lock);

	/* Only the first user attaches, everybody else just takes a reference. */
	if (!esdm_test_shm_status_ref) {
		ret = esdm_test_shm_status_create_shm();
		if (ret)
			goto out;
	}

	esdm_test_shm_status_ref++;

out:
	mutex_w_unlock(&esdm_test_shm_status_lock);
	return ret;
}

void esdm_test_shm_status_fini(void)
{
	mutex_w_lock(&esdm_test_shm_status_lock);

	/* Detach only once the last user is gone. */
	if (esdm_test_shm_status_ref && !--esdm_test_shm_status_ref)
		esdm_test_shm_status_delete_shm();

	mutex_w_unlock(&esdm_test_shm_status_lock);
}

void esdm_test_shm_status_add_rpc_client_written(size_t written)
{
	if (esdm_test_shm_status)
		esdm_test_shm_status->rpc_data_client_written += written;
}

size_t esdm_test_shm_status_get_rpc_client_written(void)
{
	if (esdm_test_shm_status)
		return esdm_test_shm_status->rpc_data_client_written;
	return 0;
}

void esdm_test_shm_status_add_rpc_server_written(size_t written)
{
	if (esdm_test_shm_status)
		esdm_test_shm_status->rpc_data_server_written += written;
}

size_t esdm_test_shm_status_get_rpc_server_written(void)
{
	if (esdm_test_shm_status)
		return esdm_test_shm_status->rpc_data_server_written;
	return 0;
}
