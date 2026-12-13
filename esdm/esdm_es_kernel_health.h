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

#ifndef _ESDM_ES_KERNEL_HEALTH_H
#define _ESDM_ES_KERNEL_HEALTH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esdm_es_ioctl.h"

/*
 * SP800-90B health test state of an entropy source of the kernel module
 * esdm_es, as reported with ESDM_IRQ_HEALTH / ESDM_SCHED_HEALTH: the error
 * status of SP800-90B section 4.3 requirement 2, the ESDM being the consuming
 * application.
 *
 * @known: the module reported a state; false before that or without the IOCTL
 * @unsupported: no such IOCTL, not issued again on this descriptor
 * @state: ESDM_ES_HEALTH_*, valid if @known
 * @failures: health test failures since module load, valid if @known
 */
struct esdm_kernel_health {
	bool known;
	bool unsupported;
	uint32_t state;
	uint32_t failures;
};

/* Forget the state: the descriptor of the module was closed or opened */
void esdm_kernel_health_reset(struct esdm_kernel_health *health);

/*
 * Take a reported state and log what changed - a failure, the permanent
 * failure, the return to operation - each once.
 *
 * @return true if the state or the number of failures changed
 */
bool esdm_kernel_health_update(struct esdm_kernel_health *health,
			       uint32_t state, uint32_t failures,
			       const char *name);

/*
 * Read the state with the IOCTL @ioctl_cmd on @fd and take it with
 * esdm_kernel_health_update(). Without the IOCTL the state stays unknown.
 */
void esdm_kernel_health_poll(struct esdm_kernel_health *health, int fd,
			     unsigned long ioctl_cmd, const char *name);

/* The name of a state in the status, NULL for an unknown value */
const char *esdm_kernel_health_state_name(uint32_t state);

/*
 * Write the ->state_json of the entropy source: the JSON object @kernel_json of
 * the module, plus health_state, health_test_failures and permanent_failure
 * (the latter two as for the eBPF entropy sources). With an unknown state, or a
 * @kernel_json that is no JSON object, the result is @kernel_json.
 */
void esdm_kernel_health_state_json(const struct esdm_kernel_health *health,
				   const char *kernel_json, char *buf,
				   size_t buflen);

#endif /* _ESDM_ES_KERNEL_HEALTH_H */
