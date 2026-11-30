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
 * The state of the SP800-90B health tests of an entropy source of the kernel
 * module esdm_es - the interrupt and the scheduler entropy source - as the
 * module reports it with ESDM_IRQ_HEALTH / ESDM_SCHED_HEALTH: the error
 * status of SP800-90B section 4.3 requirement 2, of which the ESDM is the
 * consuming application.
 *
 * @known: the module reported a state. False until the first report and for
 *	   a module that does not have the IOCTL: the ESDM then knows what it
 *	   knew before the IOCTL existed, the entropy the source delivers.
 * @unsupported: the module does not have the IOCTL, which is not issued
 *		 again on this descriptor.
 * @state: ESDM_ES_HEALTH_*, valid if @known
 * @failures: health test failures since the module was loaded, valid if
 *	      @known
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
 * Take a state the module reported and log what changed since the last one:
 * a failure, the permanent failure, the return to operation - each once, not
 * with every report.
 *
 * @return true if the state or the number of failures changed
 */
bool esdm_kernel_health_update(struct esdm_kernel_health *health,
			       uint32_t state, uint32_t failures,
			       const char *name);

/*
 * Read the state from the module with the IOCTL @ioctl_cmd on @fd and take
 * it with esdm_kernel_health_update(). A module without the IOCTL leaves the
 * state unknown.
 */
void esdm_kernel_health_poll(struct esdm_kernel_health *health, int fd,
			     unsigned long ioctl_cmd, const char *name);

/* The name of a state in the status, NULL for a value this ESDM does not know */
const char *esdm_kernel_health_state_name(uint32_t state);

/*
 * Write the ->state_json of the entropy source: the JSON object @kernel_json
 * the module rendered, with the members health_state, health_test_failures
 * and permanent_failure added if the state is known. The latter two have the
 * names and the meaning of the eBPF entropy sources. With an unknown state,
 * or a @kernel_json that is no JSON object, the result is @kernel_json.
 */
void esdm_kernel_health_state_json(const struct esdm_kernel_health *health,
				   const char *kernel_json, char *buf,
				   size_t buflen);

#endif /* _ESDM_ES_KERNEL_HEALTH_H */
