/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * IOCTL interface of /dev/esdm_es
 *
 * The ABI between the kernel module esdm_es (kernel/esdm_es) and the
 * interrupt and scheduler entropy sources of the ESDM (esdm/esdm_es_irq.c,
 * esdm/esdm_es_sched.c), included by both.
 *
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
 */

#ifndef _ESDM_ES_IOCTL_H
#define _ESDM_ES_IOCTL_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define ESDMIO 0xE0

/*
 * The entropy buffer read by ESDM_IRQ_ENT_BUF / ESDM_SCHED_ENT_BUF holds the
 * seed size the module is built for, and its size is part of the IOCTL
 * number: the ESDM asks for the size with ESDM_*_ENT_BUF_SIZE and reads with
 * the IOCTL of the entropy buffer of that size, ESDM_*_ENT_BUF_IOCTL(type).
 */

/* IRQ ES: return available entropy */
#define ESDM_IRQ_AVAIL_ENTROPY _IOR(ESDMIO, 0x00, __u32)

/* IRQ ES: return size of entropy buffer struct and ES number */
#define ESDM_IRQ_ENT_BUF_SIZE _IOR(ESDMIO, 0x01, __u32[2])

/* IRQ ES: read entropy value into the entropy buffer @type */
#define ESDM_IRQ_ENT_BUF_IOCTL(type) _IOR(ESDMIO, 0x02, type)

/*
 * IRQ ES: configure the entropy source with two 32-bit words:
 *
 * 1. A bit field of
 *	ESDM_ES_MGR_RESET_BIT: reset the entropy source, discarding the events
 *	  it collected so far.
 *	ESDM_ES_MGR_REQ_BITS_MASK: the entropy in bits a read of the entropy
 *	  buffer asks for - 0 leaves it unchanged, any other value has to be
 *	  one of the seed sizes of esdm_seed_sizes.h:
 *	  ESDM_DRNG_SECURITY_STRENGTH_BITS, with ESDM_OVERSAMPLE_ES_BITS added
 *	  or not, or ESDM_DRNG_INIT_SEED_SIZE_BITS. The mask holds 511 at most.
 *	The other bits are ignored.
 * 2. The entropy rate: the number of events credited with 256 bits of
 *    entropy - 0 leaves it unchanged. The module keeps it from going below
 *    the rate it was loaded with, so it never credits more entropy than that;
 *    0xffffffff credits none.
 *
 * A requested entropy that is none of the seed sizes fails with -EINVAL
 * before anything is carried out, the reset included.
 *
 * The requested entropy and the entropy rate belong to the file descriptor
 * they are set on, which starts out with ESDM_DRNG_INIT_SEED_SIZE_BITS and the
 * rate the module was loaded with. The available entropy, the entropy buffer
 * and the status read on a descriptor follow its settings, whatever those of
 * other descriptors are. The events collected are shared by all descriptors:
 * what one of them reads is gone for the others, and the reset discards them
 * for every descriptor.
 */
#define ESDM_IRQ_CONF _IOW(ESDMIO, 0x03, __u32[2])

/* 0x04: the status text of the IRQ ES, gone */

/* SCHED ES: return available entropy */
#define ESDM_SCHED_AVAIL_ENTROPY _IOR(ESDMIO, 0x05, __u32)

/* SCHED ES: return size of entropy buffer struct and ES number */
#define ESDM_SCHED_ENT_BUF_SIZE _IOR(ESDMIO, 0x06, __u32[2])

/* SCHED ES: read entropy value into the entropy buffer @type */
#define ESDM_SCHED_ENT_BUF_IOCTL(type) _IOR(ESDMIO, 0x07, type)

/*
 * SCHED ES: configure entropy source with the same protocol as
 * ESDM_IRQ_CONF
 */
#define ESDM_SCHED_CONF _IOW(ESDMIO, 0x08, __u32[2])

/* 0x09: the status text of the SCHED ES, gone */

/*
 * IRQ / SCHED ES: read status information as a JSON object, which the ESDM
 * server embeds in its JSON status document
 */
#define ESDM_IRQ_STATUS_JSON _IOR(ESDMIO, 0x0a, char[500])
#define ESDM_SCHED_STATUS_JSON _IOR(ESDMIO, 0x0b, char[500])

/*
 * System events the module reports to the ESDM, each as the number of times
 * it occurred since the module was loaded:
 *
 * ESDM_ES_EVENT_VM_GENERATION: the VM generation changed - a snapshot was
 *	restored or a clone started -, as the kernel announces it to random.c
 *	(CONFIG_VMGENID). Every state that was in memory before exists a
 *	second time: the ESDM discards its entropy and seeds its DRNGs anew.
 * ESDM_ES_EVENT_SUSPEND: the system is about to suspend or hibernate.
 * ESDM_ES_EVENT_RESUME: the system resumed from suspend or hibernation, or
 *	was restored from a hibernation image: the ESDM reseeds its DRNGs.
 * ESDM_ES_EVENT_SHUTDOWN: the system restarts, halts or powers off.
 *
 * ESDM_ES_EVENTS reads ESDM_ES_EVENTS_WORDS 32-bit words: a bit mask of the
 * events this kernel reports - bit n for event n; without CONFIG_VMGENID, the
 * VM generation is not among them - followed by the count of each event. The
 * module increments a count after it reset its own entropy sources for the
 * event, so entropy read after a new count was collected after the event.
 *
 * The IOCTL does not depend on the entropy sources the module is built with,
 * and works with none of them. poll() reports the descriptor readable while
 * a count differs from the one this IOCTL last returned on the descriptor - a
 * descriptor that never read them starts out with the counts at its open.
 */
#define ESDM_ES_EVENT_VM_GENERATION 0
#define ESDM_ES_EVENT_SUSPEND 1
#define ESDM_ES_EVENT_RESUME 2
#define ESDM_ES_EVENT_SHUTDOWN 3
#define ESDM_ES_EVENT_LAST 4
#define ESDM_ES_EVENTS_WORDS (1 + ESDM_ES_EVENT_LAST)
#define ESDM_ES_EVENTS _IOR(ESDMIO, 0x0c, __u32[ESDM_ES_EVENTS_WORDS])

/*
 * IRQ / SCHED ES: read the state of the SP800-90B health tests of the entropy
 * source, the error status SP800-90B section 4.3 requirement 2 has the
 * entropy source notify to the consuming application, as
 * ESDM_ES_HEALTH_WORDS 32-bit words:
 *
 * 1. The state:
 *	ESDM_ES_HEALTH_DISABLED: the health tests do not run - the kernel is
 *	  not booted with fips=1, or the module found no high-resolution
 *	  timer. No start-up test gates the output.
 *	ESDM_ES_HEALTH_STARTUP: the start-up test has not passed yet and no
 *	  health test has failed. The entropy source delivers no entropy.
 *	ESDM_ES_HEALTH_OPERATIONAL: the start-up test has passed.
 *	ESDM_ES_HEALTH_FAILURE: an intermittent failure - a health test
 *	  failed, at start-up or at runtime, and the start-up test it
 *	  restarted has not passed yet. The entropy source delivers no
 *	  entropy until it has.
 *	ESDM_ES_HEALTH_PERMANENT_FAILURE: a health test failed permanently.
 *	  The entropy source delivers no entropy until the module is loaded
 *	  again.
 * 2. The number of health test failures since the module was loaded, the
 *    permanent ones included. It tells of a failure the entropy source
 *    recovered from between two reads of the state.
 *
 * A module that does not have these IOCTLs fails them with ENOTTY: the
 * state is unknown then. Values of the state beyond the ones above are
 * reserved.
 */
#define ESDM_ES_HEALTH_DISABLED 0
#define ESDM_ES_HEALTH_STARTUP 1
#define ESDM_ES_HEALTH_OPERATIONAL 2
#define ESDM_ES_HEALTH_FAILURE 3
#define ESDM_ES_HEALTH_PERMANENT_FAILURE 4
#define ESDM_ES_HEALTH_WORDS 2
#define ESDM_IRQ_HEALTH _IOR(ESDMIO, 0x0d, __u32[ESDM_ES_HEALTH_WORDS])
#define ESDM_SCHED_HEALTH _IOR(ESDMIO, 0x0e, __u32[ESDM_ES_HEALTH_WORDS])

/* Size of the buffer the JSON status IOCTLs report into */
#define ESDM_STATUS_JSON_BUFLEN 500

/* The bits of the first word of ESDM_IRQ_CONF / ESDM_SCHED_CONF */
/* low 9 bits - can request 511 bits of entropy at most */
#define ESDM_ES_MGR_REQ_BITS_MASK 0x1ff
#define ESDM_ES_MGR_RESET_BIT 0x80000000

#endif /* _ESDM_ES_IOCTL_H */
