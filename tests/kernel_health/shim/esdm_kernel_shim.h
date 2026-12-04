/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
 *
 * The kernel interfaces that kernel/esdm_es/esdm_health.c and the headers it
 * includes use, for a build of that very file in user space: the health tests
 * of the kernel module esdm_es then run on time stamp sequences with known
 * results (esdm_es_health_test.c).
 *
 * The headers of shim/linux stand for the <linux/...> headers the file
 * includes and all lead here. What is defined here has the semantics of the
 * kernel as far as one thread can observe them:
 *
 * - atomic_t operations are the atomic builtins of the compiler, the memory
 *   barriers are full barriers.
 * - There is one CPU: a per-CPU variable is a variable.
 * - irq_work_queue() runs the work at once instead of after the event. The
 *   kernel thereby merges the messages of events that fail before the work
 *   runs; here, every failure prints its message, which the test counts.
 * - The pr_*() functions and panic() hand their message to the test.
 *   panic() returns, which it does not in the kernel: the test thereby sees
 *   what the health tests do with the events until the panic.
 * - fips_enabled, the flag of the kernel booted with fips=1, is set by the
 *   test.
 *
 * The functions of the module that esdm_health.c calls are declared by the
 * headers of the module and defined by the test: esdm_reset_state() and
 * esdm_enforce_panic_on_permanent_health_failure().
 */

#ifndef _ESDM_KERNEL_SHIM_H
#define _ESDM_KERNEL_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define U32_MAX UINT32_MAX

#define __init
#define unlikely(x) __builtin_expect(!!(x), 0)
#define ____cacheline_aligned_in_smp __attribute__((__aligned__(64)))

/* <linux/slab.h>: only for ESDM_KCAPI_ALIGN, which the file does not use */
#define ARCH_KMALLOC_MINALIGN __alignof__(unsigned long long)

/* <linux/minmax.h>, <linux/math64.h> */
#define min_t(type, a, b) ((type)(a) < (type)(b) ? (type)(a) : (type)(b))

static inline u64 div_u64(u64 dividend, u32 divisor)
{
	return dividend / divisor;
}

/* <linux/compiler.h> */
#define READ_ONCE(x) __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define WRITE_ONCE(x, val) __atomic_store_n(&(x), (val), __ATOMIC_RELAXED)

/* <linux/atomic.h> */
typedef struct {
	int counter;
} atomic_t;

#define ATOMIC_INIT(i) { (i) }

static inline int atomic_read(const atomic_t *v)
{
	return __atomic_load_n(&v->counter, __ATOMIC_SEQ_CST);
}

static inline int atomic_read_acquire(const atomic_t *v)
{
	return __atomic_load_n(&v->counter, __ATOMIC_SEQ_CST);
}

static inline void atomic_set(atomic_t *v, int i)
{
	__atomic_store_n(&v->counter, i, __ATOMIC_SEQ_CST);
}

static inline void atomic_inc(atomic_t *v)
{
	__atomic_add_fetch(&v->counter, 1, __ATOMIC_SEQ_CST);
}

static inline void atomic_dec(atomic_t *v)
{
	__atomic_sub_fetch(&v->counter, 1, __ATOMIC_SEQ_CST);
}

static inline int atomic_add_return_relaxed(int i, atomic_t *v)
{
	return __atomic_add_fetch(&v->counter, i, __ATOMIC_SEQ_CST);
}

static inline int atomic_inc_return_relaxed(atomic_t *v)
{
	return atomic_add_return_relaxed(1, v);
}

/* @return true if the result is zero */
static inline bool atomic_dec_and_test(atomic_t *v)
{
	return !__atomic_sub_fetch(&v->counter, 1, __ATOMIC_SEQ_CST);
}

/* @return the old value */
static inline int atomic_xchg(atomic_t *v, int new)
{
	return __atomic_exchange_n(&v->counter, new, __ATOMIC_SEQ_CST);
}

/* @return the old value, which is @old if the exchange took place */
static inline int atomic_cmpxchg(atomic_t *v, int old, int new)
{
	__atomic_compare_exchange_n(&v->counter, &old, new, false,
				    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
	return old;
}

/*
 * Decrement unless the result is negative.
 *
 * @return the old value minus one, also if it was not stored
 */
static inline int atomic_dec_if_positive(atomic_t *v)
{
	int old = atomic_read(v), dec;

	do {
		dec = old - 1;
		if (dec < 0)
			break;
	} while (!__atomic_compare_exchange_n(&v->counter, &old, dec, false,
					      __ATOMIC_SEQ_CST,
					      __ATOMIC_SEQ_CST));

	return dec;
}

#define smp_mb__after_atomic() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#define smp_mb__before_atomic() __atomic_thread_fence(__ATOMIC_SEQ_CST)

/* <linux/bitops.h> */
static inline void set_bit(unsigned int nr, unsigned long *addr)
{
	__atomic_or_fetch(addr, 1UL << nr, __ATOMIC_SEQ_CST);
}

static inline bool test_bit(unsigned int nr, const unsigned long *addr)
{
	return !!(__atomic_load_n(addr, __ATOMIC_SEQ_CST) & (1UL << nr));
}

static inline bool test_and_clear_bit(unsigned int nr, unsigned long *addr)
{
	return !!(__atomic_fetch_and(addr, ~(1UL << nr), __ATOMIC_SEQ_CST) &
		  (1UL << nr));
}

/* <linux/percpu.h>: one CPU */
#define DEFINE_PER_CPU(type, name) __typeof__(type) name
#define this_cpu_ptr(ptr) (ptr)

/* <linux/irq_work.h>: the work runs when it is queued */
struct irq_work {
	void (*func)(struct irq_work *work);
};

#define IRQ_WORK_INIT(_func) { .func = (_func) }

static inline bool irq_work_queue(struct irq_work *work)
{
	work->func(work);
	return true;
}

static inline void irq_work_sync(struct irq_work *work)
{
	(void)work;
}

/* <linux/fips.h> */
extern int fips_enabled;

/* <linux/printk.h>, <linux/panic.h>: the messages go to the test */
enum esdm_shim_msg {
	esdm_shim_msg_debug,
	esdm_shim_msg_info,
	esdm_shim_msg_warn,
	esdm_shim_msg_err,
	esdm_shim_msg_panic,
};

void esdm_shim_msg(enum esdm_shim_msg level, const char *fmt, ...)
	__attribute__((__format__(__printf__, 2, 3)));

#ifndef pr_fmt
#define pr_fmt(fmt) fmt
#endif

#define pr_debug(fmt, ...)                                                     \
	esdm_shim_msg(esdm_shim_msg_debug, pr_fmt(fmt), ##__VA_ARGS__)
#define pr_info(fmt, ...)                                                      \
	esdm_shim_msg(esdm_shim_msg_info, pr_fmt(fmt), ##__VA_ARGS__)
#define pr_warn(fmt, ...)                                                      \
	esdm_shim_msg(esdm_shim_msg_warn, pr_fmt(fmt), ##__VA_ARGS__)
#define pr_err(fmt, ...)                                                       \
	esdm_shim_msg(esdm_shim_msg_err, pr_fmt(fmt), ##__VA_ARGS__)
#define panic(fmt, ...) esdm_shim_msg(esdm_shim_msg_panic, fmt, ##__VA_ARGS__)

#endif /* _ESDM_KERNEL_SHIM_H */
