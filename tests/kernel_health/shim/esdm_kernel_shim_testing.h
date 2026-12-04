/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
 *
 * The kernel interfaces that kernel/esdm_es/esdm_testing.c uses beyond those
 * of esdm_kernel_shim.h, for a build of that very file in user space: the raw
 * entropy interface of the kernel module esdm_es is then read with events
 * of known values (esdm_es_testing_test.c).
 *
 * What is defined here has the semantics of the kernel as far as one thread
 * can observe them:
 *
 * - Locks are never contended: the raw spinlock, the mutex.
 * - A reader that waits for data - on the wait queue, or polling with
 *   cond_resched() where the scheduler entropy source is built - calls
 *   esdm_shim_wait() of the test, which stands for the events that arrive
 *   meanwhile.
 * - debugfs_create_file_unsafe() hands the file operations to the test, which
 *   calls their read function as the kernel does for read(2).
 * - A module parameter is reachable by the test through the pointer
 *   esdm_shim_param_<name>.
 * - User memory is memory: copy_to_user() copies.
 *
 * <linux/string.h>, <linux/types.h> and <asm/errno.h>, which the file
 * includes as well, are the headers of these names that the C library
 * installs and includes itself; what the file needs of them comes from here.
 */

#ifndef _ESDM_KERNEL_SHIM_TESTING_H
#define _ESDM_KERNEL_SHIM_TESTING_H

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#include "esdm_kernel_shim.h"

/* <linux/errno.h>: not part of the errors of user space */
#define ERESTARTSYS 512

#define __user
#define __exit

/* <linux/align.h> */
#define PTR_ALIGN(p, a)                                                        \
	((__typeof__(p))(((uintptr_t)(p) + ((a) - 1)) & ~((uintptr_t)(a) - 1)))

/* <linux/timex.h> */
u64 esdm_shim_random_get_entropy(void);
#define random_get_entropy() esdm_shim_random_get_entropy()

/* <linux/slab.h>, <linux/mm.h> */
#define GFP_KERNEL 0

static inline void *kvzalloc(size_t size, int flags)
{
	(void)flags;
	return calloc(1, size);
}

static inline void kvfree_sensitive(void *addr, size_t len)
{
	if (addr)
		memset(addr, 0, len);
	free(addr);
}

/* <linux/uaccess.h>: @return the number of bytes not copied */
static inline unsigned long copy_to_user(void *to, const void *from,
					 unsigned long n)
{
	memcpy(to, from, n);
	return 0;
}

/* <linux/spinlock.h> */
typedef struct {
	int unused;
} raw_spinlock_t;

#define __RAW_SPIN_LOCK_UNLOCKED(name) { 0 }
#define raw_spin_lock_irqsave(lock, flags)                                     \
	do {                                                                   \
		(void)(lock);                                                  \
		(flags) = 0;                                                   \
	} while (0)
#define raw_spin_unlock_irqrestore(lock, flags)                                \
	do {                                                                   \
		(void)(lock);                                                  \
		(void)(flags);                                                 \
	} while (0)

/* <linux/mutex.h> */
struct mutex {
	int unused;
};

#define __MUTEX_INITIALIZER(name) { 0 }

static inline int mutex_lock_interruptible(struct mutex *lock)
{
	(void)lock;
	return 0;
}

static inline void mutex_unlock(struct mutex *lock)
{
	(void)lock;
}

/* <linux/sched.h>, <linux/sched/signal.h> */
void esdm_shim_wait(void);
bool esdm_shim_signal_pending(void);

#define current NULL
#define signal_pending(task) esdm_shim_signal_pending()
#define need_resched() false
#define schedule()                                                             \
	do {                                                                   \
	} while (0)
#define cond_resched() esdm_shim_wait()
#define cpu_relax()                                                            \
	do {                                                                   \
	} while (0)

/* <linux/wait.h> */
typedef struct {
	int unused;
} wait_queue_head_t;

#define __WAIT_QUEUE_HEAD_INITIALIZER(name) { 0 }
#define wq_has_sleeper(wq) ((void)(wq), false)
#define wake_up_interruptible(wq) ((void)(wq))
/* A statement here: the file does not use the result */
#define wait_event_interruptible(wq, condition)                                \
	do {                                                                   \
		(void)(wq);                                                    \
		while (!(condition) && !esdm_shim_signal_pending())            \
			esdm_shim_wait();                                      \
	} while (0)

/* <linux/security.h> */
enum lockdown_reason { LOCKDOWN_DEBUGFS };

int esdm_shim_locked_down(void);
#define security_locked_down(what) ((void)(what), esdm_shim_locked_down())

/* <linux/moduleparam.h>, <linux/module.h> */
typedef unsigned int esdm_shim_param_uint;
#define esdm_shim_param_type_uint esdm_shim_param_uint

#define module_param(name, type, perm)                                         \
	extern esdm_shim_param_type_##type *esdm_shim_param_##name;            \
	esdm_shim_param_type_##type *esdm_shim_param_##name = &name
#define MODULE_PARM_DESC(name, desc) extern int esdm_shim_param_desc_##name
#define THIS_MODULE NULL

/* <linux/fs.h>, <linux/debugfs.h>, <linux/err.h> */
struct file;
struct dentry;

struct file_operations {
	void *owner;
	ssize_t (*read)(struct file *file, char __user *buf, size_t count,
			loff_t *ppos);
};

void esdm_shim_debugfs_file(const char *name,
			    const struct file_operations *fops);

#define IS_ERR(ptr) ((void)(ptr), false)
#define PTR_ERR(ptr) ((void)(ptr), 0L)

static inline struct dentry *debugfs_create_dir(const char *name,
						struct dentry *parent)
{
	(void)name;
	(void)parent;
	return (struct dentry *)1;
}

#define debugfs_create_file_unsafe(name, mode, parent, data, fops)             \
	esdm_shim_debugfs_file(name, fops)
#define debugfs_remove_recursive(dentry) ((void)(dentry))

#endif /* _ESDM_KERNEL_SHIM_TESTING_H */
