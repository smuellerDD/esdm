/* ESDM /proc/sys/kernel/random interface
 *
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

#define FUSE_USE_VERSION 31

#include <errno.h>
#include <fcntl.h>
#include <fuse3/fuse.h>
#include <fuse3/fuse_lowlevel.h>
#include <libgen.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "binhexbin.h"
#include "esdm_rpc_client.h"
#include "esdm_rpc_service.h"
#include "helper.h"
#include "esdm_logger.h"
#include "memset_secure.h"
#include "mutex.h"
#include "privileges.h"
#include "ret_checkers.h"
#include "selinux.h"

#define ESDM_PROC_UUID_LEN 38
#define ESDM_PROC_BUF_LEN ESDM_SHM_STATUS_INFO_SIZE

/*
 * Content of a file as one open sees it: generated when it is opened, as the
 * kernel's /proc/sys files do, so concurrent readers neither tear nor see each
 * other's content, and a "uuid" is fresh for every open.
 */
struct esdm_proc_content {
	size_t vallen;
	char valdata[ESDM_PROC_BUF_LEN];
};

struct esdm_proc_file {
	const char *filename;
	size_t filename_len;
	mode_t perm;
	int (*fill_data)(struct esdm_proc_content *content);
	int (*write_data)(struct esdm_proc_file *file, const char *buf,
			  size_t buflen);
	/*
	 * Size esdm_proc_getattr() reports, as a stat() generates nothing (a
	 * "uuid" costs DRNG output, the others a server request): a uuid's
	 * fixed length, else 0 as for /proc/sys. Reads ignore it (direct_io).
	 */
	size_t getattr_size;
	/* Static content of boot_id, filled before the file system is up */
	struct esdm_proc_content *fixed;
};

static struct esdm_proc_content esdm_proc_boot_id;

/******************************************************************************
 * Helper
 ******************************************************************************/
static const char *esdm_proc_unprivileged_user = "nobody";
static void esdm_proc_drop_privileges(void)
{
	static bool dropped = false;

	if (dropped)
		return;

	if (drop_privileges_transient(esdm_proc_unprivileged_user) == 0)
		dropped = true;
}

/*
 * fuse_main() runs the proc handlers multi-threaded, while raising/dropping
 * privileges changes the process-global effective UID/GID. Without
 * serialization, one thread's transient root window would be visible to other
 * threads (their RPCs would be seen as privileged via SO_PEERCRED, and one
 * thread could drop back to "nobody" mid-operation of another). Mirror the CUSE
 * design: privileged operations take the write lock, unprivileged operations
 * take the read lock, so the elevated-credential window is never concurrent
 * with another request. Writer-preferring: opens in a loop would otherwise
 * keep a reader in the lock and a privileged write out of it for good. No
 * read lock nests.
 */
static mutex_t esdm_proc_priv = MUTEX_UNLOCKED_PREFER_WRITER;

static bool esdm_proc_client_privileged(void)
{
	/*
	 * We are not checking the GID as we expect a root user to use any
	 * GID.
	 *
	 * WARNING: as documented for struct fuse_ctx, the FUSE daemon
	 * MUST NOT run in a PID or user namespace.
	 */
	if (fuse_get_context()->uid == 0) {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE,
			    "PROC caller privileged\n");
		return true;
	}

	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE, "PROC caller unprivileged\n");
	return false;
}

static void esdm_proc_raise_privilege(void)
{
	mutex_lock(&esdm_proc_priv);
	if (esdm_proc_client_privileged())
		raise_privilege_transient(0, 0);
}

static void esdm_proc_drop_privilege(void)
{
	drop_privileges_transient(esdm_proc_unprivileged_user);
	mutex_unlock(&esdm_proc_priv);
}

static void esdm_proc_empty_file(struct esdm_proc_content *file)
{
	file->valdata[0] = '\0';
	file->vallen = 0;
}

/*
 * Wait for the next attempt of a fill_data that returned -EAGAIN. False after
 * some four seconds: a server that does not take connections answers the same.
 */
static bool esdm_proc_poll_wait(unsigned int *polls)
{
	struct timespec ts = { .tv_nsec = (1L << (*polls < 4 ? *polls : 4)) *
					  1000000L };

	if (++(*polls) > 256)
		return false;
	nanosleep(&ts, NULL);
	return true;
}

/******************************************************************************
 * Data access functions
 ******************************************************************************/
static void esdm_proc_uuid_bin2hex(uint8_t uuid[16], char uuid_str[37])
{
	bin2hex(uuid, 4, uuid_str, 8, 0);
	uuid_str[8] = '-';

	bin2hex(uuid + 4, 2, uuid_str + 9, 4, 0);
	uuid_str[13] = '-';

	bin2hex(uuid + 6, 2, uuid_str + 14, 4, 0);
	uuid_str[18] = '-';

	bin2hex(uuid + 8, 2, uuid_str + 19, 4, 0);
	uuid_str[23] = '-';

	bin2hex(uuid + 10, 6, uuid_str + 24, 12, 0);

	uuid_str[36] = '\0';
}

static int esdm_proc_uuid(struct esdm_proc_content *file)
{
	uint8_t uuid[16];
	ssize_t ret;

	/*
	 * Mirror the kernel's /proc/sys/kernel/random/uuid which uses
	 * generate_random_uuid() -> get_random_bytes() and never blocks. Using
	 * the _full() variant here would hang `cat uuid` (and, via
	 * esdm_proc_pre_init(), daemon startup) until the DRNG is fully seeded.
	 * A v4 UUID is not a key, so best-effort output before full seeding is
	 * acceptable and matches the interface being emulated.
	 */
	esdm_invoke(esdm_rpcc_get_random_bytes(uuid, sizeof(uuid)));
	/*
	 * Short or -EAGAIN: operational, every DRNG awaiting its reseed. No
	 * waiting getter: the caller holds esdm_proc_priv, waits without it
	 * and asks again.
	 */
	if (ret == -EAGAIN || (ret >= 0 && ret < (ssize_t)sizeof(uuid)))
		return -EAGAIN;
	if (ret < 0) {
		esdm_proc_empty_file(file);
		return 0;
	}
	if (ret != sizeof(uuid))
		return -EFAULT;

	/* UUID version is set to 4 denominating a random generation */
	uuid[6] = (uint8_t)((uuid[6] & 0x0F) | 0x40);
	uuid[8] = (uint8_t)((uuid[8] & 0x3F) | 0x80);

	esdm_proc_uuid_bin2hex(uuid, file->valdata);
	file->valdata[ESDM_PROC_UUID_LEN - 2] = '\n';
	file->valdata[ESDM_PROC_UUID_LEN - 1] = '\0';
	file->vallen = ESDM_PROC_UUID_LEN - 1;
	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE, "uuid: %s\n", file->valdata);

	return 0;
}

static int esdm_proc_data(struct esdm_proc_content *file,
			  int (*content)(unsigned int *entcnt))
{
	unsigned int val = 0;
	int ret = 0;

	esdm_invoke(content(&val));
	if (ret) {
		esdm_proc_empty_file(file);
	} else {
		snprintf(file->valdata, ESDM_PROC_BUF_LEN, "%u\n", val);
		file->vallen = strlen(file->valdata);
	}

	return 0;
}

static int esdm_proc_poolsize(struct esdm_proc_content *file)
{
	return esdm_proc_data(file, esdm_rpcc_get_poolsize);
}

static int esdm_proc_get_ent(struct esdm_proc_content *file)
{
	return esdm_proc_data(file, esdm_rpcc_rnd_get_ent_cnt);
}

static int esdm_proc_get_write_wakeup_thresh(struct esdm_proc_content *file)
{
	return esdm_proc_data(file, esdm_rpcc_get_write_wakeup_thresh);
}

static int esdm_proc_set_write_wakeup_thresh(struct esdm_proc_file *file,
					     const char *buf, size_t buflen)
{
	char tmp[32];
	unsigned long thresh;
	int ret = 0;

	(void)file;

	/* Ensure NUL-terminated input for strtoul */
	if (buflen == 0 || buflen >= sizeof(tmp))
		return -EINVAL;
	memcpy(tmp, buf, buflen);
	tmp[buflen] = '\0';

	errno = 0;
	thresh = strtoul(tmp, NULL, 0);
	if (errno || thresh >= UINT32_MAX)
		return -ERANGE;

	esdm_proc_raise_privilege();
	esdm_invoke(esdm_rpcc_set_write_wakeup_thresh((uint32_t)thresh));
	esdm_proc_drop_privilege();

	return ret;
}

static int esdm_proc_get_min_reseed_secs(struct esdm_proc_content *file)
{
	return esdm_proc_data(file, esdm_rpcc_get_min_reseed_secs);
}

static int esdm_proc_set_min_reseed_secs(struct esdm_proc_file *file,
					 const char *buf, size_t buflen)
{
	char tmp[32];
	unsigned long thresh;
	int ret = 0;

	(void)file;

	/* Ensure NUL-terminated input for strtoul */
	if (buflen == 0 || buflen >= sizeof(tmp))
		return -EINVAL;
	memcpy(tmp, buf, buflen);
	tmp[buflen] = '\0';

	errno = 0;
	thresh = strtoul(tmp, NULL, 0);
	if (errno || thresh >= UINT32_MAX)
		return -ERANGE;

	esdm_proc_raise_privilege();
	esdm_invoke(esdm_rpcc_set_min_reseed_secs((uint32_t)thresh));
	esdm_proc_drop_privilege();

	return ret;
}

static int esdm_proc_get_status(struct esdm_proc_content *file)
{
	int ret = 0;

	esdm_invoke(esdm_rpcc_status(file->valdata, ESDM_PROC_BUF_LEN));

	/*
	 * A report that did not fit is served as far as it got: it stays
	 * readable, and what is here is all the file has room for.
	 */
	if (ret && ret != -EMSGSIZE)
		esdm_proc_empty_file(file);
	else
		file->vallen = strlen(file->valdata);

	return 0;
}

static struct esdm_proc_file esdm_proc_files[] = {
	{
		/* Must be first entry! */
		.filename = "boot_id",
		.filename_len = 7,
		.perm = 0444,
		.fill_data = NULL,
		.write_data = NULL,
		.fixed = &esdm_proc_boot_id,
	},
	{
		.filename = "uuid",
		.filename_len = 4,
		.perm = 0444,
		.fill_data = esdm_proc_uuid,
		.write_data = NULL,
		.getattr_size = ESDM_PROC_UUID_LEN - 1,
	},
	{
		.filename = "entropy_avail",
		.filename_len = 13,
		.perm = 0444,
		.fill_data = esdm_proc_get_ent,
		.write_data = NULL,
	},
	{
		.filename = "poolsize",
		.filename_len = 8,
		.perm = 0444,
		.fill_data = esdm_proc_poolsize,
		.write_data = NULL,
	},
	{
		.filename = "write_wakeup_threshold",
		.filename_len = 22,
		.perm = 0644,
		.fill_data = esdm_proc_get_write_wakeup_thresh,
		.write_data = esdm_proc_set_write_wakeup_thresh,
	},
	{
		.filename = "urandom_min_reseed_secs",
		.filename_len = 23,
		.perm = 0644,
		.fill_data = esdm_proc_get_min_reseed_secs,
		.write_data = esdm_proc_set_min_reseed_secs,
	},
	{
		.filename = "esdm_type",
		.filename_len = 9,
		.perm = 0444,
		.fill_data = esdm_proc_get_status,
		.write_data = NULL,
	},
};

/******************************************************************************
 * FUSE hander functions
 ******************************************************************************/

static void esdm_proc_term(void)
{
	esdm_rpcc_fini_priv_service();
	esdm_rpcc_fini_unpriv_service();
}

static int esdm_proc_pre_init(void)
{
	struct esdm_proc_content *file = &esdm_proc_boot_id;
	char buf[ESDM_RPC_MAX_DATA];
	size_t data_read = 0;
	unsigned int polls = 0;
	ssize_t rc;
	int fd, ret;

	fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		esdm_logger(
			LOGGER_ERR, LOGGER_C_CUSE,
			"Cannot read boot_id (%s) - generating a new boot_id\n",
			strerror(errno));
		while (esdm_proc_uuid(file) == -EAGAIN) {
			if (!esdm_proc_poll_wait(&polls)) {
				esdm_proc_empty_file(file);
				break;
			}
		}
	} else {
		do {
			rc = read(fd, file->valdata + data_read,
				  ESDM_PROC_UUID_LEN - 1 - data_read);
			if (rc <= 0)
				break;
			data_read += (size_t)rc;
		} while (data_read < (ESDM_PROC_UUID_LEN - 1));
		close(fd);
		file->valdata[ESDM_PROC_UUID_LEN - 1] = '\0';
		file->vallen = ESDM_PROC_UUID_LEN - 1;
	}

	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE, "boot_id: %s\n",
		    file->valdata);

	ret = esdm_rpcc_status(buf, sizeof(buf));
	if (ret && ret != -EMSGSIZE) {
		esdm_logger(
			LOGGER_WARN, LOGGER_C_CUSE,
			"PROC client started but ESDM server not available!\n");
	} else {
		esdm_logger_status(
			LOGGER_C_CUSE,
			"PROC client started with ESDM server properties:\n%s\n",
			buf);
	}

	return 0;
}

static void *esdm_proc_init(struct fuse_conn_info *conn,
			    struct fuse_config *cfg)
{
	(void)conn;
	cfg->kernel_cache = 0;

	esdm_proc_drop_privileges();

	return NULL;
}

static int esdm_proc_getattr(const char *path, struct stat *stbuf,
			     struct fuse_file_info *fi)
{
	size_t pathlen;
	int ret = 0;
	(void)fi;

	CKNULL(path, -ENOENT);
	pathlen = strlen(path);

	memset(stbuf, 0, sizeof(struct stat));
	if (pathlen == 1 && !strncmp(path, "/", 1)) {
		stbuf->st_mode = S_IFDIR | 0555;
		stbuf->st_nlink = 2;
		goto out;
	} else if (pathlen > 1) {
		unsigned int i;

		pathlen--;

		for (i = 0; i < ARRAY_SIZE(esdm_proc_files); i++) {
			struct esdm_proc_file *file = &esdm_proc_files[i];

			esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE,
				    "Getattr for file %s\n", file->filename);
			/* pathlen is one longer than file name due to / */
			if (pathlen == file->filename_len &&
			    !strncmp(path + 1, file->filename,
				     file->filename_len)) {
				stbuf->st_mode = S_IFREG | file->perm;
				stbuf->st_nlink = 1;
				stbuf->st_size =
					(off_t)(file->fixed ?
							file->fixed->vallen :
							file->getattr_size);
				goto out;
			}
		}
	}

	ret = -ENOENT;

out:
	return ret;
}

static int esdm_proc_readdir(const char *path, void *buf,
			     fuse_fill_dir_t filler, off_t offset,
			     struct fuse_file_info *fi,
			     enum fuse_readdir_flags flags)
{
	unsigned int i;
	int ret = 0;

	(void)offset;
	(void)fi;
	(void)flags;

	CKNULL(path, -ENOENT);

	/*
	 * Compare the whole path, not just its first character: the mount has
	 * exactly one directory and this is the check saying so. Testing one
	 * byte accepted every path starting with a slash - harmless, as the
	 * kernel only calls this for what getattr reported as a directory, but
	 * not what the check is there to express.
	 */
	if (strcmp(path, "/") != 0)
		return -ENOENT;

	filler(buf, ".", NULL, 0, 0);
	filler(buf, "..", NULL, 0, 0);

	for (i = 0; i < ARRAY_SIZE(esdm_proc_files); i++)
		filler(buf, esdm_proc_files[i].filename, NULL, 0, 0);

out:
	return ret;
}

/* The content one open of @file reads, see struct esdm_proc_content */
static int esdm_proc_content_get(struct esdm_proc_file *file,
				 struct fuse_file_info *fi)
{
	struct esdm_proc_content *content = calloc(1, sizeof(*content));
	unsigned int polls = 0;
	int ret = 0;

	if (!content)
		return -ENOMEM;

	if (file->fixed) {
		memcpy(content, file->fixed, sizeof(*content));
	} else if (file->fill_data) {
		/*
		 * fill_data issues unprivileged RPCs; take the read lock so it
		 * never overlaps a privileged (write-locked) raise/drop window
		 * in another thread. No wait under the lock: a privileged write
		 * waiting for it would queue every later open behind that wait
		 * (writer preference). -EAGAIN asks for another attempt.
		 */
		for (;;) {
			mutex_reader_lock(&esdm_proc_priv);
			ret = file->fill_data(content);
			mutex_reader_unlock(&esdm_proc_priv);
			if (ret != -EAGAIN || !esdm_proc_poll_wait(&polls))
				break;
		}
		if (ret < 0) {
			free(content);
			return ret;
		}
	}

	fi->fh = (uint64_t)(uintptr_t)content;

	/* Read what was generated, not as far as the size stat() reported */
	fi->direct_io = 1;

	return 0;
}

static int esdm_proc_open(const char *path, struct fuse_file_info *fi)
{
	size_t pathlen;
	unsigned int i;
	int ret = 0;

	CKNULL(path, -ENOENT);
	pathlen = strlen(path);
	if (pathlen <= 1)
		return -ENOENT;
	pathlen--;

	for (i = 0; i < ARRAY_SIZE(esdm_proc_files); i++) {
		struct esdm_proc_file *file = &esdm_proc_files[i];

		/* pathlen is one longer than file name due to / */
		if (pathlen == file->filename_len &&
		    !strncmp(path + 1, file->filename, file->filename_len)) {
			/* Read-access is always granted */
			if ((fi->flags & O_ACCMODE) == O_RDONLY)
				return esdm_proc_content_get(file, fi);

			/*
			 * Write access is only granted for root and then only
			 * for the files that are marked with 0644.
			 */
			if ((((fi->flags & O_ACCMODE) == O_WRONLY) ||
			     ((fi->flags & O_ACCMODE) == O_RDWR)) &&
			    (file->perm & S_IWUSR) &&
			    (fuse_get_context()->uid == 0)) {
				if ((fi->flags & O_ACCMODE) == O_RDWR)
					return esdm_proc_content_get(file, fi);
				fi->fh = 0;
				goto out;
			}

			/* All other access requests are denied. */
			return -EACCES;
		}
	}

	ret = -ENOENT;

out:
	return ret;
}

static int esdm_proc_release(const char *path, struct fuse_file_info *fi)
{
	struct esdm_proc_content *content =
		(struct esdm_proc_content *)(uintptr_t)fi->fh;

	(void)path;

	if (content) {
		/* A uuid is DRNG output */
		memset_secure(content, 0, sizeof(*content));
		free(content);
		fi->fh = 0;
	}

	return 0;
}

static int esdm_proc_read(const char *path, char *buf, size_t size,
			  off_t offset, struct fuse_file_info *fi)
{
	const struct esdm_proc_content *content;
	size_t pathlen;
	int ret = 0;

	CKNULL(path, -ENOENT);
	pathlen = strlen(path);
	if (pathlen <= 1)
		return -ENOENT;
	if (offset < 0)
		return -EINVAL;

	/* Generated at open */
	content =
		fi ? (const struct esdm_proc_content *)(uintptr_t)fi->fh : NULL;
	if (!content)
		return -EBADF;

	if ((size_t)offset >= content->vallen)
		return 0;
	if (size > content->vallen - (size_t)offset)
		size = content->vallen - (size_t)offset;
	memcpy(buf, content->valdata + offset, size);

	return (int)size;

out:
	return ret;
}

static int esdm_proc_write(const char *path, const char *buf, size_t size,
			   off_t offset, struct fuse_file_info *fi)
{
	size_t pathlen;
	unsigned int i;
	int ret = 0;

	(void)fi;

	CKNULL(path, -ENOENT);
	pathlen = strlen(path);
	if (pathlen <= 1)
		return -ENOENT;
	pathlen--;
	if (offset < 0)
		return -EINVAL;
	if ((size_t)offset > size)
		return -EINVAL;

	for (i = 0; i < ARRAY_SIZE(esdm_proc_files); i++) {
		struct esdm_proc_file *file = &esdm_proc_files[i];

		/* pathlen is one longer than file name due to / */
		if (pathlen == file->filename_len &&
		    !strncmp(path + 1, file->filename, file->filename_len)) {
			if (!file->write_data)
				return -EOPNOTSUPP;

			/*
			 * FUSE passes buf already positioned at the file
			 * offset; size is the length of that data. Indexing
			 * buf by the offset again would feed the wrong bytes
			 * for any write at a non-zero offset.
			 */
			CKINT(file->write_data(file, buf, size));
			return (int)size;
		}
	}

out:
	return ret;
}

static const struct fuse_operations esdm_proc_oper = {
	.init = esdm_proc_init,
	.getattr = esdm_proc_getattr,
	.readdir = esdm_proc_readdir,
	.open = esdm_proc_open,
	.read = esdm_proc_read,
	.write = esdm_proc_write,
	.release = esdm_proc_release,
};

static struct esdm_proc_options {
	int show_help;
	int relabel;
	unsigned int verbosity;
	int syslog;
} esdm_proc_options;

#define OPTION(t, p) { t, offsetof(struct esdm_proc_options, p), 1 }
static const struct fuse_opt esdm_proc_options_spec[] = {
	OPTION("-v %u", verbosity),
	OPTION("--verbosity=%u", verbosity),
	OPTION("--relabel", relabel),
	OPTION("-h", show_help),
	OPTION("--syslog", syslog),
	OPTION("--help", show_help),
	FUSE_OPT_END
};

static void show_help(const char *progname)
{
	printf("usage: %s [options] <mountpoint>\n\n", progname);
	printf("File-system specific options:\n"
	       "    --verbosity=<u>     Verbosity level\n"
	       "    --relabel           Perform automatic SELinux relabeling\n"
	       "    --syslog            Log via syslog\n"
	       "\n");
}

int main(int argc, char *argv[])
{
	struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
	int ret;

	/* Parse options */
	if (fuse_opt_parse(&args, &esdm_proc_options, esdm_proc_options_spec,
			   NULL) == -1) {
		ret = EFAULT;
		goto out;
	}

	esdm_logger_set_verbosity(esdm_proc_options.verbosity);

	if (esdm_proc_options.syslog) {
		esdm_logger_enable_syslog("esdm-proc");
	}

	/*
	 * When --help is specified, first print our own file-system
	 * specific *help text, then signal fuse_main to show
	 * additional help (by adding `--help` to the options again)
	 * without usage: line (by setting argv[0] to the empty
	 * string)
	 */
	if (esdm_proc_options.show_help) {
		show_help(argv[0]);
		fuse_opt_add_arg(&args, "--help");
		args.argv[0][0] = '\0';
	}

	if (esdm_proc_options.relabel) {
		CKINT(esdm_cuse_add_label("/proc/sys/kernel/random/poolsize",
					  &args));
	}

	/*
	 * Clear supplemental groups once, while still running as (e)uid 0 and
	 * before the FUSE file system is reachable by clients. See
	 * drop_supplemental_groups() for why this cannot be done during the
	 * transient privilege drop.
	 */
	if (geteuid() == 0)
		drop_supplemental_groups();

	CKINT_LOG(esdm_rpcc_init_unpriv_service(NULL),
		  "Initialization of dispatcher failed\n");
	CKINT_LOG(esdm_rpcc_init_priv_service(NULL),
		  "Initialization of dispatcher failed\n");

	CKINT(esdm_proc_pre_init());

	ret = fuse_main(args.argc, args.argv, &esdm_proc_oper, NULL);

	/* Do not care about return code 7 */
	if (ret == 7)
		ret = 0;

out:
	fuse_opt_free_args(&args);
	esdm_proc_term();

	return ret;
}
