/*
 * Copyright (C) 2023, Markus Theil <theil.markus@gmail.com>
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
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include "config.h"

/* The resume notification goes over the RPC interface where the build has it */
#ifdef ESDM_SERVER_RPC
#include <esdm_rpc_client.h>
#else
#include <esdm_egd_client.h>
#endif

/*
 * Does the server named in the PID file still run? It locks the file for its
 * lifetime. A file left behind (removal fails after the privilege drop) names
 * a PID that may be anybody's now, which SIGUSR1 would terminate.
 */
static bool pidfile_locked_by(FILE *pidfile, pid_t pid)
{
	struct flock fl = {
		.l_type = F_WRLCK,
		.l_whence = SEEK_SET,
		.l_start = 0,
		.l_len = 0,
	};

	if (fcntl(fileno(pidfile), F_GETLK, &fl) < 0) {
		perror("Cannot test the PID file lock");
		return false;
	}

	if (fl.l_type == F_UNLCK || fl.l_pid != pid) {
		fprintf(stderr, "ESDM server %d is not running\n", (int)pid);
		return false;
	}

	return true;
}

static bool signal_suspend(char *pidfile_path)
{
	char pid_string[30] = { 0 };
	FILE *pidfile = NULL;
	size_t read_ret;
	pid_t pid = -1;
	bool running;

	/* read PID */
	if (pidfile_path == NULL) {
		return false;
	}

	pidfile = fopen(pidfile_path, "r");
	if (pidfile == NULL) {
		return false;
	}
	read_ret = fread(&pid_string, 1, sizeof(pid_string) - 1, pidfile);
	if (read_ret == 0 || ferror(pidfile)) {
		fprintf(stderr, "Error reading PID");
		fclose(pidfile);
		return false;
	}

	errno = 0;
	pid = (pid_t)strtol(pid_string, NULL, 10);
	if (errno || pid <= 0) {
		perror("PID conversion failed");
		fclose(pidfile);
		return false;
	}

	running = pidfile_locked_by(pidfile, pid);
	fclose(pidfile);
	if (!running)
		return false;

	fprintf(stdout, "Signal suspend to ESDM\n");
	return kill(pid, SIGUSR1) == 0;
}

#ifdef ESDM_SERVER_RPC
static bool signal_resume(void)
{
	int ret = -1;

	/*
	 * Reseed every DRNG after a resume, as the RNDRESEEDCRNG ioctl does:
	 * a written byte without entropy only stirs the auxiliary pool and
	 * triggers nothing. The call is privileged; the unit runs as root.
	 */
	if (esdm_rpcc_init_priv_service(NULL) != 0)
		return false;
	fprintf(stdout, "Signal resume to ESDM\n");

	esdm_invoke(esdm_rpcc_rnd_reseed_crng());

	esdm_rpcc_fini_priv_service();

	return ret == 0;
}
#else /* ESDM_SERVER_RPC */
static bool signal_resume(void)
{
	/* As esdm-tool: the socket the environment names, else the default */
	const char *path = secure_getenv("ESDM_EGD_SOCKET");
	struct esdm_egd_client *client = NULL;
	int ret;

	/*
	 * Without the RPC interface: the same reseed, by the reseed command the
	 * ESDM adds to the EGD protocol. It is privileged; the unit runs as
	 * root.
	 */
	if (esdm_egd_client_alloc(&client,
				  (path && *path) ? path :
						    ESDM_EGD_DEFAULT_SOCKET,
				  0))
		return false;
	fprintf(stdout, "Signal resume to ESDM\n");

	ret = esdm_egd_client_reseed(client);

	esdm_egd_client_free(client);

	return ret == 0;
}
#endif /* ESDM_SERVER_RPC */

static void usage(void)
{
	fprintf(stderr,
		"esdm-server-signal-helper [--resume] [--suspend] [--pid PIDFILE] [--help]\n");
}

int main(int argc, char **argv)
{
	int c = 0;
	char *pidfile_path = NULL;
	bool suspend = false;
	bool resume = false;
	bool help = false;
	int ret = EXIT_SUCCESS;

	while (1) {
		int opt_index = 0;
		static struct option opts[] = { { "pid", 1, 0, 0 },
						{ "suspend", 0, 0, 0 },
						{ "resume", 0, 0, 0 },
						{ "help", 0, 0, 0 },
						{ 0, 0, 0, 0 } };
		c = getopt_long(argc, argv, "p:srh", opts, &opt_index);
		if (-1 == c)
			break;
		switch (c) {
		case '?':
			usage();
			return EXIT_FAILURE;
		case 0:
			switch (opt_index) {
			case 0:
				/* pid */
				pidfile_path = optarg;
				break;
			case 1:
				/* suspend */
				suspend = true;
				break;
			case 2:
				/* resume */
				resume = true;
				break;
			case 3:
				/* help */
				help = true;
				break;
			}
			break;
		case 'p':
			pidfile_path = optarg;
			break;
		case 's':
			suspend = true;
			break;
		case 'r':
			resume = true;
			break;
		case 'h':
			help = true;
			break;
		}
	}
	if (optind < argc) {
		usage();
		return EXIT_FAILURE;
	}

	/*
	 * The mode that ran decides the exit status - not errno, which a
	 * successful run may leave set from any library call.
	 */
	if (suspend) {
		if (!signal_suspend(pidfile_path)) {
			fprintf(stderr, "Failure during suspend signaling\n");
			ret = EXIT_FAILURE;
		}
	} else if (resume) {
		if (!signal_resume()) {
			fprintf(stderr, "Failure during resume signaling\n");
			ret = EXIT_FAILURE;
		}
	} else {
		if (!help)
			fprintf(stderr, "No mode given\n");
		usage();
		ret = EXIT_FAILURE;
	}

	return ret;
}
