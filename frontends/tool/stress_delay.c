/*
 * Copyright (C) 2025, Markus Theil <theil.markus@gmail.com>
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

#include "tool.h"
#include "backend.h"
#include <time.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <unistd.h>
#include <assert.h>

void handle_stress_delay_one_core(double timeout_sec, long id, int sock_fd,
				  uint32_t request_size)
{
	struct timespec start;
	struct timespec before;
	struct timespec after;
	double mean_duration = 0.0;
	double max_duration = 0.0;
	double total_duration = 0.0;
	uint64_t requests = 0;
	double alpha = 0.2;
	double duration;
	uint64_t bytes = 0;
	uint8_t *rnd_buffer;
	struct test_msg final = { 0 };

	rnd_buffer = malloc(request_size);
	if (rnd_buffer == NULL) {
		fprintf(stderr, "Failed to allocate stress request buffer\n");
		goto out;
	}

	clock_gettime(CLOCK_MONOTONIC, &start);

	while (total_duration < timeout_sec) {
		ssize_t ret;

		clock_gettime(CLOCK_MONOTONIC, &before);
		ret = tool_be_get_random_bytes_full(rnd_buffer, request_size);
		clock_gettime(CLOCK_MONOTONIC, &after);

		/* Failed attempts consume time but deliver no full request. */
		total_duration = timespec_diff(&start, &after);
		if (ret != (ssize_t)request_size)
			continue;

		bytes += request_size;
		requests++;
		duration = timespec_diff(&before, &after);

		if (mean_duration > 0.0 && duration > 100.0 * mean_duration) {
			struct test_msg msg = { 0 };
			msg.id = id;
			msg.duration = duration;
			msg.max_duration = max_duration;
			msg.mean_duration = mean_duration;
			msg.req_per_sec = (double)requests / total_duration;
			msg.bytes_per_sec = (double)bytes / total_duration;
			msg.requests = requests;
			msg.bytes = bytes;
			msg.request_size = request_size;

			ssize_t written =
				write(sock_fd, &msg, sizeof(struct test_msg));
			assert(written == sizeof(struct test_msg));
			(void)written;
		}

		mean_duration =
			alpha * duration + (1.0 - alpha) * mean_duration;

		if (duration > max_duration) {
			max_duration = duration;
		}
	}

out:
	final.is_exit = 1;
	final.id = id;
	final.max_duration = max_duration;
	final.mean_duration = mean_duration;
	if (total_duration > 0) {
		final.req_per_sec = (double)requests / total_duration;
		final.bytes_per_sec = (double)bytes / total_duration;
	}
	final.requests = requests;
	final.bytes = bytes;
	final.request_size = request_size;

	ssize_t written = write(sock_fd, &final, sizeof(final));
	assert(written == sizeof(final));
	(void)written;

	free(rnd_buffer);

	close(sock_fd);
}
