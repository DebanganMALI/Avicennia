/* SPDX-License-Identifier: (GPL-2.0 OR MIT) */
/* Userspace tests for the self-expiring counters. */
#define AV_USERSPACE
#include <stdio.h>

#include "../../bpf/window.h"

static int tests, fails;
#define CHECK(cond, msg)                                                       \
	do {                                                                   \
		tests++;                                                       \
		if (!(cond)) {                                                 \
			fails++;                                               \
			printf("  FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
		}                                                              \
	} while (0)

int main(void)
{
	__u32 cell = 0, n = 0;

	CHECK(av_window(AV_WINDOW_NS - 1) == 0 && av_window(AV_WINDOW_NS) == 1, "window turns on time");

	/* Counting works from an empty map, window 0 included. */
	CHECK(av_cell_get(cell, 0) == 0, "empty cell reads 0");
	for (int i = 0; i < 2500; i++)
		n = av_cell_hit(&cell, 0);
	CHECK(n == 2500 && av_cell_get(cell, 0) == 2500, "counts within a window");

	/* An old count is invisible to later windows and restarts at 1. */
	CHECK(av_cell_get(cell, 2) == 0, "old count expires");
	CHECK(av_cell_hit(&cell, 2) == 1, "cell restarts in a new window");

	/* The two slots keep the last finished window readable. */
	__u32 slot[2] = {0, 0};
	for (int i = 0; i < 7; i++)
		av_cell_hit(&slot[10 & 1], 10);
	av_cell_hit(&slot[11 & 1], 11);
	CHECK(av_cell_get(slot[10 & 1], 10) == 7, "previous window stays readable");
	CHECK(av_cell_get(slot[11 & 1], 11) == 1, "current window is separate");

	/* A long flood saturates without touching the window bits. */
	cell = 0;
	for (int i = 0; i < 1200000; i++)
		n = av_cell_hit(&cell, 4095);
	CHECK(n == AV_COUNT_MAX, "count saturates");
	CHECK(cell >> AV_COUNT_BITS == 4095, "window bits survive saturation");

	/* Window numbers wrap past the tag width. */
	cell = 0;
	av_cell_hit(&cell, 4096 + 3);
	CHECK(av_cell_get(cell, 4096 + 3) == 1, "large window numbers work");

	printf("%s: %d checks, %d failures\n", fails ? "FAIL" : "PASS", tests, fails);
	return fails ? 1 : 0;
}
