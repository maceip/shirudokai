// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * policy_path_pattern() of util/upatch.c on every path of up to LEN_MAX
 * bytes that policy_path_valid() accepts: it gives the path's last
 * component exactly when that holds a wildcard, which is what a target
 * matches against the names of a directory, and nothing for a path
 * without one.
 */

#include "proof.h"
#include "../../../util/upatch.c"

#define LEN_MAX	12

void harness(void)
{
	size_t len, last_slash = 0, i;
	bool wildcard = false;
	const char *pattern;
	char *path;

	__CPROVER_assume(len <= LEN_MAX);
	path = any_bytes(len + 1);
	__CPROVER_assume(!path[len] && strnlen(path, len) == len);
	if (!policy_path_valid(path, len + 1))
		return;
	for (i = 0; i < len; i++) {
		if (path[i] == '/')
			last_slash = i;
		else if (path[i] == '*' || path[i] == '?')
			wildcard = true;
	}
	pattern = policy_path_pattern(path);
	__CPROVER_assert(wildcard ? pattern == path + last_slash + 1 : !pattern,
			 "the last component when it holds a wildcard, else none");
}
