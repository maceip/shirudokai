// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * name_glob_match() of util/string.c on every pattern of up to PATTERN_MAX
 * bytes and every name of up to LEN_MAX: it matches exactly as the
 * definition has it, a byte for itself, '?' for any one byte and '*' for
 * any run of them, never "." or "..", and reads the pattern to its NUL
 * and the name's len bytes, no further.
 */

#include <stdbool.h>

#include "proof.h"
#include "../../../util/string.c"

#define PATTERN_MAX	5
#define LEN_MAX		5

/*
 * The definition, filled in from the ends: rest[p][i] says whether the
 * pattern from its byte p on matches the name from its byte i on.
 */
static bool defined_match(const char *pattern, size_t n, const char *name,
			  size_t len)
{
	bool rest[PATTERN_MAX + 1][LEN_MAX + 1];
	size_t p, i;

	for (i = 0; i <= len; i++)
		rest[n][i] = i == len;
	for (p = n; p-- > 0;) {
		for (i = len + 1; i-- > 0;) {
			if (pattern[p] == '*')
				rest[p][i] = rest[p + 1][i] ||
					     (i < len && rest[p][i + 1]);
			else
				rest[p][i] = i < len && rest[p + 1][i + 1] &&
					     (pattern[p] == '?' ||
					      pattern[p] == name[i]);
		}
	}
	return rest[0][0];
}

void harness(void)
{
	char *pattern, *name;
	size_t n, len;
	bool dots;

	__CPROVER_assume(n <= PATTERN_MAX && len <= LEN_MAX);
	pattern = any_bytes(n + 1);
	__CPROVER_assume(!pattern[n] && strnlen(pattern, n) == n);
	name = any_bytes(len);
	dots = (len == 1 && name[0] == '.') ||
	       (len == 2 && name[0] == '.' && name[1] == '.');
	__CPROVER_assert(name_glob_match(pattern, name, len) ==
			 (!dots && defined_match(pattern, n, name, len)),
			 "a byte for itself, ? for one and * for a run, never . or ..");
}
