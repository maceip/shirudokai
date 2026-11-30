#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Runs both CVE payloads against the local machine and prints what each
# one saw.  Every payload is local-only: the kernel one works inside a
# private user and network namespace it creates, the Java one binds an
# ephemeral port on 127.0.0.1 and writes a marker file.  Neither reaches
# the network or changes anything outside the scratch area.
#
#   ./verify.sh            both payloads
#   ./verify.sh 23111      the nf_tables privilege escalation only
#   ./verify.sh 47864      the Spring deserialization RCE only
#
# The kernel payload prints the one word of the upatches/kernel-cve
# reproducer contract: BROKEN means the reference count was lost,
# SAFE that the kernel carries the fix, BLOCKED that a shield refuses
# the path, UNSUPPORTED that this kernel cannot show the bug at all.
# The Java payload prints FIRED per gadget chain, which means the
# deserialized body ran a shell command on the sink.

set -eu

LC_ALL=C
export LC_ALL

DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TMPDIR=${TMPDIR:-/tmp}
TMPDIR=${TMPDIR%/}
WHICH=${1:-both}
STATUS=0
LOG=

cleanup() {
	[ -z "$LOG" ] || rm -f "$LOG"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

say() { printf '%s\n' "$*"; }
hr() { printf '%s\n' "-------------------------------------------------------------"; }

want() {
	case $WHICH in
	both) return 0 ;;
	"$1") return 0 ;;
	*) return 1 ;;
	esac
}

if want 23111; then
	hr
	say "CVE-2026-23111 nf_tables catch-all map element reference corruption"
	hr
	# Detail to stderr, verdict word to stdout.
	LOG=$(mktemp "$TMPDIR/cve-2026-23111.XXXXXX") || exit 1
	KERNEL=$("$DIR/cve-2026-23111/run.sh" 2>"$LOG") || STATUS=1
	say "verdict     $KERNEL"
	case $KERNEL in
	SAFE|BROKEN|BLOCKED|UNSUPPORTED)
		DETAIL=$(grep -E '^(result|unshare|open|write)' "$LOG" | tail -n 1 || :)
		[ -z "$DETAIL" ] || say "detail      $DETAIL"
		;;
	*)
		say "unexpected verdict, the run said:"
		sed 's/^/            /' "$LOG"
		STATUS=1
		;;
	esac
fi

if want 47864; then
	hr
	say "CVE-2026-47864 Spring deserialization remote code execution"
	hr
	JAVA_OUT=$("$DIR/cve-2026-47864/run.sh" 2>&1) || STATUS=1
	printf '%s\n' "$JAVA_OUT" | grep -E '^(verdict|marker text|http status)' || true
fi

hr
[ "$STATUS" -eq 0 ] || say "one of the payloads did not reach a verdict"
exit "$STATUS"
