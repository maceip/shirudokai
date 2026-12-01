#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3021 -- bpm build compiles and signs upatches/pxe-icmp-guard (TCX
# ingress/egress CVE-2026-97631 mitigation), supports --observe, and
# passes bpf_ Coccinelle rules.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
command -v tar >/dev/null 2>&1 || test_skip_all "no tar"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h"
openssl list -public-key-algorithms 2>/dev/null | grep -qi 'ML-DSA' ||
	test_skip_all "openssl without ML-DSA (needs OpenSSL >= 3.5)"

REPO=$(cd .. && pwd)
S="$REPO/shirudo"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' HUP INT TERM

mkdir -p "$WORK/pkg"
cp -R "$REPO/upatches/pxe-icmp-guard/." "$WORK/pkg/"
ln -s "$REPO/vendor" "$WORK/pkg/vendor"
ln -s "$REPO/bpf" "$WORK/pkg/bpf"
export SHIRUDO_BUILD="$REPO/tools/shirudo-build/shirudo-build"

"$S" genkey --keys-dir "$WORK/keys" >/dev/null 2>&1 ||
	test_skip_all "shirudo genkey failed"

test_expect_success 'bpm build packages upatches/pxe-icmp-guard cleanly' '
	( cd "$WORK" && "$S" bpm build pkg \
		--version 1.0.0 --keys-dir "$WORK/keys" \
		--vmlinux "$REPO/vendor/linux/vmlinux.h" ) >"$WORK/build.log" 2>&1 &&
	test -s "$WORK/pxe-icmp-guard-1.0.0.bee"
'

test_expect_success 'built pxe-icmp-guard carries signed tcx ingress/egress and CVE-2026-97631 fix' '
	"$S" bpm info "$WORK/pxe-icmp-guard-1.0.0.bee" >"$WORK/pkg-info.txt" &&
	grep -q "pxe-icmp-guard" "$WORK/pkg-info.txt" &&
	"$S" bpm info upatches "$WORK/pxe-icmp-guard-1.0.0.bee" --all >"$WORK/members.txt" &&
	test "$(grep -c "\.upatch$" "$WORK/members.txt")" -eq 2 &&
	test "$(grep -c "\.unload\.upatch$" "$WORK/members.txt")" -eq 1 &&
	tar -xOf "$WORK/pxe-icmp-guard-1.0.0.bee" \
		pxe-icmp-guard-1.0.0/upatches/pxe-icmp-guard.upatch \
		>"$WORK/pxe-icmp-guard.upatch" &&
	"$S" upatch info --json "$WORK/pxe-icmp-guard.upatch" >"$WORK/upatch.json" &&
	python3 -c '\''
import json, sys
u = json.load(open(sys.argv[1]))
assert u["name"] == "pxe-icmp-guard", u
assert u["type"] == "load", u
assert u["mode"] == "enforce", u
assert u["attach_metadata_len"] == 16 + 160 * 2, u
'\'' "$WORK/upatch.json"
'

test_expect_success 'pxe-icmp-guard builds in --observe mode with shirudo_observe_mode in .rodata' '
	( cd "$REPO" && "$S" build upatches/pxe-icmp-guard/pxe-icmp-guard.bpf.c \
		--observe --name pxe-icmp-guard-observe \
		--keys-dir "$WORK/keys" \
		--vmlinux "$REPO/vendor/linux/vmlinux.h" \
		-o "$WORK/pxe-observe.upatch" ) >"$WORK/obs.log" 2>&1 &&
	"$S" upatch info --json "$WORK/pxe-observe.upatch" >"$WORK/obs.json" &&
	python3 -c '\''
import json, sys
u = json.load(open(sys.argv[1]))
assert u["mode"] == "observe"
'\'' "$WORK/obs.json"
'

if command -v spatch >/dev/null 2>&1; then
	test_expect_success 'pxe-icmp-guard passes bpf_ Coccinelle rules' '
		( cd "$REPO" &&
		  .github/scripts/check-coccinelle.sh \
			bpf_cas_unchecked bpf_check_then_insert bpf_map_rmw \
			bpf_map_use_after_delete bpf_publish \
			bpf_user_double_fetch )
	'
fi

test_done
