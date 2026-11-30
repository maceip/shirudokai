#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo

set -eu
# If the guest booted without an RTC (clock behind cert.der mtime), advance
# the initrd clock past cert.der so keyring notBefore checks admit test keys.
cert_ts=$(stat -c %Y /etc/shirudo/keys/cert.der 2>/dev/null ||
	/sysroot/usr/bin/stat -c %Y /etc/shirudo/keys/cert.der 2>/dev/null ||
	printf '0\n')
now_ts=$(date +%s 2>/dev/null || /sysroot/usr/bin/date +%s 2>/dev/null ||
	printf '0\n')
if [ "$cert_ts" -gt 0 ] && [ "$now_ts" -lt "$cert_ts" ]; then
	target_ts=$((cert_ts + 60))
	date -u -s "@$target_ts" >/dev/null 2>&1 ||
		/sysroot/usr/bin/date -u -s "@$target_ts" >/dev/null 2>&1 || :
fi
mkdir -p /sysroot/usr/local/bin /sysroot/var/lib/shirudo/keys/trusted
cp /usr/local/bin/shirudo /sysroot/usr/local/bin/shirudo
chmod 0755 /sysroot/usr/local/bin/shirudo
cp /etc/shirudo/keys/cert.der /sysroot/var/lib/shirudo/keys/cert.der
cp /etc/shirudo/keys/trusted/* /sysroot/var/lib/shirudo/keys/trusted/
chmod 0700 /sysroot/var/lib/shirudo /sysroot/var/lib/shirudo/keys \
	/sysroot/var/lib/shirudo/keys/trusted
