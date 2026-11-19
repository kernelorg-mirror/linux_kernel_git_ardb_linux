#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Host tests beyond test-libfgk:
#  - permutation and keystream vs the independent Python reference
#    and (if available) OpenSSL's ChaCha20
#  - fgkaslr-apply on synthetic ELF pairs from the test-libfgk model
#  - stripped PT_GNU_FGKASLR runtime application via llvm-objcopy -S
#
# usage: run-tests.sh OBJDIR
set -eu

OBJ=${1:?usage: run-tests.sh OBJDIR}
HERE=$(cd "$(dirname "$0")" && pwd)
T=$OBJ/tests/test-libfgk
APPLY=$OBJ/fgkaslr-apply
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fail=0

python3 "$HERE/fgk_ref.py" selftest

# 1. permutation: C vs Python reference
for i in 1 2 3 4 5 6 7 8; do
	seed=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
	for n in 1 2 5 97 1000 3001; do
		"$T" perm "$seed" "$n" > "$TMP/c"
		python3 "$HERE/fgk_ref.py" perm "$seed" "$n" > "$TMP/py"
		if ! cmp -s "$TMP/c" "$TMP/py"; then
			echo "FAIL: permutation differs from reference: seed=$seed n=$n"
			fail=1
		fi
	done
done
echo "permutation vs Python reference: ok"

# 2. keystream (nonce "FGKASLR\0v1\0\0", counter 0) vs OpenSSL
if command -v openssl >/dev/null 2>&1; then
	seed=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
	# OpenSSL's 16-byte IV is the 32-bit LE block counter followed by the nonce
	iv=00000000$(printf 'FGKASLR\000v1\000\000' | od -An -tx1 | tr -d ' \n')
	head -c 4096 /dev/zero | openssl enc -chacha20 -K "$seed" -iv "$iv" 2>/dev/null |
		od -An -v -tx4 --endian=little | tr -s ' ' '\n' | sed '/^$/d' > "$TMP/ossl"
	"$T" keystream "$seed" 1024 > "$TMP/c"
	if [ -s "$TMP/ossl" ] && cmp -s "$TMP/c" "$TMP/ossl"; then
		echo "keystream vs OpenSSL ChaCha20: ok"
	else
		echo "FAIL: keystream differs from OpenSSL"
		fail=1
	fi
fi

# 3. fgkaslr-apply on synthetic ELF pairs (independent model)
for s in 1 2 3 4 5 6 7 8 9 10 11 12; do
	seed=$("$T" gen-elf $s "$TMP/m$s")
	"$APPLY" --verify "$TMP/m$s.canon" > /dev/null
	"$APPLY" --seed="$seed" "$TMP/m$s.canon" -o "$TMP/m$s.out"
	if ! cmp -s "$TMP/m$s.out" "$TMP/m$s.expect"; then
		echo "FAIL: fgkaslr-apply output differs from model (case $s)"
		cmp "$TMP/m$s.out" "$TMP/m$s.expect" | head -3
		fail=1
	fi
	"$APPLY" --seed="$seed" --runtime --copy "$TMP/m$s.canon" -o "$TMP/m$s.rt"
	if ! cmp -s "$TMP/m$s.rt" "$TMP/m$s.expect-rt"; then
		echo "FAIL: fgkaslr-apply --runtime output differs from model (case $s)"
		fail=1
	fi
	# applying twice must be refused
	if "$APPLY" --seed="$seed" "$TMP/m$s.out" -o "$TMP/m$s.twice" 2>/dev/null; then
		echo "FAIL: applied input accepted (case $s)"
		fail=1
	fi
	# print-perm agrees with the reference
	n=$("$APPLY" --seed="$seed" --print-perm "$TMP/m$s.canon" | wc -l)
	"$APPLY" --seed="$seed" --print-perm "$TMP/m$s.canon" > "$TMP/pp"
	python3 "$HERE/fgk_ref.py" perm "$seed" "$n" > "$TMP/py"
	cmp -s "$TMP/pp" "$TMP/py" || { echo "FAIL: --print-perm (case $s)"; fail=1; }
done
echo "fgkaslr-apply on synthetic ELF pairs: done"

# 4. stripping like arch/x86/boot/compressed/vmlinux.bin keeps .gnu.fgkaslr,
#    which PT_GNU_FGKASLR covers, and drops .gnu.fgkaslr.rela with the
#    file-only entries; the stripped image still applies through the segment
OBJCOPY=${OBJCOPY:-llvm-objcopy}
if command -v "$OBJCOPY" >/dev/null 2>&1; then
	seed=$("$T" gen-elf 3 "$TMP/s3")	# odd: final form, with the segment
	"$OBJCOPY" -R .comment -S "$TMP/s3.canon" "$TMP/s3.strip"
	secs=$(llvm-readelf -S "$TMP/s3.strip" 2>/dev/null || readelf -S "$TMP/s3.strip")
	if ! echo "$secs" | grep -q '\.gnu\.fgkaslr ' ||
	   echo "$secs" | grep -q '\.gnu\.fgkaslr\.rela'; then
		echo "FAIL: $OBJCOPY -S did not keep exactly the segment's sections"
		fail=1
	fi
	"$APPLY" --verify --runtime "$TMP/s3.strip" > /dev/null || { echo "FAIL: verify stripped"; fail=1; }
	"$APPLY" --seed="$seed" --runtime "$TMP/s3.strip" -o "$TMP/s3.strip.out"
	python3 - "$TMP/s3.strip.out" "$TMP/s3.expect-rt" << 'PYEOF' || fail=1
import struct, sys
def load_segs(path):
    d = open(path, 'rb').read()
    phoff, = struct.unpack_from('<Q', d, 32)
    phentsize, phnum = struct.unpack_from('<HH', d, 54)
    out = []
    for i in range(phnum):
        t, fl, off, va, pa, fsz, msz = struct.unpack_from('<IIQQQQQ', d, phoff + i * phentsize)
        if t == 1:
            out.append((va, msz, d[off:off+fsz]))
    return out
a, b = load_segs(sys.argv[1]), load_segs(sys.argv[2])
if a != b:
    print("FAIL: PT_LOAD bytes differ after PT_GNU_FGKASLR runtime apply")
    sys.exit(1)
PYEOF
	echo "stripped image through PT_GNU_FGKASLR: done"
fi

# 5. fgkaslr-apply --seed-from=<elf> on synthetic ET_CORE VMCOREINFO images
seed=$("$T" gen-elf 1 "$TMP/kc")
"$T" gen-kcore valid "$seed" "$TMP/kcore.valid"
"$APPLY" --seed="$seed" "$TMP/kc.canon" -o "$TMP/kc.by-seed"
"$APPLY" --seed-from="$TMP/kcore.valid" "$TMP/kc.canon" -o "$TMP/kc.by-kcore"
if ! cmp -s "$TMP/kc.by-seed" "$TMP/kc.by-kcore"; then
	echo "FAIL: --seed-from output differs from --seed"
	fail=1
fi
"$APPLY" --seed="$seed" --runtime "$TMP/kc.canon" -o "$TMP/kc.rt-seed"
"$APPLY" --seed-from="$TMP/kcore.valid" --runtime "$TMP/kc.canon" -o "$TMP/kc.rt-kcore"
if ! cmp -s "$TMP/kc.rt-seed" "$TMP/kc.rt-kcore"; then
	echo "FAIL: --seed-from --runtime output differs from --seed --runtime"
	fail=1
fi
"$APPLY" --seed="$seed" --print-perm "$TMP/kc.canon" > "$TMP/kc.pp-seed"
"$APPLY" --seed-from="$TMP/kcore.valid" --print-perm "$TMP/kc.canon" > "$TMP/kc.pp-kcore"
if ! cmp -s "$TMP/kc.pp-seed" "$TMP/kc.pp-kcore"; then
	echo "FAIL: --seed-from --print-perm differs from --seed --print-perm"
	fail=1
fi
"$APPLY" --dump --seed="$seed" "$TMP/kc.canon" > "$TMP/kc.dump-seed"
"$APPLY" --dump --seed-from="$TMP/kcore.valid" "$TMP/kc.canon" > "$TMP/kc.dump-kcore"
if ! cmp -s "$TMP/kc.dump-seed" "$TMP/kc.dump-kcore"; then
	echo "FAIL: --dump --seed-from differs from --dump --seed"
	fail=1
fi

# Mutual exclusion and malformed/missing VMCOREINFO negative cases
if "$APPLY" --seed="$seed" --seed-from="$TMP/kcore.valid" \
   "$TMP/kc.canon" -o "$TMP/kc.bad" 2>/dev/null; then
	echo "FAIL: --seed with --seed-from accepted"
	fail=1
fi
for mode in no-vmcoreinfo no-seed huge-note; do
	"$T" gen-kcore "$mode" "" "$TMP/kcore.$mode"
	if "$APPLY" --seed-from="$TMP/kcore.$mode" \
	   "$TMP/kc.canon" -o "$TMP/kc.bad" 2>/dev/null; then
		echo "FAIL: --seed-from accepted invalid core ($mode)"
		fail=1
	fi
done
short_hex=$(printf '%.63s' "$seed")
long_hex="${seed}a"
non_hex="0g$(printf '%.62s' "$seed")"
for bad_seed in "$short_hex" "$long_hex" "$non_hex"; do
	"$T" gen-kcore custom-seed "$bad_seed" "$TMP/kcore.badhex"
	if "$APPLY" --seed-from="$TMP/kcore.badhex" \
	   "$TMP/kc.canon" -o "$TMP/kc.bad" 2>/dev/null; then
		echo "FAIL: --seed-from accepted malformed FGKASLR_SEED=$bad_seed"
		fail=1
	fi
done
echo "fgkaslr-apply --seed-from VMCOREINFO: ok"

if [ $fail = 0 ]; then
	echo "run-tests: all tests passed"
else
	echo "run-tests: FAILURES"
fi
exit $fail
