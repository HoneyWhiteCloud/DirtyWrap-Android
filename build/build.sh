#!/usr/bin/env bash
# dw_netd_root_full - reproducible build script (Linux; requires Android NDK)
#
# Usage:  NDK=/path/to/android-ndk-r28c ./build/build.sh
#
# Expected layout: src/ (sources), files/ (prebuilt blobs: bootstrap, ksud, splicehelper, dfroot-*.ko)
# Output:          files/dw_netd_root_full  (single self-contained aarch64 static binary)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
NDK="$${NDK:-${ANDROID_NDK_HOME:-}}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
  echo "error: set NDK to the Android NDK path (r28c or newer)" >&2
  exit 1
fi
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang"
[ -x "$CC" ] || CC="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android29-clang"
[ -x "$CC" ] || { echo "error: aarch64-linux-android29-clang not found under $NDK" >&2; exit 1; }

WORK="$ROOT/build/work"
rm -rf "$WORK"
mkdir -p "$WORK/blobs" "$WORK/ko"

# 1. blobs embedded via .incbin
cp "$ROOT/files/netd_shell_payload_v2.bin" "$WORK/blobs/netd_payload.bin"
# bootstrap is built from source so its runtime defaults stay in sync with src/bootstrap.c
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer \
    -o "$ROOT/files/bootstrap" "$ROOT/src/bootstrap.c" -Wl,-z,max-page-size=16384
cp "$ROOT/files/bootstrap"    "$WORK/blobs/bootstrap"
cp "$ROOT/files/ksud"         "$WORK/blobs/ksud"
cp "$ROOT/files/splicehelper" "$WORK/splicehelper"
cp "$ROOT/files"/dfroot-*.ko  "$WORK/ko/"

# 2. sources
cp "$ROOT/src/exp_dw.c" "$ROOT/src/elf_parser.c" "$ROOT/src/libcxx.S" "$ROOT/src/include.inc" "$ROOT/src/dw_netd_root_full.c" "$WORK/"
cd "$WORK"

# 3. compile objects
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -I. -Dmain=exp_dw_main -c exp_dw.c -o exp_dw.o
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -I. -c elf_parser.c -o elf_parser.o
$CC -c libcxx.S -o libcxx.o
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -I. -c dw_netd_root_full.c -o dw_netd_root.o

# 4. link single static binary
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -o dw_netd_root_full dw_netd_root.o exp_dw.o elf_parser.o libcxx.o -Wl,-z,max-page-size=16384

cp dw_netd_root_full "$ROOT/files/dw_netd_root_full"
echo "built: $ROOT/files/dw_netd_root_full"
ls -l "$ROOT/files/dw_netd_root_full"
