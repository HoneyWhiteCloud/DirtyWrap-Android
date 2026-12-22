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
NDK="${NDK:-${ANDROID_NDK_HOME:-}}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
  echo "error: set NDK to the Android NDK path (r28c or newer)" >&2
  exit 1
fi
HOST_TAG="linux-x86_64"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) HOST_TAG="windows-x86_64" ;;
  Darwin) HOST_TAG="darwin-x86_64" ;;
esac
CC="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/aarch64-linux-android29-clang"
if [ ! -x "$CC" ] && [ -x "$CC.cmd" ]; then CC="$CC.cmd"; fi
[ -x "$CC" ] || CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android29-clang"
[ -x "$CC" ] || { echo "error: aarch64-linux-android29-clang not found under $NDK" >&2; exit 1; }
OBJCOPY="$(dirname "$CC")/llvm-objcopy"
if [ ! -x "$OBJCOPY" ] && [ -x "$OBJCOPY.exe" ]; then OBJCOPY="$OBJCOPY.exe"; fi
[ -x "$OBJCOPY" ] || { echo "error: llvm-objcopy not found under $NDK" >&2; exit 1; }

WORK="$ROOT/build/work"
if [ "${ALLOW_PREBUILT_KO:-0}" != "1" ]; then
  for ko in "$ROOT/files"/dfroot-*.ko; do
    if [ "$ROOT/src/dfroot.c" -nt "$ko" ]; then
      echo "error: $ko predates src/dfroot.c; rebuild the KMI modules first" >&2
      echo "       or explicitly set ALLOW_PREBUILT_KO=1 to embed the old modules" >&2
      exit 1
    fi
  done
fi
rm -rf "$WORK"
mkdir -p "$WORK/blobs" "$WORK/ko"

# 1. blobs embedded via .incbin
$CC -O2 -nostdlib -static -ffreestanding -fno-stack-protector \
    -fno-unwind-tables -fno-asynchronous-unwind-tables -fomit-frame-pointer \
    -Wl,-e,_start -Wl,-N \
    -o "$WORK/netd_payload.elf" "$ROOT/src/netd_shell_payload_v2.c"
$OBJCOPY -O binary "$WORK/netd_payload.elf" "$ROOT/files/netd_shell_payload_v2.bin"
cp "$ROOT/files/netd_shell_payload_v2.bin" "$WORK/blobs/netd_payload.bin"
$CC -O2 -nostdlib -static -ffreestanding -fno-stack-protector \
    -fomit-frame-pointer -Wl,-z,max-page-size=4096 \
    -o "$ROOT/files/splicehelper" "$ROOT/src/splicehelper.c" "$ROOT/src/syscalls.S"
# bootstrap is built from source so its runtime defaults stay in sync with src/bootstrap.c
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer \
    -o "$ROOT/files/bootstrap" "$ROOT/src/bootstrap.c" -Wl,-z,max-page-size=16384
cp "$ROOT/files/bootstrap"    "$WORK/blobs/bootstrap"
cp "$ROOT/files/ksud"         "$WORK/blobs/ksud"
cp "$ROOT/files/splicehelper" "$WORK/splicehelper"
cp "$ROOT/files"/dfroot-*.ko  "$WORK/ko/"

# 2. sources
cp "$ROOT/src/exp_dw.c" "$ROOT/src/elf_parser.c" "$ROOT/src/libcxx.S" "$ROOT/src/include.inc" "$ROOT/src/dw_race.h" "$ROOT/src/dw_log.h" "$ROOT/src/dw_log.c" "$ROOT/src/dw_netd_root_full.c" "$WORK/"
cd "$WORK"

# 3. compile objects
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -I. -Dmain=exp_dw_main -c exp_dw.c -o exp_dw.o
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -I. -c elf_parser.c -o elf_parser.o
$CC -c libcxx.S -o libcxx.o
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -I. -c dw_log.c -o dw_log.o
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -I. -c dw_netd_root_full.c -o dw_netd_root.o

# 4. link single static binary
$CC -O2 -static -fno-stack-protector -fomit-frame-pointer -o dw_netd_root_full dw_netd_root.o exp_dw.o elf_parser.o libcxx.o dw_log.o -Wl,-z,max-page-size=16384

cp dw_netd_root_full "$ROOT/files/dw_netd_root_full"
echo "built: $ROOT/files/dw_netd_root_full"
ls -l "$ROOT/files/dw_netd_root_full"
