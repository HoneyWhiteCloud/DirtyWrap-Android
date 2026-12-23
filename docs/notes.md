# Technical notes

This file collects details that are too long for the main README.

## 1. DirtyWrap (CVE-2026-145930) write primitive

- Bug: in `net/tls/tls_sw.c`, `tls_clone_plaintext_msg()` / `sk_msg_clone()` on the software kTLS
  send path. After a `splice()` into a kTLS record, the copy cursor is left on `sg.end` (a free
  slot). If the next `send()` hits the `sk_msg_clone()` coalescing shortcut (new chunk begins
  exactly where the last slot ends, same page), no new slot is added and the copy loop wraps
  around the ring to `sg.start`, which can be a spliced file page-cache page.
- Sequence used here (per 4 KB page, never crossing a page boundary):
  1. `socket(AF_INET, SOCK_STREAM)` loopback self-connect, `TCP_ULP="tls"`, `TLS_TX` (TLS 1.2, AES-GCM-128, zero key)
  2. `splice(file -> pipe)` then `splice(pipe -> tls_sock, SPLICE_F_MORE)`   (slot 0 = file page)
  3. `send(socketpair_a, 16 bytes)` + `splice(socketpair_b -> pipe -> tls_sock, SPLICE_F_MORE)` (slot 1, fills the GCM tag room)
  4. `send(tls_sock, payload, MSG_MORE)`  -> cursor wrap -> payload lands on slot 0 = file page cache
  5. `send(tls_sock, "Z", 1)` to flush; verify the complete range with `pread` / crash_dump-bridge read. Every attempt uses a newly created transport and is destroyed immediately afterwards
- `splice_to_socket()` exists since ~6.5 (deterministic path). On older kernels the exploit needs a race.
- The older-kernel race is implemented in `src/dw_race.h`: a helper thread sends one byte (`MSG_MORE`) and then the payload while the main thread splices a multi-segment pipe (file page + `16-n` socketpair filler + one-byte `vmsplice` gadget). Each record carries at most 15 payload bytes. The deterministic path is tried first once; if it makes no progress, the race path writes the remaining chunks with readback verification.
- Affected: v4.20 .. before the fix (6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9 / 7.4-rc6).

## 2. The chain (why each step exists)

1. **Stage 0 (netd)**: shell can read `/system/bin/iptables` (system_file) but cannot write it.
   DirtyWrap overwrites its page cache entry (`e_entry`, parsed at runtime) with a freestanding
   payload carrying a per-run 128-bit authentication token. Toggling wifi / airplane-mode makes netd re-`fork+exec`
   `/system/bin/iptables-restore`; the new process inherits `u:r:netd:s0` + uid 0 and runs the
   payload. The payload answers netd's `#PING` keep-alive, clears supplementary groups
   (`setgroups(0)`, `setgid(0)`, `setuid(0)`) and listens on 127.0.0.1:45678, giving a persistent
   netd-domain root shell.
2. **crash_dump64 bridge**: any domain can exec `crash_dump_exec` and transitions to `crash_dump`
   (AOSP policy). `crash_dump` can read `vendor_file`. Patching `crash_dump64` +0x0 with a small
   `splicehelper` gives us a way to splice/read `vendor_file` pages from a parent process.
3. **dfroot.ko into vendor_file**: the LKM is written (page by page) into a vendor `.so`
   (`/vendor/lib64/libstagefright_aidl_bufferpool2.so` etc.).
4. **libc++ hook**: DirtyWrap writes 480 bytes of shellcode into the executable segment slack of
   `/system/lib64/libc++.so` and a 4-byte `B` branch at `std::ostream::sentry::sentry()`
   (the exact offsets are resolved from `.dynsym` at runtime; a leading BTI/PAC instruction is skipped).
5. **init tid=1 trigger**: double-fork creates an orphan reaped by init; init's main thread (tid=1)
   does `LOG(INFO) << ...` -> `std::ostream::sentry` -> shellcode runs with uid 0, tid 1.
   The shellcode checks uid/tid, creates a one-shot lock `/dev/df<pid>`, clones a worker that writes
   `u:r:vendor_modprobe:s0` to `/proc/self/attr/exec` and execs `/vendor/bin/insmod <vendor .so>`.
6. **LKM**: sets `selinux_state = false` (permissive), patches OEM hooks if present
   (`oplus_exe_block_ret_handler`, `oplus_root_check_post_handler`, `task_defex_enforce`,
   `task_defex_user_exec`), then runs `call_usermodehelper` -> `/data/local/tmp/dwroot/bootstrap`.
7. **bootstrap**: reads `dwroot.conf`, optionally adopts zygote env, sets partitions RO,
   runs `ksud late-load --kmi <kmi> --allow-shell --package-name com.sukisu.nova` (optional; non-fatal).
8. **Full root shell**: `full` connects to the 45678 netd shell, writes `u:r:su:s0` into
   `/proc/self/attr/exec` and execs `sh -i`; because SELinux is permissive, the shell gets
   `context=u:r:su:s0`, `uid=0 gid=0 groups=0`.

## 3. Why the final shell is `u:r:su:s0` and not `u:r:netd:s0`

The 45678 shell process is in `u:r:netd:s0`. Under permissive SELinux, writing `u:r:su:s0` to
`/proc/self/attr/exec` and exec'ing a binary applies the requested context (no policy check blocks it).
`full` does exactly that before starting the interactive shell.

**Do not `setenforce 1` inside it** - `su` has no allow rules in the policy, so Enforcing kills the shell.
Reboot to restore Enforcing.

## 4. Cross-device design

- **ELF entry dynamic parse**: `elf_entry_offset()` reads ELF64 header, finds the PT_LOAD containing
  `e_entry`, computes `file_offset = p_offset + (e_entry - p_vaddr)`.
- **Restore snapshot instead of an embedded ROM blob**: `cmd_setup()` saves the original bytes of
  the resolved iptables entry region under `/data/local/tmp/dwroot/` before patching; `cmd_restore()`
  only restores that snapshot after checking the target still contains the expected payload.
  There is no hardcoded iptables offset or original-byte blob in the binary.
- **KMI auto-detect**: parse `androidN-M.m` from `uname -r`, write `kmi=` into `dwroot.conf`;
  `exp_dw.c:select_ko_image()` picks the matching embedded `dfroot.ko`. If the KMI cannot be
  detected, `bootstrap` omits `--kmi` so `ksud` auto-detects it instead of assuming a test-device KMI.
- **libc++ symbol dynamic resolve**: `elf_parser.c:find_hook_target()` reads `.dynsym`/`.dynstr`,
  resolves `_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE6sentryC1ERS3_`, skips PACIASP/PACIBSP/BTI/BTI c
  (advances +4), and finds a code cave (`find_code_cave`: tail-page slack first, then the largest zero run).
- **9 KMI LKMs**: the 8 stock variants use ddK containers `ghcr.io/ylarod/ddk-min:<kmi>-20260828`
  for android12-5.10, 13-5.10, 13-5.15, 14-5.15, 14-6.1, 15-6.6, 16-6.12, 17-6.18. The
  `android13-6.1` variant is built from the 6.1 source tree configured with the target's
  `/proc/config.gz` (CONFIG_MODVERSIONS=n, CONFIG_MODULE_SIG=n) and kernel release
  `6.1.158-g0c90679a3d25`, producing vermagic
  `6.1.158-g0c90679a3d25 SMP preempt mod_unload aarch64` and no `__versions` section.
  Same KMI across minor versions works because `same_magic()` ignores the version prefix when the
  module has CRCs and `dfroot.ko` has an empty `__versions` section (no CRC checks at all).

## 5. Runtime logging

- `src/dw_log.c` / `src/dw_log.h` wrap stdout/stderr calls in the main binary. At startup the
  program resolves its own directory through `/proc/self/exe` and creates
  `dirtywrap_<YYYYMMDD_HHMMSS>.log` there (a numeric suffix is added if the name already exists).
- Console output keeps its original stdout/stderr stream and ordering; the log file receives the
  same bytes with a `[YYYY-MM-DD HH:MM:SS.mmm]` prefix on every line, plus a startup header and an
  exit-code footer. The active path is printed as `[*] log file: ...`.
- The startup header includes a device-info snapshot gathered without root: uname/kernel release,
  Android release/SDK/build fingerprint/product/ABI/boot-state properties, uid/gid, SELinux context
  and enforce state, seccomp/capabilities, page size and CPU count, a KMI hint, `/proc/kallsyms`
  route/symbol hints (`splice_to_socket`, `selinux_state`, OEM hooks, etc.), kTLS indicators and the
  presence of relevant system/vendor paths. The console also gets a one-line device summary.

## 6. Tested device facts (OnePlus CPH2653, Android 16)

- Kernel `6.6.144-android15-8-g93e223c276e7-abogki500782043-4k`, KMI `android15-6.6`.
- `CONFIG_MODULES=y`, `CONFIG_MODVERSIONS=y`, `CONFIG_MODULE_SIG=y` (FORCE off), `CONFIG_KPROBES=y`,
  `CONFIG_SECURITY_SELINUX_DEVELOP=y`, `CONFIG_RANDSTRUCT_NONE=y`, `CONFIG_CFI_CLANG=y`,
  `CONFIG_STATIC_USERMODEHELPER` not set.
- `tls` module already loaded in `/proc/modules`.
- `/system/lib64/libc++.so` sha256 `2267f93b...`; `sentryC1` at `0xa89f8` (first insn `blr x8`, no BTI/PAC),
  RX PT_LOAD tail `0xf6d80` (640B slack), hook at `0xa49fc` (after +4), `B` distance `0x4e388` (in +/-128MB).
- `/apex/com.android.runtime/bin/crash_dump64` is `crash_dump_exec`; `/vendor/lib64/libbinderdebug.so`
  and `libstagefright_aidl_bufferpool2.so` are `vendor_file`.

## 7. Device/OEM-specific items kept intentionally

- `src/dfroot.c` optionally patches Oppo/OnePlus hooks (`oplus_exe_block_ret_handler`,
  `oplus_root_check_post_handler`) and Samsung DEFEX hooks (`task_defex_enforce`,
  `task_defex_user_exec`). These are symbol-presence-based compatibility patches: if the symbol is
  absent they are skipped, so they are not required on other devices.
- `src/bootstrap.c` sets the `steady` partition read-only when present (Oplus-specific) and defaults
  the manager package to `com.sukisu.nova` (SukiSU Nova); both are configurable/conditional and are
  not tied to a single device model.
- The embedded `dfroot-*.ko` files are KMI-specific ddK-min builds, not per-model kernel dumps.
  `files/ksud` is the generic SukiSU Nova `ksud` binary. Neither contains a model-name allowlist.
- `src/dfroot.c` writes the first byte of `selinux_state` assuming the tested kernel layout
  (`CONFIG_SECURITY_SELINUX_DEVELOP=y`, `CONFIG_RANDSTRUCT_NONE=y`); this remains a kernel-config
  assumption to validate on new targets.

## 8. LSPrivilege CVE-2026-43284 alignment

Reference: LSPrivilege's original 43284 backend (`app/src/main/cpp/backends/43284glued/exp.c`
at pre-removal commit `23247e414d3b811ea9668ff366396a235a5f43d4`). The following logic was
adopted without copying the unrelated ESP/IpSec transport:

- **16-byte aligned hook save/restore** (`patch_hook()` / `cleanup()`): shellcode is padded to a
  16-byte multiple; the shellcode region is saved/restored at its exact offset, while the branch
  is written into a saved 16-byte block aligned around the hook word (`hook_off & ~15`). The old
  code saved only 4 bytes at `hook_off` and wrote a 4-byte branch, which could not restore the
  surrounding block after a partial/split run.
- **No blind idempotence**: if the hook site already contains a branch equal to ours, `patch_hook`
  now refuses to continue instead of returning success. That branch may belong to a different
  shellcode; stacking a second hook would corrupt the library.
- **Best-effort page-cache drop**: after restoring libc++.so, `cleanup()` calls
  `posix_fadvise(POSIX_FADV_DONTNEED)` on `crash_dump64` and the vendor carrier. This is the same
  cleanup idea as LSPrivilege's `fadvise_drop()`; reboot is still the authoritative reset.
- **Per-run identity**: the one-shot mutex becomes `/dev/df<8 hex chars>` using pid+urandom, so a
  pid reused after reboot cannot hit a stale `/dev/df*` file; an existing same-tag mutex is removed.
  `/dev/dwdone*`/`/dev/dwfail*` markers use the same tag.
- **Fail early, not mid-write**: `preflight_paths()` checks the fixed chain paths before touching
  any page cache; KMI selection now requires an exact `androidN-major.minor` match (no
  cross-android-release fallback); vendor candidates are probed with `F_OK` and setup aborts
  instead of patching the first non-existent candidate.
- **Bridge diagnostics**: `read_vendor_content()` handles partial reads and reports splicehelper
  exit codes (open/read/write/pipe-sanitized) instead of only a hex status.
