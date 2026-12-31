# SukiSU-Nova build for Galaxy A05 (SM-A055F) — s20 session

**Status: CI GREEN — run `52861551640` (SUCCESS), artifact `samsung-a05m-OSS-CXF4-sukisu-nova-4bec532d-susfs-v2.4.0-hide-v8-port` (id `18287384570`, ~29.5 MB).**
**⚠ On-device finding: manager showed "No SukiSU kernel detected" preview mode → root cause found + fixed: Nova builtin installs the manager's `[ksu_driver]` fd from `ksu_handle_setresuid` (3-arg `ruid/euid/suid` ABI), and the committed tree had no setresuid call site. Fixed by the `nova-compat` fixup pass wiring `ksu_handle_setresuid(ruid, euid, suid)` into `__sys_setresuid`; rebuilt GREEN as run `52886556767`, artifact id `18297293500` — USE THIS BUILD.**
This Image replaces the KernelSU-Next driver with SukiSU-Nova (builtin pin `4bec532d`) on the
same proven base: OSS `A055FXXS5CXF4` + CXF4 overlay + G85-JDM connectivity + SUSFS v2.4.0 +
SELinux-hide v8 (ported). Zero kernel-tree edits were made for this port.

## What this build is

| Component | Value |
|---|---|
| Base | OSS `A055FXXS5CXF4` tree (`linux-4.19.y`, 4.19.325) + CXF4 overlay + G85-JDM connectivity (always on) |
| Root driver | **SukiSU-Nova `builtin` branch @ `4bec532dd447e2852aa8932afa768255350c103a`** (4692 commits) |
| Reported version | **30691** (Nova Makefile: 30000 + 4692 − 4001; `LOCAL_COUNT`/`VERSION_TAG` pinned for reproducible CI) |
| Manager | **`SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk`** — official v3.0.0 release asset, `com.sukisu.nova`, versionCode 35000, supercall UAPI **6** |
| SUSFS | v2.4.0 kernel side (committed tree) + Nova native supercall dispatch; AVC log spoofing + priority UID filter gated on |
| Hook mode | Manual syscall hooks (Nova builtin hardwires them); `kernel/nova_compat.c` bridges the committed `char __user*` call-site ABI onto Nova handlers |
| SELinux-hide | **v8 engine ported byte-identical** (production 828-line `feature/selinux_hide.c`; `<5.10` rules path; trusted SID routing; `ksu_late_loaded` builtin semantics) |
| KPM | OFF (Nova compiles KPM out below 5.10 — no-op on 4.19) |
| KPROBES | OFF (no Nova dependency) |
| Out of scope | GKI 6.6/UI7, Magisk-primary, NoMount (Nova+SUSFS first; NoMount optional follow-up) |

## Why `builtin@4bec532d`

- The `builtin` branch is Nova's classic manual-hook line: it keeps the `ksu_handle_*`
  call-site ABI the committed 4.19 tree speaks and ships full SUSFS dispatch
  (`supercall/dispatch.c`: sus path/kstat/map/uname/cmdline/open-redirect/priority/AVC).
- `builtin-new@5a3ec414` was **rejected** in recon: LSM-security-hook architecture plus
  non-SUSFS-exclusive Kconfig options — wrong shape for a 4.19 non-GKI manual-hook target.
- Nova's single-TU unity build (`ksu-y := ksu_main.o`, everything `#include`d) made the
  port mechanical: `nova_compat.c` is `#include`d right before the v8 engine.

## The A05m compat shim (`nova-0001-compat-shim.patch`)

The committed kernel tree speaks `char __user*` manual-hook signatures; Nova's handlers are
`struct filename`/`user_arg_ptr`-based, and its SUSFS-mode exec path **rewrites
`(*filename_ptr)->name` in place**, which only works after `getname()`. The shim therefore:

- **execve / compat_execve** → stack-built `struct filename` → Nova `ksu_handle_execveat_ksud`
  (second-stage / zygote detection; that handler never rewrites the name).
- **su → ksud/sh escape** → re-implemented with the production-proven KSUN 0001 semantics:
  the user filename pointer is swapped to a **real user-stack buffer copy**
  (`userspace_stack_buffer`), so the syscall's own `getname()` consumes the redirect —
  Nova's in-place memcpy variant cannot do this pre-getname. The nofault→faulting read
  retry (production fix) is kept.
- **faccessat / newfstatat** → same user-stack `sh` swap; Nova's SUSFS variants renamed
  `*_nova` (dead code, kept for reference).
- **read(2)** → 1-arg contract → renamed `ksu_handle_sys_read_nova` (3-arg).
- Defines `ksu_init_rc_hook` and `ksu_late_loaded` (builtin-boot semantics: KSU starts in
  `kernel_init`, not late-loaded).
- Input / reboot call sites are native to Nova (signatures matched). setresuid runs through
  Nova's LSM hook.

## 4.19 bring-up fixes (s20 CI chain, runs `52838349264`→`52861551640`)

Nova builtin had never been compiled on 4.19; seven CI iterations surfaced and fixed:

1. **Call-site fixups**: the Nova flow uses the DEFAULT `apply-hook-fixups.py` mode
   (production `char __user*` ABI) — the shim bridges that ABI; Nova's own SUSFS-Inline
   sites are wrong for this tree.
2. **Setup location**: `setup-sukisu-nova.sh` is copied into `$OSS_ROOT/scripts/kernelsu`
   and invoked there (it computes ROOT from its own path, like KSUN production).
3. **`linux/static_call.h`** (5.10+) in `kernel_includes.h` → `≥5.10` guard.
4. **Preinit runner forced OFF**: Nova auto-enables its nolibc preinit runner when
   `usr/include` exists; the runner needs clone3 + uapi `linux/mount.h` (5.11+). The
   Makefile condition is now a never-true literal (`ifeq (preinit_disabled_on_419,y)`)
   → `KSU_NO_PREINIT` (production KSUN parity: no preinit surface either).
5. **`sepol_expected_argc`** dropped to non-static in `rules.c` (v8 `selinux_hide.h`
   declares it non-static); **`kpm.c` do_kpm** uses `ksu_access_ok` (2-arg `access_ok`
   is the 5.x form).
6. **AVC supercall guard**: Nova's `dispatch.c` `CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING`
   case wrapped in `#ifdef CONFIG_KSU_SUSFS_AVC_LOG_SPOOFING` (KSUN does the same).
7. **Missing driver Kconfig symbols added** (`kernel/Kconfig` in 0001): the committed
   kernel references three `CONFIG_KSU_*` symbols defined by the *driver* Kconfig, and
   Nova defines none of them — the defconfig values were silently dropped:
   - `KSU_MANUAL_HOOK` (defconfig `=y`) — guards **every** committed manual-hook call
     site; without it all hooks would have compiled out silently.
   - `KSU_SELINUX_419_POLICY_LOCK` (`default y`) — 4.19 in-place policy model
     (mirrors the official-KSU susfs patch).
   - `KSU_SUSFS_AVC_LOG_SPOOFING` (defconfig `=y`) — gates the `fs/susfs.c` AVC block
     + manager toggle; CI gate expects `susfs_set_avc_log_spoofing` in vmlinux.
8. **4.19 compat symbols in `nova_compat.c`** (with forward prototypes): plain
   `ksu_filp_open_compat` wrapper (production KSUN's unconditional form) and raw
   `strncpy_from_user_nofault` (set_fs path pre-5.8) — referenced by the bridge/sulog
   but only compiled by Nova's `kernel_compat.h` for <4.10/HISI/WORKAROUND configs.
9. **Manager fd install (on-device finding, run `52886556767`)**: the Nova manager
   detects the kernel only via the `[ksu_driver]` anon fd the kernel installs into the
   app at zygote spawn — `ksu_handle_setresuid` (`hook/lsm_hook.c`, CONFIG_KSU_SUSFS
   branch, 3-arg ABI, self-gated `cur_uid==0` + zygote SID → `is_uid_manager(ruid)` →
   `ksu_install_fd()` + seccomp disable). Without the `__sys_setresuid` call site the
   manager falls to preview mode ("No SukiSU kernel detected") while `su` still works
   (escape + crowning are fd-independent; the legacy prctl fallback does not exist in
   Nova). Fixed by the `nova-compat` fixup mode (`apply-hook-fixups.py`, reuses
   `fix_setresuid_bakasu` whose signature matches the builtin exactly) run as a second
   pass after the default KSUN-production pass, with a hard CI grep gate on
   `kernel/sys.c`.

## SELinux-hide v8 port (`nova-0002-selinux-hide-v8-port.patch`)

- `feature/selinux_hide.{c,h}` replaced with the production engine (**byte-identical**; only
  the `compat/kernel_compat.h` include path adapted to Nova's layout).
- The v8 engine self-activates on this tree: Samsung's 4.19 backport carries
  `struct selinux_state`, so Nova's Makefile probe defines
  `KSU_COMPAT_HAS_SELINUX_STATE` → `KSU_COMPAT_USE_SELINUX_STATE` — the backup/status
  machinery compiles in exactly like production.
- `rules.c`: `ksu_selinux_hide_backup_policy(db)` gate re-anchored in Nova's `<5.10`
  `get_policydb()` path (never add KSU labels before the pre-rules lookup view is ready).
- `selinux.c`: trusted routing wired at `transive_to_domain`, `cached_su_sid`,
  `ksu_file_sid` (the three KSU-identity SID resolutions; Nova's susfs sid sites resolve
  non-KSU contexts and stay unwrapped, matching production).
- v8 was 5.10+-gated in Nova's `ksu_main.c`/`ksud.c`; those gates are **removed**
  (Nova builtin hardwires manual hooks — no hook-mode Kconfig symbols exist).

## Reproducibility

- Setup: `scripts/kernelsu/setup-sukisu-nova.sh` (SHA-pinned patches
  `e7b9a1d8…` = 0001 compat-shim+Kconfig / `1b93438b…` = 0002 v8 port, full marker
  battery, refuses shallow/wrong-pin/wrong-UAPI).
- Nova Makefile queried GitHub for the commit count and release tag at build time; both are
  pinned (`LOCAL_COUNT := $(git_commit_count)`, `VERSION_TAG := 3.0.0`) so artifact identity
  cannot drift with upstream.
- CI: input `oss_cxf4_nova=true` (refuses combination with bakasu/finasu/vanilla/nomount/
  ksun_uapi7). KSUN production artifacts remain reproducible with the flag off.

## Residuals — read before flashing

1. **Detector parity is NOT claimed.** The v8 behaviors proven on KSUN (Duck hide-v8 card
   CLEAR, Honeypot, TrickyStore green) are *re-proven only by the flash checklist below*.
   The engine is byte-identical and the kernel-side helpers are the same committed files,
   but the driver plumbing (shim, un-gated init, Nova rules path) is new on-device surface.
2. **Luna detector surface for this Image is unknown** (no on-device data; the s19 label
   taxonomy applies once a detector run is captured).
3. **su→ksud escape semantics** rest on the re-implemented 0001 path (the shim reuses the
   production code shape, but the surrounding driver is Nova's).
4. Manager toggle = control plane; kernel enforcement is the v8 engine. "Nova default
   only" was explicitly rejected as insufficient.
5. SUSFS card should report **Supported v2.4.0**; Manager Working with versionCode 35000.
   If you install the KSUN dev manager (33768/UAPI 7) it will refuse to pair — that is
   expected, not a fault.

## On-device flash checklist

1. Boot the Image with **stock userdata** (no module cleanup dance first).
2. Verify basics: camera, flashlight, **Wi-Fi on + BT on** (connectivity regression gate).
3. Clear other managers' `/data/adb` (KSUN/Magisk/APatch leftovers) and install **only**
   `SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk`.
4. Manager must show: **Working** + **SUSFS Supported v2.4.0**; supercalls must succeed
   (that proves UAPI 6 pairing).
5. SELinux-hide toggle ON (v8 engine; default-off until first status open snapshot).
6. Root shell: `su` must route to ksud (watch `dmesg | grep -E "su->ksud|sys_execve"`).
7. Run the battery, one variable per boot, detector apps **outside** HMA hide config:
   - Honeypot (full: C1–C5, VFS, TEE w/ TrickyStore on) — regression bar: CLEAN.
   - TrickyStore + SPIC/PI Checker — regression bar: green.
   - Duck (hide-v8 card + TEE probe) — expect the v8-parity result; capture dmesg.
   - Momo, Native Detector, Arundhara, Key Attestation — capture, compare vs the KSUN
     baseline (s14 protocol).
8. If anything regresses vs KSUN: capture `dmesg` + the detector card, flag the shim
   surface (`nova_compat` log lines), and fall back to the KSUN production Image (flag off).
