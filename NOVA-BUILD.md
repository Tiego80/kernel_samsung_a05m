# SukiSU-Nova build for Galaxy A05 (SM-A055F) — s20 session

**Status: CI build `52838349264` in flight. Artifact: `samsung-a05m-OSS-CXF4-sukisu-nova-4bec532d-susfs-v2.4.0-hide-v8-port`.**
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
  `f6023104…` / `08941fad…`, full marker battery, refuses shallow/wrong-pin/wrong-UAPI).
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
