# Vanilla camera/flashlight A/B test build (A05m)

Purpose: determine whether the `camerahalserver` SIGSEGV crash-loop
(null deref in `libmtkcam.logicalmodule` during HalLogicalDeviceList
enumerate) and the torch failure ("Can't turn on flashlight because the
light is being used by another app") come from the rooted production
build (KernelSU-Next legacy + SUSFS v2.4.0 + SELinux-hide v8) or from
the base G85-JDM tree/defconfig/DT themselves.

## Build

Workflow: `.github/workflows/build.yml`, job `build_vanilla`, dispatched
with input `vanilla_cam_test=true` (and `official_experiment=false`).
The two rooted jobs are gated so that a vanilla dispatch runs only this
job, and a default dispatch still runs the production job unchanged.

- Source: `b0430b033bb6504fdc0b9c20a56da1b946b8f706` — the pre-root base
  of this fork, checked out directly by the job. None of the 68 rooted
  commits (KernelSU-Next / SukiSU-Nova / FinaSU integrations, SUSFS
  ports, SELinux-hide v1-v8, KPM experiments) are part of the source.
- Defconfig: `rsuntk-a05m_defconfig` (ARCH=arm64). The job then applies
  only the production non-root configure overrides (`MODULES`,
  `KALLSYMS_ALL`, `EXT4_FS`, `THREAD_INFO_IN_TASK`, `DEBUG_KERNEL`,
  `KPROBES`/`KRETPROBES` off, `LLVM_POLLY` off,
  `SND_SOC_MT6357/59_ACCDET` off), so the effective `.config` equals the
  known-good rooted production `.config` with every `CONFIG_KSU*` option
  removed.
- Toolchain: pinned Android Clang r383902 + Arm GNU GCC 14.2, `Image`
  target — identical to the production jobs.
- No `scripts/kernelsu/setup-kernelsu.sh`, no SUSFS integration step, no
  KSU manager size/hash make variables.

## Root-absence verification (enforced in CI, job fails otherwise)

- checked-out revision equals the pinned pre-root SHA;
- `fs/susfs.c`, `include/linux/susfs.h`, `include/linux/susfs_def.h`,
  `include/linux/ksu_selinux_hide.h`, `scripts/kernelsu*`,
  `drivers/kernelsu` absent from the checkout;
- no `CONFIG_KSU`/`CONFIG_KPM` references in `arch/arm64/configs/` or in
  `security/`;
- `.config` contains no `CONFIG_KSU*` or `CONFIG_KPM` line;
- none of the rooted build's linked symbols (`kernelsu_init`,
  `ksu_handle_*`, `ksu_selinux_hide_*`, `susfs_*`) and no
  `kernelsu`/`ksu_`/`susfs_`/`sukisu_` symbol namespace in `vmlinux`.

The pre-root base still carries a handful of dormant `#ifdef CONFIG_KSU`
hook blocks inherited from the fork lineage (count recorded in
`build-info.txt`); without `CONFIG_KSU` they compile out and contribute
no symbols — the symbol check enforces that.

## Artifacts

- `samsung-a05m-linux-4.19-VANILLA-no-ksu-no-susfs`
  - `Image`
  - `kernel-samsung-a05m-vanilla-no-ksu-no-susfs.zip` (`Image` +
    `build-info.txt` + `effective-config.txt`)
  - `build-info.txt`, `effective-config.txt`

The rooted production artifact
(`samsung-a05m-linux-4.19-ksun-legacy-susfs-v2.4.0-selinux-hide-v8-timing-parity`)
and its job are unchanged.

## Flash and test

1. Flash `Image` exactly as the previous rooted Images — replace the
   kernel Image the same way as before.
2. Expect NO KernelSU manager and no root; that is the point of this
   build.
3. Test: boot, Camera app (watch whether `camerahalserver` still
   crash-loops), flashlight toggle, plus Wi-Fi/Bluetooth as a regression
   check.
4. Interpretation:
   - vanilla camera/torch work, rooted build broken → root-related
     patches are at fault; bisect the rooted commits next;
   - vanilla camera/torch also broken → the base tree/defconfig/DT is at
     fault.
5. Reflash the rooted `...selinux-hide-v8-timing-parity` Image afterwards
   to restore the production build.
