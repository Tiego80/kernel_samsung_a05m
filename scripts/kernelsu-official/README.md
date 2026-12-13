# Official KernelSU v3.3.2 + SUSFS v2.4.0 experiment

This is an opt-in CI experiment for the A05m Linux 4.19 NON-GKI kernel. It does not replace the production KSUN image.

## Pin and integration

- Official source: `tiann/KernelSU` tag `v3.3.2`, commit `fdd2012b811825045f757d6dc502707558f140f7`.
- Official supercall UAPI: version 7.
- In-tree integration: upstream `kernel/setup.sh`, then the repository-owned compatibility patch in `0001-susfs-v2.4.0-official-ksu.patch`.
- Linux 4.19 adaptation: gate upstream `MODULE_IMPORT_NS` and `file_operations.iopoll`, absent in 4.19; use the 4.19 `clone_file_range`/`dedupe_file_range` callbacks instead of newer `remap_file_range`; make seccomp syscall-cache helpers no-ops where the kernel has no such cache; use the pre-5.10 fsnotify callback, boolean task-work notification API, and legacy fall-through comment; drop unused `linux/pgtable.h` and `uapi/linux/mount.h` includes; preserve official umount handling for isolated/WebView cases while applying SUSFS state to app/isolated UIDs.
- SELinux policy model: Linux 4.19 embeds `policydb` and `sidtab` in `selinux_state.ss`, protected by `policy_rwlock`, rather than exposing the newer RCU `selinux_policy` pointer. The compatibility layer snapshots the live policy under that read lock, applies edits to a private copy, and swaps only `policydb` under the native write lock after checking the policy generation and unchanged class/user/role/boolean/capability state. The existing SID table, class map, and policy-capability cache are retained because these KSU edits do not change them. `selinux_hide` reads the live policy and SID table under the same read lock. A dedicated opt-in Kconfig symbol adds a shared update mutex around SELinux policy reloads, boolean commits, and KSU replacements to prevent races while policy edits are prepared. The compatibility path rejects unsupported state changes; it is not a general SELinux policy-loader backport.
- Build mode: built-in `CONFIG_KSU=y`. Upstream Kconfig requires `KPROBES` and `EXT4_FS`; AArch64 also selects `KRETPROBES`, which upstream's syscall-hook manager uses. The KSUN manual-hook config is not used.
- Toolchain/build settings: Clang r383902, Arm GNU toolchain 14.2, `KCFLAGS=-w`, `LD=ld.lld`, `KALLSYMS_ALL=y`, no Polly. Existing A05m Wi-Fi/BT support is retained; the two conflicting ACCDET options are disabled as in the production build.
- SUSFS: reuses the host tree's built-in SUSFS v2.4.0 implementation. A separately gated Linux 4.19 reboot-syscall bridge carries the legacy SUSFS commands; it is not the official KernelSU v7 ioctl UAPI.

The setup script verifies the source pin, patch checksum, resulting symlink, Kbuild wiring, UAPI, and selected compatibility hooks. The host build-time kallsyms filter also hides official `ksu_` and `susfs_` symbol families. The CI job additionally verifies the effective config, linked symbols, and final `Image`.

## Run and artifact

Dispatch `.github/workflows/build.yml` with `official_experiment=true`. The normal/default dispatch still builds the production KSUN image. The experimental artifact is named:

`samsung-a05m-linux-4.19-ksu-official-susfs-v2.4.0-exp`

It contains the raw `Image`, a ZIP, build metadata, and the effective configuration snippet. A successful compile is not a boot test.

## Manager and validation status

The official v3.3.2 release lists `KernelSU_v3.3.2_32767-release.apk`; v3.3.2's Kbuild manager-signature pin is size `0x033b` and SHA-256 `c371061b19d8c7d7d6133c6a9bafe198fa944e50c1b31c9d8daa8d7f1fc2d2d6`. The release APK could not be downloaded in this environment, so its signer has not been independently checked. The official app/UAPI match remains a candidate until verified with the artifact and on-device manager. Hidden module names and mount-prefix lists are not implemented by this built-in SUSFS provider; Studio recognition and SELinux AVC audit behavior also require device verification.

Neither bootability nor manager `Working`/SUSFS status is established by CI. Keep KSUN-legacy + SUSFS v2.4.0 as the production recommendation until the user tests this experimental image on the A05m.
