# A05m SUSFS v2.4.0 gap-fill

This is an incremental change on the successful SUSFS v2.4.0 A05m tree at
`4a0c86c21d53e757142f1479af4a10b59e9dfa97`. It retains the pinned
KernelSU-Next v3.4.0-legacy integration, A05m-specific filesystem/mount behavior,
manual hooks, Clang r383902, KALLSYMS_ALL, Wi-Fi/BT, and the existing SUSFS
features. It does not introduce Nova or FinaSU.

## Gap mapping and outcome

| Studio item | v2.4.0 / legacy interface mapping | A05m outcome |
| --- | --- | --- |
| Logging | The built-in v2.4.0 interface uses upstream `CONFIG_KSU_SUSFS_ENABLE_LOG`; `CMD_SUSFS_ENABLE_LOG` (`0x555a0`); `susfs_enable_log()` and the matching enabled-feature token in `fs/susfs.c`. | Enabled in the A05m defconfig and reported by `CMD_SUSFS_SHOW_ENABLED_FEATURES`. The code is present, but logging starts **off** at boot to avoid unsolicited printk volume; Studio can enable it at runtime. The state change is idempotent. |
| AVC spoofing | The built-in v2.4.0 GKI and this NON-GKI port use `CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING` (`0x60010`), `susfs_set_avc_log_spoofing()`, and SELinux's audit formatting path in `security/selinux/avc.c`. The v2.4 built-in feature has no upstream `CONFIG_*` feature line in the enabled-feature list. | Added a port-local, default-off `CONFIG_KSU_SUSFS_AVC_LOG_SPOOFING` gate (depends on SELinux and procfs), enabled for this defconfig. The feature token is reported, and `/proc/susfs_avc_spoof` exposes a root-only toggle plus actual matching-SID spoof-hit state for Studio's proc-extension probe. The counter increments only when `avc_dump_query()` really substitutes the cached KernelSU target SID; enabling the toggle alone does not claim an observed spoof event. |
| Hidden module names | Studio's module-name extension is the LKM-specific `SUSFS_LKM_MODULES` provider marker plus `/proc/susfs_hide_modules`. There is no matching upstream v2.4 built-in Kconfig option or supercall in this pinned legacy integration. | **Not ported.** The A05m build remains a built-in SUSFS provider, not a SUSFS LKM. No LKM marker or fake proc node is added. A proper implementation would need a separately designed module-enumeration/list ABI and validation against KernelSU module management. |
| Mount path prefixes | Upstream built-in `CONFIG_KSU_SUSFS_SUS_MOUNT` is the existing global suspicious-mount visibility toggle. Studio's prefix-list operation is a different extension, requiring a live LKM provider and `/proc/susfs_hide_mounts` prefix-list control. | **Not ported.** A global hide-mount toggle is not represented as a prefix list. The pinned built-in v2.4 interface has no prefix-list command; adding mount-namespace and mountinfo filtering without a verified 4.19 ABI would risk the already-working mount behavior. No prefix capability is advertised. |

The other upstream v2.4.0 Kconfig features in this port remain enabled in the
A05m defconfig, including SUS_PATH, SUS_MOUNT, SUS_KSTAT, uname/cmdline spoofing,
open redirect, SUS_MAP, priority UID filtering, and symbol hiding. The only
upstream v2.4.0 Kconfig feature previously omitted from the device config was
`KSU_SUSFS_ENABLE_LOG`, now enabled. AVC's Kconfig name above is a local
compile-time gate, not an upstream v2.4.0 symbol.

## Safety and verification boundary

- AVC spoofing is disabled by its Kconfig default in other configurations and
  its runtime static key starts disabled. The code changes AVC audit text only;
  it does not change SELinux permission decisions. A missing cached SID prevents
  substitution, and no matching AVC event means the proc hit counter stays zero.
  Proc-node creation failure is logged and does not abort boot.
- Logging is compiled in but starts with its static key disabled. Explicitly
  enabling it can produce substantial kernel-log output.
- Module-name hiding and mount-prefix lists remain unavailable rather than
  exposing unsupported Studio bits.
- A successful CI Image build is not an on-device boot or Studio runtime test.
  The A05m must be flashed and checked before claiming device-level verification.
