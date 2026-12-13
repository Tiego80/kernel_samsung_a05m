# KernelSU-Next SELinux-hide parity — Samsung A05m, Linux 4.19

## Decision and exact versions

- Production remains **KernelSU-Next legacy + built-in SUSFS v2.4.0**. The pinned upstream legacy branch tip audited on 2026-12-12 is commit `e5f5ec998de88b9fc43c62cff8f7ae12d3f4800a`, nearest tag `v3.4.0-legacy`. It has 3,038 commits in the full history. The legacy Kbuild formula (`30000 + count + 289`) reports `KSU_VERSION=33327`, with version tag `v3.4.0-legacy`.
- The pinned upstream legacy source declares UAPI v6. Existing patch `0001` deliberately advertises **UAPI v5** to match standard KernelSU-Next Manager **v3.4.2** (release versionCode 33355); the manager source declares UAPI v5 and `MINIMAL_SUPPORTED_KERNEL=33188`, while the patched kernel calculates 33327. The Manager's visible full-feature check requires matching UAPI, and 33327 is above its declared minimum; the minimum constant appears unused in the inspected Manager source, so these are source compatibility indicators, not proof that a particular APK can grant root on this device. Kernel Kbuild embeds manager-signature parameters `0x3e6` / SHA-256 `79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7`; the release APK signer was not independently verified here. Confirm Manager **Working** on-device; do not substitute the official-KSU experiment, which the user reported did not provide root access after a clean-data reflash.
- This is a **kernel-side behavior candidate**. The manager's “Hide SELinux modification” switch reads/writes `KSU_FEATURE_SELINUX_HIDE` through the KernelSU ioctl/UAPI; it cannot correct kernel SELinuxFS output by itself. The matching UAPI-v5 manager is still needed to control the feature.
- The pinned legacy Kconfig has `CONFIG_KSU_MANUAL_HOOK` and the dynamic kprobe/syscall-table choices, but no `CONFIG_KSU_HOOK_SUSFS_INLINE` or equivalent SUSFS-inline option. `CONFIG_KSU_MANUAL_HOOK=y` remains the supported A05m hook mode; this is an absent legacy option, not a claim that a tested inline mode failed to link.

## SELinuxFS path comparison

Official KernelSU's reference implementation is in `kernel/feature/selinux_hide.c`: `initialize_fake_status()`, `my_sel_open_handle_status()`, `my_write_context()`, `my_write_access()`, and `my_setprocattr()`. It hooks the `sel_handle_status_ops.open` slot, patches SELinuxFS's internal `write_op[SEL_CONTEXT]`/`write_op[SEL_ACCESS]` handlers, and hooks the SELinux `setprocattr` path. Its policy-query handlers use the pre-KSU policy snapshot (`backup_sepolicy`) so KSU-added policy state is not returned as stock state. The snapshot is made in `kernel/selinux/rules.c` before `apply_kernelsu_rules()` mutates policy. The SELinuxFS implementation being intercepted is in `security/selinux/selinuxfs.c`; its status page and status-update logic are in `security/selinux/ss/status.c`.

On this Linux 4.19 tree, `security/selinux/selinuxfs.c` has two relevant interfaces:

- `/sys/fs/selinux/status`: `.open`, `.read`, and `.mmap`; the status struct contains `sequence`, `enforcing`, `policyload`, and `deny_unknown`. There is no ioctl in these status file operations.
- `/sys/fs/selinux/context` and `access`: share `transaction_ops` (`write`, `read`, `release`, `llseek`). `selinux_transaction_write()` allocates one `simple_transaction` response per open, calls `write_op[]`, and the result is read back through `simple_transaction_read()`. There is no ioctl in these transaction operations either.

The initial KSUN legacy port only filtered a short list of labels in a shared `file_operations.write` hook and forced access `seqno=1`; it had no pre-rules policy view on Linux 4.19. The v2 change below keeps that compatible hook surface, but adds an immutable pre-KernelSU policy snapshot and routes context/access validation and access computation through it for the built-in 4.19 configuration. The separate status-page parity behavior remains in place.

### Source-level hypothesis and change

Before this patch, `ksu_selinux_hide_init_thread()` immediately called `selinux_kernel_status_page()`. That helper lazily creates the real status page. If the built-in init worker ran before Android's first policy load, it could create and snapshot a page with the initial `sequence=0, policyload=0`; the old code also forced `enforcing=1` and zeroed those counters on Linux 4.19 even if the real page later advanced. The initial `security_load_policy()` sets `selinux_state.initialized` just before calling `selinux_status_update_policyload()`, which publishes the first nonzero policyload and advances the status sequence. This ordering is a concrete candidate for a status-page/policy-generation mismatch. No Duck Detector run or device trace has established that this is the exact cause of the reported anomaly.

`scripts/kernelsu/0003-selinux-hide-status-parity.patch` now:

1. Defers fake-page snapshot/creation until SELinux is initialized on the built-in path; the init worker installs hooks but no longer eagerly snapshots pre-policy state. A status open still lets SELinuxFS create/use its real page normally.
2. Under the target status lock, also requires a nonzero `policyload` before accepting a built-in snapshot. This closes the small interval between the `initialized` assignment and the first status update.
3. Lets SELinuxFS open its real status page first, then snapshots it when available. It also retries from second-stage/post-fs-data hooks if policy was not ready earlier.
4. Copies the live fields under the target kernel's SELinux status lock (`selinux_state.ss->status_lock` on 4.19), preserving `sequence`, `policyload`, `enforcing`, and `deny_unknown` for built-in boot. A permissive built-in state is not fabricated as enforcing, matching official KSU.
5. Retains the existing normalization only for a late-loaded driver, where SELinux policy/re-enforcement may already have changed the visible counters.
6. Serializes fake-page initialization so the init worker, second-stage, post-fs-data, and a status open cannot allocate competing snapshot pages.

The status-page changes address the source-level ordering race but do not by themselves prove a Duck Detector bypass. The v2 part of `0003` adds the four requested SELinuxFS behavior changes on the Linux 4.19 built-in KSUN path:

1. **Pre-rules policy snapshot:** `apply_kernelsu_rules()` calls `ksu_selinux_hide_backup_policy()` before editing the in-place 4.19 policy. It serializes/deserializes the stock policy and restores Android netlink capability bits omitted by `policydb_write()`. Contexts are parsed into temporary structures, not inserted into a second SID table, so repeated queries do not grow a synthetic SID table without bound. The snapshot is retained for kernel lifetime.
2. **Same-FD transactions:** for app-UID context/access writes, the hook calls the original SELinuxFS transaction writer first, allowing `simple_transaction_get()` to consume the open-FD transaction. It then validates against the saved policy. If the live KSU-extended policy accepted a context that the snapshot rejects, the hook returns `-EINVAL` and clears the response size; a later write on that FD follows stock SELinuxFS and returns `-EBUSY`, not a second reusable `-EINVAL` or a successful response. Invalid→valid and invalid→invalid both take this path.
3. **Context/access agreement:** context and access operands are parsed against the pre-KernelSU policy. A type introduced only by KernelSU is therefore invalid on both endpoints, and this check runs before class handling, including class 0. Valid access queries are computed against the saved policy rather than the KSU-expanded AV table.
4. **Sequence parity:** access output uses the `policyload` value exposed by the fake status page (falling back to SELinux's current `latest_granting` if the page is not ready). It no longer hardcodes `seqno=1`. The status `sequence` field is a seqlock counter; the access `seqno` corresponds to status `policyload`, not necessarily to that counter.
The SELinuxFS policy helpers are added in `security/selinux/ss/services.c` and declared in `services.h`. These are behavior-level changes, not string renames, and they do not remove KSU types from the live policy needed by KernelSU itself.

Separately, the patch normalizes the `NETLINK_SELINUX` send path: this protocol is a kernel-to-userspace notification channel, and the kernel SELinux netlink socket has no userspace request handler. For a non-kernel-labeled socket, `selinux_socket_sendmsg()` now returns `-EINVAL` before the `SOCKET__WRITE` check can reveal a per-domain policy difference. The kernel-labeled socket used for notifications retains the normal permission check. Socket creation and receives/subscriptions are unchanged; the exact Duck Detector syscall probe has not been reproduced.

The patch does not add the previous access-response denylist for a handful of DirtySepolicy pairs. Those secondary warnings and AVC audit traces remain lower-priority residuals; valid access queries now reflect the saved stock policy instead of a hardcoded mask or sequence.

## Manager, strings, and SUSFS AVC spoofing

KernelSU-Next Manager v3.4.2 exposes the feature in Settings and sends `KSU_FEATURE_SELINUX_HIDE` via `KSU_IOCTL_SET_FEATURE` (UAPI v5). The switch is a control-plane dependency, not the fix itself. In the inspected v3.4.2 Manager source, the manager/kernel UAPI equality check is explicit; its declared minimum kernel version is 33188, below this patched driver's calculated version 33327. These source-level gates are consistent, but the app has not been installed or tested on the A05m. The driver reports tag `v3.4.0-legacy` / numeric version `33327`; the recommended release app is v3.4.2 / versionCode `33355`.

The pinned driver labels its SELinux domain and files as `ksu` and `ksu_file` (`KERNEL_SU_DOMAIN`/`KERNEL_SU_FILE` in `kernel/selinux/selinux.h`); there is no `xxksu` literal in the pinned sources. The existing SELinux-hide type list covers the driver's actual labels. `CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS` reduces KSU/SUSFS symbol visibility in kallsyms, but does not erase every literal string, printk, or package identifier.

The built-in SUSFS AVC-spoof path in `security/selinux/avc.c` changes target-context text while formatting AVC audit output and records spoof hits. It does **not** change SELinux decisions, the SELinuxFS status page, or `context`/`access` transaction responses; it neither causes nor fixes this anomaly.

## Validation and limits

The normal build workflow checks patch checksums/application, effective config, linked KSUN/SUSFS symbols, and the Linux 4.19 Image using Clang r383902, `KCFLAGS=-w`, `LD=ld.lld`, and `KALLSYMS_ALL=y`. A successful CI build verifies compilation and artifact production only; it cannot validate a live status mmap or the Duck Detector verdict. The previous status-only Image still reported DANGER on-device; this v2 Image must be tested separately.

Residual Linux 4.19 limits: the hide policy is a one-time snapshot and will not track a later policy reload; if policy serialization/backup creation fails, the kernel logs that failure and the explicit type list is only a fallback, not full policy parity. The fake status page is also a snapshot, not a live mirror after later policy reloads or enforcement changes. NETLINK_SELINUX normalization covers userspace-socket `sendmsg` only (not socket creation or receives), and the exact detector syscall sequence has not been reproduced on-device. Privileged callers and alternate policy-export/SELinux interfaces remain outside these user-UID hooks, and strings/log/package-based checks may still identify KSU. No claim of universal hiding or a clean Duck Detector verdict is made from a successful build alone.

## Clean on-device test plan

1. Start from the requested clean-stock baseline with clean `/data/adb`; install only the matching KernelSU-Next Manager and confirm it reports the kernel as Working.
2. Enable **Hide SELinux modification** and verify it remains enabled after reboot.
3. Repeat Duck Detector's same-FD sequence with invalid→valid and invalid→invalid context writes. The expected stock-like pattern is first write `EINVAL`, then second write `EBUSY` on that same FD; a new FD should be required for the next transaction.
4. Compare `/sys/fs/selinux/context` and `/sys/fs/selinux/access` for `ksu` / `ksu_file`, including access class 0: both should report invalid-context behavior. For valid access requests, compare access `seqno` to the reported status `policyload`.
5. Under KSU and nonexistent labels, first confirm whether `NETLINK_SELINUX` sockets can be created, then send the same valid message and verify both userspace-socket sends return `EINVAL`. Also check status mmap, enforcing state, root/Manager operations, Wi-Fi, and Bluetooth after boot.
6. Record the exact Duck Detector version, output, AVC/audit log, and test sequence. A CI artifact is not a substitute for this runtime check.
