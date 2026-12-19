#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGET_ROOT="${KSU_KERNEL_ROOT:-$ROOT}"
KSU_REPO="$TARGET_ROOT/KernelSU"
DRIVER_DIR="$TARGET_ROOT/drivers"
KSU_URL="https://github.com/tiann/KernelSU.git"
KSU_TAG="v3.3.2"
KSU_COMMIT="fdd2012b811825045f757d6dc502707558f140f7"
PATCH="$ROOT/scripts/kernelsu-official/0001-susfs-v2.4.0-official-ksu.patch"
PATCH_SHA256="85a85852c6f9ce494f72b2bee217e06285fdb7c8eafe7564c333c911b39e21fd"

if [[ ! -f "$PATCH" ]]; then
  echo "Official KernelSU SUSFS compatibility patch is missing: $PATCH" >&2
  exit 1
fi
if [[ "$(sha256sum "$PATCH" | awk '{print $1}')" != "$PATCH_SHA256" ]]; then
  echo "Official KernelSU integration patch checksum mismatch" >&2
  exit 1
fi

if [[ -e "$KSU_REPO" && ! -d "$KSU_REPO/.git" ]]; then
  echo "Refusing to use non-Git KernelSU path: $KSU_REPO" >&2
  exit 1
fi
if [[ ! -d "$KSU_REPO/.git" && ! -f "$KSU_REPO/.git" ]]; then
  if [[ -n "$(find "$KSU_REPO" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)" ]]; then
    echo "Refusing to clone KernelSU into a non-empty directory: $KSU_REPO" >&2
    exit 1
  fi
  echo "Cloning official KernelSU from $KSU_URL"
  git clone --filter=blob:none "$KSU_URL" "$KSU_REPO"
fi

REMOTE_URL="$(git -C "$KSU_REPO" remote get-url origin 2>/dev/null || true)"
if [[ "$REMOTE_URL" != "$KSU_URL" ]]; then
  echo "Expected official KernelSU origin $KSU_URL, got ${REMOTE_URL:-<none>}" >&2
  exit 1
fi
if [[ "$(git -C "$KSU_REPO" rev-parse --is-shallow-repository)" == true ]]; then
  echo "Official KernelSU history is shallow; version code must be deterministic" >&2
  exit 1
fi

# Use the upstream integration script, but pin and verify its result below.
echo "Running official KernelSU integration for $KSU_TAG"
(cd "$TARGET_ROOT" && bash "$KSU_REPO/kernel/setup.sh" "$KSU_TAG")
if [[ "$(git -C "$KSU_REPO" rev-parse HEAD)" != "$KSU_COMMIT" ]]; then
  echo "Expected KernelSU $KSU_TAG at $KSU_COMMIT, got $(git -C "$KSU_REPO" rev-parse HEAD)" >&2
  exit 1
fi

# The official script may leave a clean detached tag. Reset only this generated
# upstream checkout, never the kernel repository, then apply our reviewed port.
git -C "$KSU_REPO" reset --quiet --hard "$KSU_COMMIT"
git -C "$KSU_REPO" apply --check "$PATCH"
git -C "$KSU_REPO" apply "$PATCH"
git -C "$KSU_REPO" diff --check

if [[ ! -L "$DRIVER_DIR/kernelsu" || "$(realpath "$DRIVER_DIR/kernelsu")" != "$KSU_REPO/kernel" ]]; then
  echo "Official KernelSU driver symlink was not created at $DRIVER_DIR/kernelsu" >&2
  exit 1
fi
if ! grep -Fq 'source "drivers/kernelsu/Kconfig"' "$DRIVER_DIR/Kconfig" || \
   ! grep -Eq 'obj-\$\(CONFIG_KSU\)[[:space:]]*\+= kernelsu/' "$DRIVER_DIR/Makefile"; then
  echo "Official KernelSU in-tree Kconfig/Kbuild entries are missing" >&2
  exit 1
fi
if ! grep -Fq 'config KSU_SUSFS_LEGACY_REBOOT_COMPAT' "$KSU_REPO/kernel/Kconfig" || \
   ! grep -Fq 'ksu_handle_susfs_sys_reboot' "$KSU_REPO/kernel/supercall/supercall.c" || \
   ! grep -Fq 'susfs_init();' "$KSU_REPO/kernel/core/init.c" || \
   ! grep -Fq '#elif defined(MODULE_IMPORT_NS)' "$KSU_REPO/kernel/core/init.c" || \
   ! grep -Fq 'ksu_handle_umount(old_uid, new_uid);' "$KSU_REPO/kernel/hook/setuid_hook.c" || \
   ! grep -Fq 'is_isolated_process(new_uid)' "$KSU_REPO/kernel/hook/setuid_hook.c" || \
   ! grep -Fq 'ksu_wrapper_clone_file_range' "$KSU_REPO/kernel/infra/file_wrapper.c" || \
   ! grep -Fq 'ksu_wrapper_dedupe_file_range' "$KSU_REPO/kernel/infra/file_wrapper.c" || \
   ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 1, 0)' "$KSU_REPO/kernel/infra/file_wrapper.c" || \
   ! grep -Fq '#ifdef REMAP_FILE_DEDUP' "$KSU_REPO/kernel/infra/file_wrapper.c" || \
   ! grep -Fq '#if defined(SECCOMP_ARCH_NATIVE_NR)' "$KSU_REPO/kernel/infra/seccomp_cache.c" || \
   ! grep -Fq 'void ksu_seccomp_allow_cache(struct seccomp_filter *filter, int nr)' "$KSU_REPO/kernel/infra/seccomp_cache.c" || \
   ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)' "$KSU_REPO/kernel/infra/task_work_compat.h" || \
   ! grep -Fq '#define KSU_TASK_WORK_NOTIFY true' "$KSU_REPO/kernel/infra/task_work_compat.h" || \
   ! grep -Fq 'task_work_add(current, cb, KSU_TASK_WORK_NOTIFY)' "$KSU_REPO/kernel/manager/pkg_observer.c" || \
   ! grep -Fq 'task_work_add(tsk, cb, KSU_TASK_WORK_NOTIFY)' "$KSU_REPO/kernel/policy/allowlist.c" || \
   ! grep -Fq 'task_work_add(current, &tw->cb, KSU_TASK_WORK_NOTIFY)' "$KSU_REPO/kernel/supercall/supercall.c" || \
   ! grep -Fq '.handle_event = ksu_handle_legacy_event' "$KSU_REPO/kernel/manager/pkg_observer.c" || \
   ! grep -Fq '/* fall through */' "$KSU_REPO/kernel/policy/allowlist.c" || \
   grep -Fq '#include <linux/pgtable.h>' "$KSU_REPO/kernel/feature/sucompat.c" || \
   grep -Fq '#include <uapi/linux/mount.h>' "$KSU_REPO/kernel/infra/su_mount_ns.c"; then
  echo "Pinned official KSU SUSFS compatibility integration is incomplete" >&2
  exit 1
fi
if ! grep -Fq 'copy_from_user_nofault(dst, src, size) probe_user_read(dst, src, size)' "$KSU_REPO/kernel/infra/uaccess_compat.h" || \
   ! grep -Fq 'copy_to_user_nofault(dst, src, size) probe_user_write(dst, src, size)' "$KSU_REPO/kernel/infra/uaccess_compat.h" || \
   ! grep -Fq 'copy_from_kernel_nofault(dst, src, size) probe_kernel_read(dst, src, size)' "$KSU_REPO/kernel/infra/uaccess_compat.h" || \
   ! grep -Fq 'copy_to_kernel_nofault(dst, src, size) probe_kernel_write(dst, src, size)' "$KSU_REPO/kernel/infra/uaccess_compat.h" || \
   ! grep -Fq 'ksu_seccomp_filter_release put_seccomp_filter' "$KSU_REPO/kernel/policy/app_profile.c" || \
   ! grep -Fq '#define symtab_search(s, name) hashtab_search((s)->table, name)' "$KSU_REPO/kernel/feature/selinux_hide.c" || \
   ! grep -Fq 'wrapper_sec->initialized = LABEL_INITIALIZED' "$KSU_REPO/kernel/infra/file_wrapper.c" || \
   ! grep -Fq 'ksu_inode_mode_to_security_class(wrapper_inode->i_mode)' "$KSU_REPO/kernel/infra/file_wrapper.c" || \
   ! grep -Fq 'ksyscall(mount, NULL, root_name, NULL, MS_PRIVATE | MS_REC, NULL)' "$KSU_REPO/kernel/infra/su_mount_ns.c" || \
   ! grep -Fq '#include <linux/sched/task.h>' "$KSU_REPO/kernel/policy/allowlist.c" || \
   ! grep -Fq '#include <linux/sched/signal.h>' "$KSU_REPO/kernel/supercall/dispatch.c" || \
   ! grep -Fq '#include <linux/sched/task.h>' "$KSU_REPO/kernel/supercall/dispatch.c"; then
  echo "Linux 4.19 unresolved-symbol compatibility integration is incomplete" >&2
  exit 1
fi
if ! grep -Fq 'config KSU_SELINUX_419_POLICY_LOCK' "$KSU_REPO/kernel/Kconfig" || \
   ! grep -Fq 'ksu_dup_live_sepolicy' "$KSU_REPO/kernel/selinux/sepolicy.c" || \
   ! grep -Fq 'policydb_write(db, &fp)' "$KSU_REPO/kernel/selinux/sepolicy.c" || \
   ! grep -Fq 'ss->policy_rwlock' "$KSU_REPO/kernel/selinux/sepolicy.c" || \
   ! grep -Fq 'ksu_refresh_sepolicy_len' "$KSU_REPO/kernel/selinux/rules.c" || \
   ! grep -Fq 'ksu_policydb_update_is_supported' "$KSU_REPO/kernel/selinux/rules.c" || \
   ! grep -Fq 'write_lock_irq(&ss->policy_rwlock)' "$KSU_REPO/kernel/selinux/rules.c" || \
   ! grep -Fq 'security_policy_update_lock()' "$KSU_REPO/kernel/selinux/rules.c" || \
   ! grep -Fq 'ksu_snapshot_live_policy_locked' "$KSU_REPO/kernel/feature/selinux_hide.c" || \
   ! grep -Fq 'read_lock(&live_ss->policy_rwlock)' "$KSU_REPO/kernel/feature/selinux_hide.c" || \
   ! grep -Fq 'read_unlock(&live_ss->policy_rwlock)' "$KSU_REPO/kernel/feature/selinux_hide.c"; then
  echo "Linux 4.19 SELinux in-place policy compatibility port is incomplete" >&2
  exit 1
fi
if ! grep -Fq 'CONFIG_KSU_SELINUX_419_POLICY_LOCK' "$TARGET_ROOT/security/selinux/include/security.h" || \
   ! grep -Fq 'selinux_policy_update_mutex' "$TARGET_ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'security_policy_update_lock();' "$TARGET_ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'security_policy_update_unlock();' "$TARGET_ROOT/security/selinux/ss/services.c"; then
  echo "Linux 4.19 SELinux policy-update synchronization bridge is incomplete" >&2
  exit 1
fi
if ! grep -Fq 'ksu_handle_susfs_sys_reboot' "$TARGET_ROOT/kernel/reboot.c" || \
   ! grep -Fq 'CONFIG_KSU_SUSFS_LEGACY_REBOOT_COMPAT' "$TARGET_ROOT/kernel/reboot.c"; then
  echo "Linux 4.19 reboot syscall does not call the gated SUSFS compatibility bridge" >&2
  exit 1
fi
if ! grep -Fq 'KERNEL_SU_UAPI_VERSION = 7' "$KSU_REPO/kernel/include/uapi/supercall.h"; then
  echo "Unexpected official KernelSU UAPI version" >&2
  exit 1
fi

printf 'Official KernelSU tag: %s (%s)\n' "$KSU_TAG" "$KSU_COMMIT"
printf 'Official KernelSU UAPI: v7\n'
printf 'Official KernelSU compatibility patch SHA-256: %s\n' "$(sha256sum "$PATCH" | awk '{print $1}')"
printf 'Integration: upstream kernel/setup.sh; built-in CONFIG_KSU=y; Kprobes backend\n'
printf 'SELinux: Linux 4.19 in-place policydb port with shared policy update locking\n'
printf 'SUSFS: v2.4.0 core with local legacy reboot-supercall compatibility bridge\n'
