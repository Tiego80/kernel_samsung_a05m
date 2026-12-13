#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FINASU_REPO="https://github.com/LyraVoid/FinaSU.git"
FINASU_COMMIT="e2be5f05de1a1b8e765f8f8729b3965b9fc459fc"
FINASU_DIR="${FINASU_DIR:-${RUNNER_TEMP:-$ROOT/.cache}/finasu}"

mkdir -p "$(dirname "$FINASU_DIR")"
if [[ ! -e "$FINASU_DIR" ]]; then
  mkdir -p "$FINASU_DIR"
fi

if [[ ! -d "$FINASU_DIR/.git" && ! -f "$FINASU_DIR/.git" ]]; then
  if [[ -n "$(find "$FINASU_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo "Refusing to initialize FinaSU in a non-empty directory: $FINASU_DIR" >&2
    exit 1
  fi
  git -C "$FINASU_DIR" init -q
  git -C "$FINASU_DIR" remote add origin "$FINASU_REPO"
fi

repo_root="$(git -C "$FINASU_DIR" rev-parse --show-toplevel 2>/dev/null || true)"
FINASU_REAL="$(realpath "$FINASU_DIR")"
if [[ "$repo_root" != "$FINASU_REAL" ]]; then
  echo "FinaSU checkout resolves to an unexpected Git root: $repo_root" >&2
  exit 1
fi

remote_url="$(git -C "$FINASU_DIR" remote get-url origin 2>/dev/null || true)"
if [[ "$remote_url" != "$FINASU_REPO" ]]; then
  echo "Expected FinaSU origin $FINASU_REPO, got ${remote_url:-<none>}" >&2
  exit 1
fi

echo "Fetching pinned FinaSU source $FINASU_COMMIT"
git -C "$FINASU_DIR" fetch --depth=1 origin "$FINASU_COMMIT"
git -C "$FINASU_DIR" checkout --force --detach FETCH_HEAD
actual_commit="$(git -C "$FINASU_DIR" rev-parse HEAD)"
if [[ "$actual_commit" != "$FINASU_COMMIT" ]]; then
  echo "Expected FinaSU $FINASU_COMMIT, got $actual_commit" >&2
  exit 1
fi

FINASU_KERNEL="$FINASU_DIR/kernel"
COMPAT_PATCH="$ROOT/scripts/finasu/compat/linux-4.19-compat.patch"
git -C "$FINASU_DIR" apply --check --unidiff-zero "$COMPAT_PATCH"
git -C "$FINASU_DIR" apply --unidiff-zero "$COMPAT_PATCH"

echo "Applied Linux 4.19 compatibility patch: $(basename "$COMPAT_PATCH")"
if ! grep -Fq '#elif defined(MODULE_IMPORT_NS)' "$FINASU_KERNEL/core/init.c"; then
  echo "FinaSU Linux 4.19 compatibility patch did not apply" >&2
  exit 1
fi
if grep -Fq '#include <linux/pgtable.h>' "$FINASU_KERNEL/feature/sucompat.c"; then
  echo "FinaSU Linux 4.19 pgtable include was not removed" >&2
  exit 1
fi
if grep -R -n -E '^[[:space:]]*static_assert\(' "$FINASU_KERNEL/feature/netisolate.c" \
    "$FINASU_KERNEL/feature/uts_view.c" "$FINASU_KERNEL/include/util.h"; then
  echo "FinaSU Linux 4.19 static assertion compatibility patch was not applied" >&2
  exit 1
fi
if ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 1, 0)' "$FINASU_KERNEL/infra/file_wrapper.c" || \
   ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)' "$FINASU_KERNEL/infra/file_wrapper.c"; then
  echo "FinaSU Linux 4.19 file operation guards were not applied" >&2
  exit 1
fi
if ! grep -Fq '#define SECCOMP_ARCH_NATIVE_NR NR_syscalls' "$FINASU_KERNEL/infra/seccomp_cache.c"; then
  echo "FinaSU Linux 4.19 seccomp syscall-count fallback was not applied" >&2
  exit 1
fi
if grep -Fq '#include <uapi/linux/mount.h>' "$FINASU_KERNEL/infra/su_mount_ns.c"; then
  echo "FinaSU Linux 4.19 mount namespace source includes unavailable UAPI header" >&2
  exit 1
fi
if ! grep -Fq 'task_work_add(current, cb, true)' "$FINASU_KERNEL/manager/pkg_observer.c" || \
   ! grep -Fq 'task_work_add(tsk, cb, true)' "$FINASU_KERNEL/manager/dynamic_manager.c" || \
   ! grep -Fq 'task_work_add(tsk, cb, true)' "$FINASU_KERNEL/policy/allowlist.c" || \
   ! grep -Fq 'task_work_add(current, &tw->cb, true)' "$FINASU_KERNEL/supercall/supercall.c" || \
   ! grep -Fq '.handle_event = ksu_handle_event_compat' "$FINASU_KERNEL/manager/pkg_observer.c"; then
  echo "FinaSU Linux 4.19 task-work/fsnotify compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)' "$FINASU_KERNEL/policy/allowlist.c" || \
   ! grep -Fq '/* fall through */' "$FINASU_KERNEL/policy/allowlist.c"; then
  echo "FinaSU Linux 4.19 fallthrough compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)' "$FINASU_KERNEL/policy/app_profile.c" || \
   ! grep -Fq 'atomic_set(&current->seccomp.filter_count, 0);' "$FINASU_KERNEL/policy/app_profile.c"; then
  echo "FinaSU Linux 4.19 seccomp filter-count compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq '#include <linux/kernel.h>' "$FINASU_KERNEL/sulog/event.c" || \
   grep -Fq '#include <linux/minmax.h>' "$FINASU_KERNEL/sulog/event.c"; then
  echo "FinaSU Linux 4.19 min/max header compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq '#include <linux/sched/task.h>' "$FINASU_KERNEL/supercall/dispatch.c" || \
   ! grep -Fq '#include <linux/sched/signal.h>' "$FINASU_KERNEL/supercall/dispatch.c" || \
   ! grep -Fq '#include <linux/sched/task.h>' "$FINASU_KERNEL/manager/dynamic_manager.c" || \
   ! grep -Fq '#include <linux/sched/task.h>' "$FINASU_KERNEL/policy/allowlist.c"; then
  echo "FinaSU Linux 4.19 task reference helpers were not included" >&2
  exit 1
fi
if ! grep -Fq '#define symtab_search(s, name) hashtab_search((s)->table, name)' "$FINASU_KERNEL/feature/selinux_hide.c"; then
  echo "FinaSU Linux 4.19 SELinux symbol-table lookup compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq '#define ksu_seccomp_filter_release put_seccomp_filter' "$FINASU_KERNEL/policy/app_profile.c" || \
   ! grep -Fq 'ksu_seccomp_filter_release(fake);' "$FINASU_KERNEL/policy/app_profile.c"; then
  echo "FinaSU Linux 4.19 seccomp filter-release compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq 'ksyscall(mount, NULL, root_path, NULL, MS_PRIVATE | MS_REC, NULL)' "$FINASU_KERNEL/infra/su_mount_ns.c" || \
   ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)' "$FINASU_KERNEL/infra/su_mount_ns.c"; then
  echo "FinaSU Linux 4.19 mount namespace compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq 'ksu_security_inode_init_security_anon_compat' "$FINASU_KERNEL/infra/file_wrapper.c" || \
   ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)' "$FINASU_KERNEL/infra/file_wrapper.c"; then
  echo "FinaSU Linux 4.19 anonymous inode SELinux compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq 'probe_kernel_write((dst), (src), (size))' "$FINASU_KERNEL/include/linux_4.19_compat.h" || \
   ! grep -Fq 'strncpy_from_unsafe_user((dst), (src), (count))' "$FINASU_KERNEL/include/linux_4.19_compat.h"; then
  echo "FinaSU Linux 4.19 no-fault access compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq 'return cred->security;' "$FINASU_KERNEL/include/selinux/objsec_compat.h" || \
   ! grep -Fq 'return inode->i_security;' "$FINASU_KERNEL/include/selinux/objsec_compat.h"; then
  echo "FinaSU Linux 4.19 SELinux object accessor compatibility was not applied" >&2
  exit 1
fi
if grep -Fq '#include <linux/mount.h>' "$FINASU_KERNEL/preinit/runner/nolibc/sys/mount.h" || \
   ! grep -Fq '#elif defined(__NR_clone)' "$FINASU_KERNEL/preinit/runner/nolibc/sys.h"; then
  echo "FinaSU Linux 4.19 nolibc preinit compatibility was not applied" >&2
  exit 1
fi
if ! grep -Fq 'typedef struct selinux_ss ksu_selinux_policy' "$FINASU_KERNEL/include/selinux/policy_compat.h" || \
   ! grep -Fq 'ksu_snapshot_sepolicy' "$FINASU_KERNEL/selinux/sepolicy.c" || \
   ! grep -Fq 'ksu_install_sepolicy' "$FINASU_KERNEL/selinux/sepolicy.c" || \
   ! grep -Fq 'ksu_policy_read_lock();' "$FINASU_KERNEL/feature/selinux_hide.c" || \
   ! grep -Fq 'sidtab_search(sidtab, sid)' "$FINASU_KERNEL/feature/selinux_hide.c" || \
   ! grep -Fq '#define KSU_SELINUX_STATUS_PAGE (selinux_state.ss->status_page)' "$FINASU_KERNEL/feature/selinux_hide.c" || \
   ! grep -Fq 'ksu_avtab_get_bucket(&db->te_avtab, i)' "$FINASU_KERNEL/selinux/sepolicy.c" || \
   ! grep -Fq 'hashtab_search(db->filename_trans, &lookup)' "$FINASU_KERNEL/selinux/sepolicy.c" || \
   ! grep -Fq 'ksu_grow_flex_array' "$FINASU_KERNEL/selinux/sepolicy.c" || \
   ! grep -Fq 'KSU_POLICYDB_TYPE(policydb, scontext->type - 1)' "$FINASU_KERNEL/feature/selinux_hide.c"; then
  echo "FinaSU Linux 4.19 SELinux state/sidtab/policydb/type-array compatibility was not applied" >&2
  exit 1
fi
for source_file in Kconfig Kbuild extension/susfs.c preinit/preinit.c \
    core/init.c feature/sucompat.c feature/netisolate.c feature/uts_view.c feature/selinux_hide.c \
    include/selinux/policy_compat.h include/selinux/objsec_compat.h include/util.h \
    include/linux_4.19_compat.h infra/file_wrapper.c infra/seccomp_cache.c \
    infra/su_mount_ns.c manager/pkg_observer.c manager/dynamic_manager.c \
    policy/allowlist.c policy/app_profile.c selinux/rules.c selinux/sepolicy.c selinux/sepolicy.h \
    supercall/supercall.c tools/check_susfs_inline.sh; do
  if [[ ! -f "$FINASU_KERNEL/$source_file" ]]; then
    echo "Pinned FinaSU source is incomplete: kernel/$source_file" >&2
    exit 1
  fi
done
if ! grep -Fq 'config KSU_HOOK_SUSFS_INLINE' "$FINASU_KERNEL/Kconfig"; then
  echo "Pinned FinaSU source is missing the SUSFS Inline backend" >&2
  exit 1
fi

if ! grep -Fq 'source "drivers/kernelsu/Kconfig"' "$ROOT/drivers/Kconfig"; then
  echo "Kernel drivers/Kconfig does not source drivers/kernelsu/Kconfig" >&2
  exit 1
fi
if ! grep -Eq 'obj-\$\(CONFIG_KSU\)[[:space:]]*\+=[[:space:]]*kernelsu/' "$ROOT/drivers/Makefile"; then
  echo "Kernel drivers/Makefile does not build drivers/kernelsu/ for CONFIG_KSU" >&2
  exit 1
fi

if [[ -e "$ROOT/drivers/kernelsu" && ! -L "$ROOT/drivers/kernelsu" ]]; then
  echo "Refusing to replace non-symlink drivers/kernelsu" >&2
  exit 1
fi
kernel_target="$(realpath --relative-to="$ROOT/drivers" "$FINASU_KERNEL")"
ln -sfn "$kernel_target" "$ROOT/drivers/kernelsu"

[[ -f "$ROOT/drivers/kernelsu/Kconfig" ]]
[[ -f "$ROOT/drivers/kernelsu/Kbuild" ]]
[[ "$(git -C "$FINASU_DIR" rev-parse HEAD)" == "$FINASU_COMMIT" ]]

printf 'FinaSU v2.0.2 pinned: %s\n' "$actual_commit"
printf 'SUSFS Inline checker: %s\n' "$ROOT/drivers/kernelsu/tools/check_susfs_inline.sh"
