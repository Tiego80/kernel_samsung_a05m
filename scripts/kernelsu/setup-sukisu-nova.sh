#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NOVA_REPO="https://github.com/SukiSU-Nova/SukiSU-Nova.git"
NOVA_DIR="${NOVA_DIR:-${RUNNER_TEMP:-$ROOT}/sukisu_nova}"
PATCH_DIR="$ROOT/scripts/kernelsu"

# Pin selection for the A05m SukiSU-Nova build (session s20).
#
# builtin@4bec532d is the last classic manual-hook line of SukiSU-Nova:
# it keeps the ksu_handle_* call-site ABI the committed Linux 4.19 tree
# speaks, ships SUSFS v2.4.0 dispatch in supercall/dispatch.c, and has no
# GKI/LSM-only requirements (builtin-new@5a3ec414 was rejected because it
# gates the driver on LSM security hooks and non-SUSFS-exclusive options).
# The full builtin history (4692 commits) is fetched so Nova's Makefile
# version formula stays deterministic: 30000 + 4692 - 4001 = 30691, which
# pairs with the official SukiSU_Nova_v3.0.0_35000-arm64-v8a manager.
NOVA_COMMIT="4bec532dd447e2852aa8932afa768255350c103a"
NOVA_REF="builtin"
NOVA_TAG="v3.0.0"
NOVA_GIT_COUNT_EXPECT="4692"
NOVA_VERSION="30691"
NOVA_UAPI_EXPECT="6"
COMPAT_SHIM_PATCH="$PATCH_DIR/nova-0001-compat-shim.patch"
V8_PORT_PATCH="$PATCH_DIR/nova-0002-selinux-hide-v8-port.patch"
COMPAT_SHIM_PATCH_SHA="e7b9a1d83eef88402fc55153b715de1b2037694f52d20f877a919a9c30d58c26"
V8_PORT_PATCH_SHA="1b93438b8e1f597655d73fd7ad8d2c0dccd2e6acb1a03af5ffa47baaee67ac7b"

if [[ ! -f "$COMPAT_SHIM_PATCH" || ! -f "$V8_PORT_PATCH" ]]; then
  echo "Pinned SukiSU-Nova integration patches are missing from $PATCH_DIR" >&2
  exit 1
fi
if [[ "$(sha256sum "$COMPAT_SHIM_PATCH" | awk '{print $1}')" != "$COMPAT_SHIM_PATCH_SHA" || \
      "$(sha256sum "$V8_PORT_PATCH" | awk '{print $1}')" != "$V8_PORT_PATCH_SHA" ]]; then
  echo "SukiSU-Nova integration patch checksum mismatch" >&2
  exit 1
fi

mkdir -p "$(dirname "$NOVA_DIR")"
mkdir -p "$NOVA_DIR"
NOVA_REAL="$(realpath -m "$NOVA_DIR")"
if [[ "$NOVA_REAL" == "$ROOT" || "$NOVA_REAL" == "$ROOT/.git" ]]; then
  echo "NOVA_DIR must not point at the kernel repository root or its .git directory" >&2
  exit 1
fi

if [[ ! -d "$NOVA_DIR/.git" && ! -f "$NOVA_DIR/.git" ]]; then
  if [[ -n "$(find "$NOVA_DIR" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)" ]]; then
    echo "Refusing to initialize SukiSU-Nova in a non-empty directory: $NOVA_DIR" >&2
    exit 1
  fi
  git -C "$NOVA_DIR" init -q
  git -C "$NOVA_DIR" remote add origin "$NOVA_REPO"
fi

NOVA_ROOT="$(git -C "$NOVA_DIR" rev-parse --show-toplevel 2>/dev/null || true)"
if [[ "$(realpath -m "$NOVA_ROOT")" != "$NOVA_REAL" ]]; then
  echo "SukiSU-Nova checkout resolves to an unexpected Git root: $NOVA_ROOT" >&2
  exit 1
fi
REMOTE_URL="$(git -C "$NOVA_DIR" remote get-url origin 2>/dev/null || true)"
if [[ "$REMOTE_URL" != "$NOVA_REPO" ]]; then
  echo "Expected SukiSU-Nova origin $NOVA_REPO, got ${REMOTE_URL:-<none>}" >&2
  exit 1
fi

# Depth 6000 exceeds the 4692-commit builtin history, so the fetch completes
# the graph instead of cutting it shallow; the checkout is created on a local
# branch named "main" at the pin because Nova's Makefile derives KSU_VERSION
# from `git rev-list --count $(REPO_BRANCH)` with REPO_BRANCH := main.
echo "Fetching SukiSU-Nova $NOVA_REF and pinned commit $NOVA_COMMIT"
git -C "$NOVA_DIR" fetch --quiet --depth=6000 origin \
  "refs/heads/$NOVA_REF:refs/heads/$NOVA_REF" "$NOVA_COMMIT"
echo "Checking out pinned SukiSU-Nova commit on local branch main"
git -C "$NOVA_DIR" checkout --quiet --force -b main "$NOVA_COMMIT" 2>/dev/null \
  || git -C "$NOVA_DIR" checkout --quiet --force main
if [[ "$(git -C "$NOVA_DIR" rev-parse HEAD)" != "$NOVA_COMMIT" ]]; then
  echo "Expected SukiSU-Nova $NOVA_COMMIT, got $(git -C "$NOVA_DIR" rev-parse HEAD)" >&2
  exit 1
fi
if [[ "$(git -C "$NOVA_DIR" rev-parse --is-shallow-repository)" == true ]]; then
  echo "SukiSU-Nova history is still shallow; refusing an incorrect manager version" >&2
  exit 1
fi

# This directory is a disposable generated checkout. Reset tracked files to
# the pin and drop untracked leftovers (this patchset adds nova_compat.* on
# top of the upstream tree, so a previous partial run leaves them behind).
echo 'Resetting SukiSU-Nova checkout to the pinned commit'
git -C "$NOVA_DIR" reset --quiet --hard "$NOVA_COMMIT"
git -C "$NOVA_DIR" clean --quiet -fd

echo 'Applying SukiSU-Nova A05m compat-shim patch (manual-hook ABI bridge)'
git -C "$NOVA_DIR" apply --check "$COMPAT_SHIM_PATCH"
git -C "$NOVA_DIR" apply "$COMPAT_SHIM_PATCH"
echo 'Applying SukiSU-Nova SELinux-hide v8 status-parity port patch'
git -C "$NOVA_DIR" apply --check "$V8_PORT_PATCH"
git -C "$NOVA_DIR" apply "$V8_PORT_PATCH"
echo 'Checking patched SukiSU-Nova source'
git -C "$NOVA_DIR" diff --check

NOVA_KERNEL="$NOVA_DIR/kernel"
for source_file in Kconfig Makefile ksu_main.c feature/sucompat.c \
    runtime/ksud.c supercall/dispatch.c selinux/rules.c selinux/selinux.c \
    nova_compat.c nova_compat.h feature/selinux_hide.c; do
  if [[ ! -f "$NOVA_KERNEL/$source_file" ]]; then
    echo "Patched SukiSU-Nova source is incomplete: kernel/$source_file" >&2
    exit 1
  fi
done

# Manager pairing: Nova supercall UAPI must report 6 so only the matching
# v3.0.0/35000 manager talks to this kernel.
if ! grep -Fq "KERNEL_SU_UAPI_VERSION, $NOVA_UAPI_EXPECT)" "$NOVA_DIR/uapi/supercall.h"; then
  echo "SukiSU-Nova UAPI must report version $NOVA_UAPI_EXPECT (manager pairing)" >&2
  exit 1
fi
NOVA_GIT_COUNT="$(git -C "$NOVA_DIR" rev-list --count main)"
NOVA_REPORTED_VERSION="$((30000 + NOVA_GIT_COUNT - 4001))"
if [[ "$NOVA_GIT_COUNT" != "$NOVA_GIT_COUNT_EXPECT" || "$NOVA_REPORTED_VERSION" != "$NOVA_VERSION" ]]; then
  echo "Unexpected SukiSU-Nova version metadata: commits=$NOVA_GIT_COUNT version=$NOVA_REPORTED_VERSION (expected $NOVA_GIT_COUNT_EXPECT/$NOVA_VERSION)" >&2
  exit 1
fi
if ! grep -Fq 'LOCAL_COUNT     := $(git_commit_count)' "$NOVA_KERNEL/Makefile" || \
   ! grep -Fq 'VERSION_TAG     := 3.0.0' "$NOVA_KERNEL/Makefile"; then
  echo "SukiSU-Nova Makefile version pins are missing; builds would drift with upstream" >&2
  exit 1
fi

# Compat shim: the committed 4.19 tree speaks the char __user* manual ABI.
NOVA_COMPAT_SOURCE="$NOVA_KERNEL/nova_compat.c"
if ! grep -Fq 'long ksu_handle_execve_sucompat_manual' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'int ksu_handle_execve_ksud' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'int ksu_handle_compat_execve_ksud' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'void ksu_handle_sys_read(unsigned int fd)' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'int ksu_handle_faccessat(int *dfd, const char __user **filename_user,' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags)' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'bool ksu_init_rc_hook __read_mostly = true;' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'bool ksu_late_loaded __read_mostly = false;' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'userspace_stack_buffer(' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'ksu_handle_sys_read_nova(fd, &buf_ptr, &count_ptr)' "$NOVA_COMPAT_SOURCE" || \
   ! grep -Fq 'retry with a faulting read' "$NOVA_COMPAT_SOURCE"; then
  echo "SukiSU-Nova A05m manual-hook compat shim is missing or incomplete" >&2
  exit 1
fi
if ! grep -Fq '#include "nova_compat.c"' "$NOVA_KERNEL/ksu_main.c" || \
   ! grep -Fq '#include "nova_compat.h"' "$NOVA_KERNEL/ksu_main.c" || \
   ! grep -Fq 'A05m: v8 SELinux-hide port runs on 4.19' "$NOVA_KERNEL/ksu_main.c" || \
   ! grep -Fq 'ksu_selinux_hide_init();' "$NOVA_KERNEL/ksu_main.c" || \
   ! grep -Fq 'int ksu_handle_sys_read_nova(unsigned int fd, char __user **buf_ptr, size_t *count_ptr)' "$NOVA_KERNEL/runtime/ksud.c" || \
   ! grep -Fq 'ksu_selinux_hide_handle_second_stage();' "$NOVA_KERNEL/runtime/ksud.c" || \
   ! grep -Fq 'A05m: v8 SELinux-hide runs on 4.19 too' "$NOVA_KERNEL/runtime/ksud.c" || \
   ! grep -Fq 'int ksu_handle_faccessat_nova(int *dfd, struct filename **filename' "$NOVA_KERNEL/feature/sucompat.c" || \
   ! grep -Fq 'extern bool ksu_late_loaded;' "$NOVA_KERNEL/include/ksu.h" || \
   ! grep -Fq 'KERNEL_VERSION(5, 10, 0)' "$NOVA_KERNEL/kernel_includes.h" || \
   ! grep -Fq 'ifeq (preinit_disabled_on_419,y)' "$NOVA_KERNEL/Makefile" || \
   ! grep -Fq '#ifdef CONFIG_KSU_SUSFS_AVC_LOG_SPOOFING' "$NOVA_KERNEL/supercall/dispatch.c" || \
   ! grep -Fq 'long strncpy_from_user_nofault(char *dst' "$NOVA_KERNEL/nova_compat.c" || \
   ! grep -Fq 'struct file *ksu_filp_open_compat(const char *filename, int flags, umode_t mode);' "$NOVA_KERNEL/nova_compat.c" || \
   ! grep -Fq 'long strncpy_from_user_nofault(char *dst, const void __user *unsafe_addr,' "$NOVA_KERNEL/nova_compat.c" || \
   ! grep -Fq 'config KSU_SELINUX_419_POLICY_LOCK' "$NOVA_KERNEL/Kconfig" || \
   ! grep -Fq 'config KSU_MANUAL_HOOK' "$NOVA_KERNEL/Kconfig" || \
   ! grep -Fq 'config KSU_SUSFS_AVC_LOG_SPOOFING' "$NOVA_KERNEL/Kconfig"; then
  echo "SukiSU-Nova shim wiring (ksu_main/ksud/sucompat/ksu.h) is missing" >&2
  exit 1
fi

# SUSFS v2.4.0 dispatch: Nova must carry the full supercall command surface.
if ! grep -Fq 'config KSU_SUSFS' "$NOVA_KERNEL/Kconfig" || \
   ! grep -Fq 'config KSU_SUSFS_PRIORITY_UID_FILTER' "$NOVA_KERNEL/Kconfig" || \
   ! grep -Fq 'config KSU_SUSFS_SUS_MAP' "$NOVA_KERNEL/Kconfig" || \
   ! grep -Fq 'config KSU_SUSFS_OPEN_REDIRECT' "$NOVA_KERNEL/Kconfig"; then
  echo "SUSFS Kconfig definitions are missing from SukiSU-Nova" >&2
  exit 1
fi
if ! grep -Fq 'case CMD_SUSFS_ADD_SUS_PATH:' "$NOVA_KERNEL/supercall/dispatch.c" || \
   ! grep -Fq 'case CMD_SUSFS_SET_PRIORITY_UID_FILTER:' "$NOVA_KERNEL/supercall/dispatch.c" || \
   ! grep -Fq 'case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:' "$NOVA_KERNEL/supercall/dispatch.c" || \
   ! grep -Fq 'case CMD_SUSFS_SET_UNAME:' "$NOVA_KERNEL/supercall/dispatch.c" || \
   ! grep -Fq 'case CMD_SUSFS_ADD_OPEN_REDIRECT:' "$NOVA_KERNEL/supercall/dispatch.c" || \
   ! grep -Fq 'case CMD_SUSFS_ADD_SUS_MAP:' "$NOVA_KERNEL/supercall/dispatch.c" || \
   ! grep -Fq 'susfs_parse_priority_app_strings();' "$NOVA_KERNEL/manager/pkg_observer.c"; then
  echo "SUSFS supercall dispatch (sus path/kstat/uname/open_redirect/sus_map/priority/AVC) is incomplete in SukiSU-Nova" >&2
  exit 1
fi

# SELinux-hide v8 port: identical engine bytes to the production KSUN patch.
SELINUX_HIDE_SOURCE="$NOVA_KERNEL/feature/selinux_hide.c"
SELINUX_RULES_SOURCE="$NOVA_KERNEL/selinux/rules.c"
if ! grep -Fq 'mutex_lock(KSU_SELINUX_STATUS_LOCK)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'if (!rs->enforcing && !ksu_late_loaded)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'memcpy(fs, rs, sizeof(*fs))' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'Present the initial SELinux epoch to app-UID probes' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'fs->sequence = 0;' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'fs->policyload = 0;' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'snapshot and normalize status on the first status open' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'if (ksu_late_loaded)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq "Keep context writes on SELinux's ordinary parser path" "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'if (ino == KSU_SEL_CONTEXT_INO)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'return orig_sel_write(file, ubuf, size, pos);' "$SELINUX_HIDE_SOURCE" || \
   grep -Fq 'security_context_valid_with_policydb' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_pre_ksu_type_table' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_reject_hidden_context' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_should_filter_current' "$SELINUX_HIDE_SOURCE" || \
   grep -Fq 'ksu_hook_proc_attr_write' "$SELINUX_HIDE_SOURCE" || \
   grep -Fq 'ksu_proc_pid_attr_write' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_is_hidden_type' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_context_has_type(context, KERNEL_SU_DOMAIN)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_context_has_type(context, KERNEL_SU_FILE)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_add_type(KERNEL_SU_DOMAIN);' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_add_type(KERNEL_SU_FILE);' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'tclass, 1, &avd, GFP_KERNEL' "$SELINUX_HIDE_SOURCE" || \
   grep -Fq 'ksu_selinux_hide_validate_context' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'if (ksu_selinux_hide_backup_policy(db))' "$SELINUX_RULES_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_trusted_context_to_secid(' "$NOVA_KERNEL/selinux/selinux.c" || \
   grep -Fq 'static int sepol_expected_argc(u32 cmd)' "$SELINUX_RULES_SOURCE" || \
   ! grep -Fq 'ksu_access_ok(u64_to_user_ptr(cmd.result_code), sizeof(result))' "$NOVA_KERNEL/extension/kpm/kpm.c"; then
  echo "SukiSU-Nova SELinux-hide v8 full status/access/context and trusted SID-setup port is missing" >&2
  exit 1
fi

# Kernel-side v8 helpers are committed to this tree and are driver-agnostic.
if ! grep -Fq 'security_context_valid_with_policydb' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'security_compute_av_user_with_policydb' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'ksu_selinux_hide_should_filter_current()' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'ksu_selinux_hide_pre_ksu_type_table()' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'hashtab_search(type_table, scontextp)' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq '!(reject_ksu_types && type_not_found)' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'ksu_selinux_hide_trusted_context_to_secid' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'ksu_selinux_hide_reject_hidden_context(scontext)' "$ROOT/security/selinux/hooks.c" || \
   ! grep -Fq 'selinux_hide_validate_netlink_sid(newsid, "socket_create")' "$ROOT/security/selinux/hooks.c" || \
   ! grep -Fq 'sk->sk_protocol == NETLINK_SELINUX' "$ROOT/security/selinux/hooks.c" || \
   ! grep -Fq 'sksec->sid != SECINITSID_KERNEL' "$ROOT/security/selinux/hooks.c"; then
  echo "Linux 4.19 SELinux-hide shared type lookup and hidden-SID/Netlink checks are missing" >&2
  exit 1
fi
if ! grep -Fq 'ksu_handle_sys_reboot' "$ROOT/kernel/reboot.c"; then
  echo "A05m manual reboot hook is missing" >&2
  exit 1
fi
if ! grep -Fq 'CONFIG_KSU_MANUAL_HOOK' "$ROOT/fs/exec.c" || \
   ! grep -Fq 'ksu_handle_execve_sucompat_manual' "$ROOT/fs/exec.c"; then
  echo "A05m manual execve hooks are missing" >&2
  exit 1
fi
if ! grep -Fq '#define SUSFS_VERSION "v2.4.0"' "$ROOT/include/linux/susfs.h"; then
  echo "This build requires the A05m SUSFS v2.4.0 core" >&2
  exit 1
fi
if ! grep -Fq 'CONFIG_KSU_SUSFS_AVC_LOG_SPOOFING' "$ROOT/fs/susfs.c" || \
   ! grep -Fq 'susfs_avc_log_spoof_proc_ops' "$ROOT/fs/susfs.c" || \
   ! grep -Fq 'susfs_avc_log_spoof_hit' "$ROOT/security/selinux/avc.c"; then
  echo "SUSFS AVC spoofing must have a gated kernel implementation and runtime state interface" >&2
  exit 1
fi
if grep -Eq 'CMD_SUSFS_SET_SUS_PATH_UID_FILTER|susfs_parse_sus_path_app_strings' \
    "$ROOT/fs/susfs.c" "$ROOT/include/linux/susfs.h" "$ROOT/include/linux/susfs_def.h"; then
  echo "Refusing to combine SUSFS v2.4.0 with the unverified SUS_PATH UID-filter variant" >&2
  exit 1
fi

if [[ -e "$ROOT/drivers/kernelsu" && ! -L "$ROOT/drivers/kernelsu" ]]; then
  echo "Refusing to replace non-symlink $ROOT/drivers/kernelsu" >&2
  exit 1
fi
NOVA_TARGET="$(realpath --relative-to="$ROOT/drivers" "$NOVA_KERNEL")"
ln -sfn "$NOVA_TARGET" "$ROOT/drivers/kernelsu"

if ! grep -Fq 'source "drivers/kernelsu/Kconfig"' "$ROOT/drivers/Kconfig"; then
  echo 'drivers/Kconfig does not source drivers/kernelsu/Kconfig' >&2
  exit 1
fi
if ! grep -Eq 'obj-\$\(CONFIG_KSU\).*kernelsu/' "$ROOT/drivers/Makefile"; then
  echo 'drivers/Makefile does not build the KernelSU driver' >&2
  exit 1
fi

echo "SukiSU-Nova source pin: $NOVA_COMMIT (builtin branch; tag $NOVA_TAG)"
echo "SukiSU-Nova reported version: $NOVA_VERSION (commit count $NOVA_GIT_COUNT, Makefile 30000 + count - 4001)"
echo 'SukiSU-Nova manager recommendation: SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk (official v3.0.0 release asset, versionCode 35000, UAPI 6; ksud enforces exact equality)'
echo "SukiSU-Nova patch 1 SHA-256: $(sha256sum "$COMPAT_SHIM_PATCH" | awk '{print $1}')"
echo "SukiSU-Nova patch 2 SHA-256: $(sha256sum "$V8_PORT_PATCH" | awk '{print $1}')"
echo 'Hook backend: manual syscall hooks via nova_compat.c (exec/compat-exec/faccessat/stat/read bridged onto Nova handlers; input/reboot native; setresuid via Nova LSM hook).'
echo 'SUSFS: v2.4.0 NON-GKI core (committed kernel tree) + Nova native dispatch; AVC spoofing and priority UID filter gated by Kconfig.'
echo 'SELinux-hide: v8 engine ported byte-identical onto Nova (feature/selinux_hide.c) with <5.10 rules path and trusted SID routing.'
