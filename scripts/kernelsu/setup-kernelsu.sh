#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KSUN_REPO="https://github.com/KernelSU-Next/KernelSU-Next.git"
KSUN_DIR="${KSUN_DIR:-${RUNNER_TEMP:-$ROOT}/ksu_next}"
PATCH_DIR="$ROOT/scripts/kernelsu"

# Pin selection. Default mode "5" is the known-good production identity
# (legacy tip e5f5ec99 audited 2026-12-12, forced UAPI 5 for the released
# v3.4.2/33355 manager). Mode "7" is the explicit UAPI 7 rebuild: the tip of
# upstream refs/heads/legacy after the UAPI 7 merge, whose patches are
# re-anchored copies (the UAPI downgrade hunk is dropped so the kernel keeps
# reporting 7, and the susfs_init anchor moved around the new symbol-resolver
# and module-blacklist calls). v3.4.0-legacy is the nearest tag in both modes.
KSUN_UAPI_MODE="${KSUN_UAPI_MODE:-5}"
if [[ "$KSUN_UAPI_MODE" == "7" ]]; then
  KSUN_COMMIT="aff55cb161b41be6668079b32db9b8609c7640fa"
  KSUN_TAG="v3.4.0-legacy"
  KSUN_VERSION="33337" # Kbuild: 30000 + 3048 commits + legacy offset 289
  KSUN_GIT_COUNT_EXPECT="3048"
  KSUN_UAPI_EXPECT="7"
  MANUAL_PATCH="$PATCH_DIR/0001-manual-sucompat-retry-uapi7.patch"
  SUSFS_PATCH="$PATCH_DIR/0002-susfs-v2.4.0-ksun-integration-uapi7.patch"
  SELINUX_HIDE_PATCH="$PATCH_DIR/0003-selinux-hide-status-parity.patch"
  MANUAL_PATCH_SHA="87287066f550ce4ea1b3efd7470fedc908a8aef7543cab4ff644157c9ba0e4e4"
  SUSFS_PATCH_SHA="db3b8c8bf2be528c7d64c2f53d079745e889ae1988b1aa1c5888cfbe52bbbb49"
  SELINUX_HIDE_PATCH_SHA="aa1429afecfe84bd1009caf1490eef0103bb209695a7098fbf529abea7f6b2db"
else
  KSUN_COMMIT="e5f5ec998de88b9fc43c62cff8f7ae12d3f4800a"
  KSUN_TAG="v3.4.0-legacy"
  KSUN_VERSION="33327" # Kbuild: 30000 + 3038 commits + legacy offset 289
  KSUN_GIT_COUNT_EXPECT="3038"
  KSUN_UAPI_EXPECT="5"
  MANUAL_PATCH="$PATCH_DIR/0001-manual-sucompat-retry-uapi5.patch"
  SUSFS_PATCH="$PATCH_DIR/0002-susfs-v2.4.0-ksun-integration.patch"
  SELINUX_HIDE_PATCH="$PATCH_DIR/0003-selinux-hide-status-parity.patch"
  MANUAL_PATCH_SHA="9d19de505e3c09a8ae34dd5fd8e0741ed3ba95f9a7da0e653a7357f805375c82"
  SUSFS_PATCH_SHA="6e71b42a59c9647c83ad61dba328d508a88169ecb1e5060f2d1d108dede82599"
  SELINUX_HIDE_PATCH_SHA="aa1429afecfe84bd1009caf1490eef0103bb209695a7098fbf529abea7f6b2db"
fi

if [[ ! -f "$MANUAL_PATCH" || ! -f "$SUSFS_PATCH" || ! -f "$SELINUX_HIDE_PATCH" ]]; then
  echo "Pinned KernelSU-Next integration patches are missing from $PATCH_DIR" >&2
  exit 1
fi
if [[ "$(sha256sum "$MANUAL_PATCH" | awk '{print $1}')" != "$MANUAL_PATCH_SHA" || \
      "$(sha256sum "$SUSFS_PATCH" | awk '{print $1}')" != "$SUSFS_PATCH_SHA" || \
      "$(sha256sum "$SELINUX_HIDE_PATCH" | awk '{print $1}')" != "$SELINUX_HIDE_PATCH_SHA" ]]; then
  echo "KernelSU-Next integration patch checksum mismatch (mode $KSUN_UAPI_MODE)" >&2
  exit 1
fi

mkdir -p "$(dirname "$KSUN_DIR")"
mkdir -p "$KSUN_DIR"
KSUN_REAL="$(realpath -m "$KSUN_DIR")"
if [[ "$KSUN_REAL" == "$ROOT" || "$KSUN_REAL" == "$ROOT/.git" ]]; then
  echo "KSUN_DIR must not point at the kernel repository root or its .git directory" >&2
  exit 1
fi

if [[ ! -d "$KSUN_DIR/.git" && ! -f "$KSUN_DIR/.git" ]]; then
  if [[ -n "$(find "$KSUN_DIR" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null || true)" ]]; then
    echo "Refusing to initialize KernelSU-Next in a non-empty directory: $KSUN_DIR" >&2
    exit 1
  fi
  git -C "$KSUN_DIR" init -q
  git -C "$KSUN_DIR" remote add origin "$KSUN_REPO"
fi

KSUN_ROOT="$(git -C "$KSUN_DIR" rev-parse --show-toplevel 2>/dev/null || true)"
if [[ "$(realpath -m "$KSUN_ROOT")" != "$KSUN_REAL" ]]; then
  echo "KernelSU-Next checkout resolves to an unexpected Git root: $KSUN_ROOT" >&2
  exit 1
fi
REMOTE_URL="$(git -C "$KSUN_DIR" remote get-url origin 2>/dev/null || true)"
if [[ "$REMOTE_URL" != "$KSUN_REPO" ]]; then
  echo "Expected KernelSU-Next origin $KSUN_REPO, got ${REMOTE_URL:-<none>}" >&2
  exit 1
fi

# Fetch the pinned commit and its release tag in one operation, with depth
# beyond the pinned history. This avoids mutating .git/shallow twice and keeps
# Kbuild's manager-visible commit count and nearest-tag version deterministic.
echo "Fetching KernelSU-Next $KSUN_TAG and pinned commit $KSUN_COMMIT"
git -C "$KSUN_DIR" fetch --quiet --depth=4000 origin \
  "refs/tags/$KSUN_TAG:refs/tags/$KSUN_TAG" "$KSUN_COMMIT"
echo "Checking out pinned KernelSU-Next commit"
git -C "$KSUN_DIR" checkout --quiet --force --detach "$KSUN_COMMIT"
if [[ "$(git -C "$KSUN_DIR" rev-parse --is-shallow-repository)" == true ]]; then
  echo "KernelSU-Next history is still shallow; refusing an incorrect manager version" >&2
  exit 1
fi
if [[ "$(git -C "$KSUN_DIR" rev-parse HEAD)" != "$KSUN_COMMIT" ]]; then
  echo "Expected KernelSU-Next $KSUN_COMMIT, got $(git -C "$KSUN_DIR" rev-parse HEAD)" >&2
  exit 1
fi
if [[ "$(git -C "$KSUN_DIR" describe --tags --abbrev=0)" != "$KSUN_TAG" ]]; then
  echo "Expected nearest KernelSU-Next tag $KSUN_TAG" >&2
  exit 1
fi

# This directory is a disposable generated checkout. Reset only tracked files
# to the pin before applying the three repository-owned patches. Refuse unrelated
# untracked files rather than allowing them into the kernel build.
echo 'Resetting KernelSU-Next checkout to the pinned commit'
git -C "$KSUN_DIR" reset --quiet --hard "$KSUN_COMMIT"
if [[ -n "$(git -C "$KSUN_DIR" ls-files --others --exclude-standard)" ]]; then
  echo "Unexpected untracked files in generated KSUN checkout: $KSUN_DIR" >&2
  exit 1
fi

echo "Applying KernelSU-Next manual-hook patch (mode $KSUN_UAPI_MODE)"
git -C "$KSUN_DIR" apply --check "$MANUAL_PATCH"
git -C "$KSUN_DIR" apply "$MANUAL_PATCH"
echo 'Applying SUSFS v2.4.0 integration patch'
git -C "$KSUN_DIR" apply --check "$SUSFS_PATCH"
git -C "$KSUN_DIR" apply "$SUSFS_PATCH"
echo 'Applying SELinux-hide v8 shared-type-lookup timing-parity patch'
git -C "$KSUN_DIR" apply --check "$SELINUX_HIDE_PATCH"
git -C "$KSUN_DIR" apply "$SELINUX_HIDE_PATCH"
echo 'Checking patched KernelSU-Next source'
git -C "$KSUN_DIR" diff --check

KSUN_KERNEL="$KSUN_DIR/kernel"
for source_file in Kconfig Kbuild core/init.c feature/sucompat.c hook/setuid_hook.c \
    supercall/supercall.c; do
  if [[ ! -f "$KSUN_KERNEL/$source_file" ]]; then
    echo "Pinned KSUN source is incomplete: kernel/$source_file" >&2
    exit 1
  fi
done
if ! grep -Fq "#define KERNEL_SU_UAPI_VERSION $KSUN_UAPI_EXPECT" "$KSUN_DIR/uapi/supercall.h"; then
  echo "KSUN UAPI must report version $KSUN_UAPI_EXPECT for mode $KSUN_UAPI_MODE (manager pairing)" >&2
  exit 1
fi
KSUN_GIT_COUNT="$(git -C "$KSUN_DIR" rev-list --count HEAD)"
KSUN_REPORTED_VERSION="$((30000 + KSUN_GIT_COUNT + 289))"
if [[ "$KSUN_GIT_COUNT" != "$KSUN_GIT_COUNT_EXPECT" || "$KSUN_REPORTED_VERSION" != "$KSUN_VERSION" ]]; then
  echo "Unexpected KSUN version metadata: commits=$KSUN_GIT_COUNT version=$KSUN_REPORTED_VERSION (expected $KSUN_GIT_COUNT_EXPECT/$KSUN_VERSION)" >&2
  exit 1
fi
SELINUX_HIDE_SOURCE="$KSUN_KERNEL/feature/selinux_hide.c"
SELINUX_RULES_SOURCE="$KSUN_KERNEL/selinux/rules.c"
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
   grep -Fq 'ksu_should_hide_context(kbuf)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_is_hidden_type' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_is_hidden_type(name, name_len)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_context_has_type(context, KERNEL_SU_DOMAIN)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_context_has_type(context, KERNEL_SU_FILE)' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'is_ksu_domain()' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_add_type(KERNEL_SU_DOMAIN);' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_add_type(KERNEL_SU_FILE);' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'security_compute_av_user_with_policydb' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'tclass, 1, &avd, GFP_KERNEL' "$SELINUX_HIDE_SOURCE" || \
   grep -Fq 'ksu_selinux_hide_validate_context' "$SELINUX_HIDE_SOURCE" || \
   grep -Fq 'ksu_validate_context(' "$SELINUX_HIDE_SOURCE" || \
   grep -Fq 'ksu_selinux_reported_policyload' "$SELINUX_HIDE_SOURCE" || \
   grep -Fq 'status/access seqno split under hide' "$SELINUX_HIDE_SOURCE" || \
   ! grep -Fq 'if (ksu_selinux_hide_backup_policy(db))' "$SELINUX_RULES_SOURCE" || \
   ! grep -Fq 'ksu_selinux_hide_trusted_context_to_secid(' "$KSUN_KERNEL/selinux/selinux.c"; then
  echo "KSUN SELinux-hide full status/access/context and trusted SID-setup patch is missing" >&2
  exit 1
fi
if ! grep -Fq 'security_context_valid_with_policydb' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'security_compute_av_user_with_policydb' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'ksu_selinux_hide_should_filter_current()' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'ksu_selinux_hide_pre_ksu_type_table()' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'hashtab_search(type_table, scontextp)' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'type_not_found' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq '!(reject_ksu_types && type_not_found)' "$ROOT/security/selinux/ss/services.c" || \
   grep -Fq 'ksu_selinux_hide_is_hidden_type(scontextp, strlen(scontextp))' "$ROOT/security/selinux/ss/services.c" || \
   grep -Fq 'hidden_ksu_type' "$ROOT/security/selinux/ss/services.c" || \
   grep -Fq 'ksu_selinux_hide_reject_hidden_context(str)' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'ksu_selinux_hide_trusted_context_to_secid' "$ROOT/security/selinux/ss/services.c" || \
   ! grep -Fq 'ksu_selinux_hide_reject_hidden_context(scontext)' "$ROOT/security/selinux/hooks.c" || \
   ! grep -Fq 'selinux_hide_validate_netlink_sid(newsid, "socket_create")' "$ROOT/security/selinux/hooks.c" || \
   ! grep -Fq 'sk->sk_protocol == NETLINK_SELINUX' "$ROOT/security/selinux/hooks.c" || \
   ! grep -Fq 'sksec->sid != SECINITSID_KERNEL' "$ROOT/security/selinux/hooks.c"; then
  echo "Linux 4.19 SELinux-hide shared type lookup and hidden-SID/Netlink checks are missing" >&2
  exit 1
fi
if ! grep -Fq 'ksu_handle_execve_sucompat_manual' "$KSUN_KERNEL/feature/sucompat.c"; then
  echo "Manual-hook sucompat retry patch was not applied" >&2
  exit 1
fi
if ! grep -Fq 'susfs_init();' "$KSUN_KERNEL/core/init.c"; then
  echo "SUSFS initialization is not connected to kernelsu_init()" >&2
  exit 1
fi
if ! grep -Fq 'config KSU_SUSFS' "$KSUN_KERNEL/Kconfig"; then
  echo "SUSFS Kconfig definitions were not integrated into KSUN" >&2
  exit 1
fi
if ! grep -Fq 'config KSU_SUSFS_PRIORITY_UID_FILTER' "$KSUN_KERNEL/Kconfig"; then
  echo "SUSFS priority UID filter Kconfig is missing from KSUN" >&2
  exit 1
fi
if ! grep -Fq 'case CMD_SUSFS_SET_PRIORITY_UID_FILTER:' "$KSUN_KERNEL/supercall/supercall.c"; then
  echo "SUSFS priority UID filter command is not dispatched by KSUN" >&2
  exit 1
fi
if ! grep -Fq 'config KSU_SUSFS_AVC_LOG_SPOOFING' "$KSUN_KERNEL/Kconfig"; then
  echo "SUSFS AVC spoofing Kconfig is missing from KSUN" >&2
  exit 1
fi
# Gap 9 (Maple Detect susfs_nodes): the proc control node must be opt-in
# debug-only. The integration patch must carry the exposing Kconfig; the
# production default (unset) keeps /proc free of susfs-named dirents.
if ! grep -Fq 'config KSU_SUSFS_EXPOSE_AVC_PROC' "$KSUN_KERNEL/Kconfig"; then
  echo "SUSFS expose-avc-proc opt-in Kconfig is missing from KSUN (Gap 9)" >&2
  exit 1
fi
if ! grep -Fq 'case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:' "$KSUN_KERNEL/supercall/supercall.c"; then
  echo "SUSFS AVC spoofing command is not dispatched by KSUN" >&2
  exit 1
fi
if ! grep -Fq 'susfs_parse_priority_app_strings();' "$KSUN_KERNEL/manager/pkg_observer.c"; then
  echo "SUSFS priority UID cache is not refreshed after packages.list changes" >&2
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
KSUN_TARGET="$(realpath --relative-to="$ROOT/drivers" "$KSUN_KERNEL")"
ln -sfn "$KSUN_TARGET" "$ROOT/drivers/kernelsu"

if ! grep -Fq 'source "drivers/kernelsu/Kconfig"' "$ROOT/drivers/Kconfig"; then
  echo 'drivers/Kconfig does not source drivers/kernelsu/Kconfig' >&2
  exit 1
fi
if ! grep -Eq 'obj-\$\(CONFIG_KSU\).*kernelsu/' "$ROOT/drivers/Makefile"; then
  echo 'drivers/Makefile does not build the KernelSU-Next driver' >&2
  exit 1
fi

echo "KernelSU-Next source pin: $KSUN_COMMIT (legacy tip; nearest tag $KSUN_TAG)"
echo "KernelSU-Next reported version: $KSUN_VERSION (commit count $KSUN_GIT_COUNT)"
if [[ "$KSUN_UAPI_MODE" == "7" ]]; then
  echo 'KernelSU-Next manager recommendation: KernelSU_Next built from dev@32cfed953ae8f23ad826f365c36edb3fd56417f0, versionName v3.4.2-413-g32cfed95, versionCode 33768, UAPI 7 (Build Manager CI artifact "manager", run 51335503222); NOT v3.4.2/33355 (UAPI 5: ksud enforces exact equality)'
else
  echo 'KernelSU-Next manager recommendation: v3.4.2, versionCode 33355, UAPI v5'
fi
echo "KernelSU-Next patch 1 SHA-256: $(sha256sum "$MANUAL_PATCH" | awk '{print $1}')"
echo "KernelSU-Next patch 2 SHA-256: $(sha256sum "$SUSFS_PATCH" | awk '{print $1}')"
echo "KernelSU-Next patch 3 SHA-256: $(sha256sum "$SELINUX_HIDE_PATCH" | awk '{print $1}')"
echo 'Hook backend: manual syscall hooks; this legacy line has no separate SUSFS inline-hook Kconfig option.'
echo 'SUSFS: v2.4.0 NON-GKI; logging support enabled with runtime default off; SELinux AVC spoofing support gated by Kconfig and driven through the manager supercall (the /proc/susfs_avc_spoof control node is opt-in debug-only via CONFIG_KSU_SUSFS_EXPOSE_AVC_PROC, unset in production so /proc carries no susfs-named dirents); priority UID filter enabled; SUS_PATH owner-UID behavior retained.'
