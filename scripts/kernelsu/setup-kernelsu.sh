#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KSUN_REPO="https://github.com/KernelSU-Next/KernelSU-Next.git"
# This is the exact commit used by the legacy/manual-hook reference patches.
# The v3.4.0-legacy tag is fetched as an ancestor so Kbuild reports the tag,
# while the checkout remains pinned to this commit.
KSUN_COMMIT="e5f5ec998de88b9fc43c62cff8f7ae12d3f4800a"
KSUN_TAG="v3.4.0-legacy"
KSUN_DIR="${KSUN_DIR:-${RUNNER_TEMP:-$ROOT}/ksu_next}"
PATCH_DIR="$ROOT/scripts/kernelsu"
MANUAL_PATCH="$PATCH_DIR/0001-manual-sucompat-retry-uapi5.patch"
SUSFS_PATCH="$PATCH_DIR/0002-susfs-v2.4.0-ksun-integration.patch"

if [[ ! -f "$MANUAL_PATCH" || ! -f "$SUSFS_PATCH" ]]; then
  echo "Pinned KernelSU-Next integration patches are missing from $PATCH_DIR" >&2
  exit 1
fi
if [[ "$(sha256sum "$MANUAL_PATCH" | awk '{print $1}')" != \
      9d19de505e3c09a8ae34dd5fd8e0741ed3ba95f9a7da0e653a7357f805375c82 || \
      "$(sha256sum "$SUSFS_PATCH" | awk '{print $1}')" != \
      98243cde8b6ad27e4891de42449640147717263dae1cc9a548c3e7c01d4cca31 ]]; then
  echo "KernelSU-Next integration patch checksum mismatch" >&2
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
# to the pin before applying the two repository-owned patches. Refuse unrelated
# untracked files rather than allowing them into the kernel build.
echo 'Resetting KernelSU-Next checkout to the pinned commit'
git -C "$KSUN_DIR" reset --quiet --hard "$KSUN_COMMIT"
if [[ -n "$(git -C "$KSUN_DIR" ls-files --others --exclude-standard)" ]]; then
  echo "Unexpected untracked files in generated KSUN checkout: $KSUN_DIR" >&2
  exit 1
fi

echo 'Applying KernelSU-Next manual-hook and UAPI v5 patch'
git -C "$KSUN_DIR" apply --check "$MANUAL_PATCH"
git -C "$KSUN_DIR" apply "$MANUAL_PATCH"
echo 'Applying SUSFS v2.4.0 integration patch'
git -C "$KSUN_DIR" apply --check "$SUSFS_PATCH"
git -C "$KSUN_DIR" apply "$SUSFS_PATCH"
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
if ! grep -Fq '#define KERNEL_SU_UAPI_VERSION 5' "$KSUN_DIR/uapi/supercall.h"; then
  echo "KSUN UAPI must be pinned at version 5 for the selected legacy manager API" >&2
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

echo "KernelSU-Next source pin: $KSUN_COMMIT ($KSUN_TAG ancestry)"
echo "KernelSU-Next patch 1 SHA-256: $(sha256sum "$MANUAL_PATCH" | awk '{print $1}')"
echo "KernelSU-Next patch 2 SHA-256: $(sha256sum "$SUSFS_PATCH" | awk '{print $1}')"
echo 'Hook backend: manual syscall hooks; Kprobes and syscall-table hooks must remain disabled.'
echo 'SUSFS: v2.4.0 NON-GKI; logging support enabled with runtime default off; SELinux AVC spoofing support gated by Kconfig and exposed through a stateful proc control; priority UID filter enabled; SUS_PATH owner-UID behavior retained.'
