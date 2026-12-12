#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KSUN_DIR="${KSUN_DIR:-$ROOT/ksu_next}"
KSUN_REPO="https://github.com/KernelSU-Next/KernelSU-Next.git"
KSUN_COMMIT="0b17f24246db5c80c056b92c15bcad2b77f1276e"

cd "$ROOT"

# These patches are pinned to the upstream commit above; fail loudly if edited
# without updating the source pin/reviewing the integration.
if ! sha256sum --check --status <<'EOF'
186f74f6e647f84b130e03e8bc36c9c952207038f764b86a5e2299d7de51cd43  scripts/kernelsu/0001-manual-sucompat-retry-uapi5.patch
e7f19bfbf414b4cd94e795ecfbaa5f52a464468ecda0e2f3f112bc3dd38b0a80  scripts/kernelsu/0002-susfs-v2.3.0-legacy-integration.patch
EOF
then
  echo "KernelSU-Next integration patch checksum mismatch" >&2
  exit 1
fi

mkdir -p "$KSUN_DIR"
KSUN_REAL="$(realpath "$KSUN_DIR")"
if [[ "$KSUN_REAL" == "$ROOT" ]]; then
  echo "KSUN_DIR must not point to the kernel repository root" >&2
  exit 1
fi

# Git searches parent directories for .git. This checkout lives under ROOT,
# so explicitly require the KernelSU directory to be its own repository before
# running fetch/checkout commands.
repo_root="$(git -C "$KSUN_DIR" rev-parse --show-toplevel 2>/dev/null || true)"
if [[ "$repo_root" != "$KSUN_REAL" ]]; then
  if [[ -n "$(find "$KSUN_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo "Refusing to initialize KernelSU-Next in non-empty directory: $KSUN_DIR" >&2
    exit 1
  fi
  git -C "$KSUN_DIR" init
  repo_root="$(git -C "$KSUN_DIR" rev-parse --show-toplevel)"
fi
if [[ "$repo_root" != "$KSUN_REAL" ]]; then
  echo "KernelSU-Next checkout resolves to unexpected Git root: $repo_root" >&2
  exit 1
fi

remote_url="$(git -C "$KSUN_DIR" remote get-url origin 2>/dev/null || true)"
if [[ -z "$remote_url" ]]; then
  git -C "$KSUN_DIR" remote add origin "$KSUN_REPO"
elif [[ "$remote_url" != "$KSUN_REPO" ]]; then
  git -C "$KSUN_DIR" remote set-url origin "$KSUN_REPO"
fi

echo "Fetching KernelSU-Next legacy base $KSUN_COMMIT"
git -C "$KSUN_DIR" fetch --depth=1 origin "$KSUN_COMMIT"
git -C "$KSUN_DIR" checkout --force --detach FETCH_HEAD
actual_commit="$(git -C "$KSUN_DIR" rev-parse HEAD)"
if [[ "$actual_commit" != "$KSUN_COMMIT" ]]; then
  echo "Expected KernelSU-Next $KSUN_COMMIT, got $actual_commit" >&2
  exit 1
fi

ksu_kconfig="$KSUN_DIR/kernel/Kconfig"
manual_hook="$KSUN_DIR/kernel/feature/sucompat.c"
susfs_init="$KSUN_DIR/kernel/core/init.c"
if ! grep -q 'ksu_handle_execve_sucompat_manual' "$manual_hook"; then
  git -C "$KSUN_DIR" apply --check \
    "$ROOT/scripts/kernelsu/0001-manual-sucompat-retry-uapi5.patch"
  git -C "$KSUN_DIR" apply \
    "$ROOT/scripts/kernelsu/0001-manual-sucompat-retry-uapi5.patch"
fi
if ! grep -q '^config KSU_SUSFS$' "$ksu_kconfig" || \
   ! grep -q 'susfs_init();' "$susfs_init"; then
  git -C "$KSUN_DIR" apply --check \
    "$ROOT/scripts/kernelsu/0002-susfs-v2.3.0-legacy-integration.patch"
  git -C "$KSUN_DIR" apply \
    "$ROOT/scripts/kernelsu/0002-susfs-v2.3.0-legacy-integration.patch"
fi

if [[ -e "$ROOT/drivers/kernelsu" && ! -L "$ROOT/drivers/kernelsu" ]]; then
  echo "Refusing to replace non-symlink drivers/kernelsu" >&2
  exit 1
fi
ksu_target="$(realpath --relative-to="$ROOT/drivers" "$KSUN_DIR/kernel")"
ln -sfn "$ksu_target" "$ROOT/drivers/kernelsu"

test -f "$ROOT/drivers/kernelsu/Kconfig"
test -f "$ROOT/drivers/kernelsu/Kbuild"
grep -q '^config KSU_SUSFS$' "$ROOT/drivers/kernelsu/Kconfig"
grep -q 'ksu_handle_execve_sucompat_manual' \
  "$ROOT/drivers/kernelsu/feature/sucompat.c"
grep -q 'susfs_init();' "$ROOT/drivers/kernelsu/core/init.c"

echo "KernelSU-Next source integrated: $actual_commit (legacy manual hooks + SUSFS v2.3.0)"
