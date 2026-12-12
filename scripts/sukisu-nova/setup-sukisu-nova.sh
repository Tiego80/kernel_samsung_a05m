#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NOVA_DIR="${NOVA_DIR:-$ROOT/sukisu_nova}"
NOVA_REPO="https://github.com/SukiSU-Nova/SukiSU-Nova.git"
NOVA_COMMIT="4bec532dd447e2852aa8932afa768255350c103a"
STATIC_CALL_PATCH="$ROOT/scripts/sukisu-nova/0002-linux419-static-call-header.patch"
SULOG_COMPAT_PATCH="$ROOT/scripts/sukisu-nova/0003-linux419-sulog-nofault.patch"
KPM_CONFIG_PATCH="$ROOT/scripts/sukisu-nova/0004-kpm-config-gate.patch"
SUSFS_23_SELINUX_PATCH="$ROOT/scripts/sukisu-nova/0005-susfs-v2.3.0-selinux-compat.patch"

cd "$ROOT"

if ! sha256sum --check --status <<'EOF'
dd7528ceebe394240f3ccd148854f6efaa52d4a08bb11e150a381131e371bae5  scripts/sukisu-nova/0002-linux419-static-call-header.patch
c1074a6e8b4b06b21e2daa83e5591c5a656092e6305b21661741bc954f6dc5a9  scripts/sukisu-nova/0003-linux419-sulog-nofault.patch
3003e7e37f1fe03de27c12dd9a91b2a861b16708bfba2742d137c83a4cef3788  scripts/sukisu-nova/0004-kpm-config-gate.patch
67240177ab12c934cc5cf8a9acbff2b38b836014f4a31e2d618db4bdf5ab129f  scripts/sukisu-nova/0005-susfs-v2.3.0-selinux-compat.patch
EOF
then
  echo "SukiSU-Nova Step A compatibility patch checksum mismatch" >&2
  exit 1
fi

if ! grep -Fq '#define SUSFS_VERSION "v2.3.0"' "$ROOT/include/linux/susfs.h"; then
  echo "Step A requires the known-booting SUSFS v2.3.0 core and headers" >&2
  exit 1
fi
if grep -Eq 'CMD_SUSFS_SET_SUS_PATH_UID_FILTER|susfs_parse_sus_path_app_strings' \
    "$ROOT/fs/susfs.c" "$ROOT/include/linux/susfs.h" "$ROOT/include/linux/susfs_def.h"; then
  echo "Refusing to build Step A with SUSFS v2.4-only UID-filter code" >&2
  exit 1
fi

mkdir -p "$NOVA_DIR"
NOVA_REAL="$(realpath "$NOVA_DIR")"
if [[ "$NOVA_REAL" == "$ROOT" ]]; then
  echo "NOVA_DIR must not point to the kernel repository root" >&2
  exit 1
fi

# The Nova source must be its own checkout; never let git discover this kernel
# repository through the parent path.
repo_root="$(git -C "$NOVA_DIR" rev-parse --show-toplevel 2>/dev/null || true)"
if [[ "$repo_root" != "$NOVA_REAL" ]]; then
  if [[ -n "$(find "$NOVA_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo "Refusing to initialize SukiSU-Nova in non-empty directory: $NOVA_DIR" >&2
    exit 1
  fi
  git -C "$NOVA_DIR" init
  repo_root="$(git -C "$NOVA_DIR" rev-parse --show-toplevel)"
fi
if [[ "$repo_root" != "$NOVA_REAL" ]]; then
  echo "SukiSU-Nova checkout resolves to unexpected Git root: $repo_root" >&2
  exit 1
fi

remote_url="$(git -C "$NOVA_DIR" remote get-url origin 2>/dev/null || true)"
if [[ -z "$remote_url" ]]; then
  git -C "$NOVA_DIR" remote add origin "$NOVA_REPO"
elif [[ "$remote_url" != "$NOVA_REPO" ]]; then
  git -C "$NOVA_DIR" remote set-url origin "$NOVA_REPO"
fi

echo "Fetching SukiSU-Nova builtin source $NOVA_COMMIT"
git -C "$NOVA_DIR" fetch --depth=1 origin "$NOVA_COMMIT"
git -C "$NOVA_DIR" checkout --force --detach FETCH_HEAD
actual_commit="$(git -C "$NOVA_DIR" rev-parse HEAD)"
if [[ "$actual_commit" != "$NOVA_COMMIT" ]]; then
  echo "Expected SukiSU-Nova $NOVA_COMMIT, got $actual_commit" >&2
  exit 1
fi

NOVA_KERNEL="$NOVA_DIR/kernel"
for source_file in Kconfig Makefile ksu_main.c kernel_compat.h kernel_includes.h \
    feature/sucompat.c runtime/ksud.c sulog/event.c supercall/dispatch.c \
    manager/pkg_observer.c selinux/sepolicy.c; do
  if [[ ! -f "$NOVA_KERNEL/$source_file" ]]; then
    echo "Pinned SukiSU-Nova source is incomplete: kernel/$source_file" >&2
    exit 1
  fi
done

# The pinned Nova sepolicy file references SELinux callbacks absent from the
# SUSFS v2.3.0 API. Drop those optional v2.4-era integrations before linking.
if grep -Eq 'susfs_add_sus_avd_allowed_by_type|susfs_add_sus_type' \
    "$NOVA_KERNEL/selinux/sepolicy.c"; then
  git -C "$NOVA_DIR" apply --unidiff-zero --check "$SUSFS_23_SELINUX_PATCH"
  git -C "$NOVA_DIR" apply --unidiff-zero "$SUSFS_23_SELINUX_PATCH"
fi
if grep -Eq 'susfs_add_sus_avd_allowed_by_type|susfs_add_sus_type' \
    "$NOVA_KERNEL/selinux/sepolicy.c"; then
  echo "SukiSU-Nova sepolicy still references hooks missing from SUSFS v2.3.0" >&2
  exit 1
fi

# Do not add the v2.4-only dispatch/package-observer extension to this build.
if grep -Eq 'CMD_SUSFS_SET_SUS_PATH_UID_FILTER|susfs_parse_sus_path_app_strings' \
    "$NOVA_KERNEL/supercall/dispatch.c" "$NOVA_KERNEL/manager/pkg_observer.c"; then
  echo "Pinned Nova source unexpectedly contains SUSFS v2.4 UID-filter integration" >&2
  exit 1
fi

# static_call.h is not part of Linux 4.19; Nova has no static-call users in
# this header, so retain the include only for kernels that provide it.
if grep -q '^#include <linux/static_call.h>$' "$NOVA_KERNEL/kernel_includes.h"; then
  git -C "$NOVA_DIR" apply --check "$STATIC_CALL_PATCH"
  git -C "$NOVA_DIR" apply "$STATIC_CALL_PATCH"
fi
if ! awk '
  /#include <linux\/static_call.h>/ && previous ~ /KERNEL_VERSION\(5, 10, 0\)/ { found = 1 }
  { previous = $0 }
  END { exit !found }
' "$NOVA_KERNEL/kernel_includes.h"; then
  echo "SukiSU-Nova static_call include is not guarded for Linux 4.19" >&2
  exit 1
fi

# The SUSFS event path has one direct nofault call which is unavailable on
# Linux 4.19. Route it through Nova's version-compatible fallback wrapper.
if grep -Eq '^[[:space:]]+strncpy_from_user_nofault\(arg,' "$NOVA_KERNEL/sulog/event.c"; then
  git -C "$NOVA_DIR" apply --check "$SULOG_COMPAT_PATCH"
  git -C "$NOVA_DIR" apply "$SULOG_COMPAT_PATCH"
fi
if grep -Eq '^[[:space:]]+strncpy_from_user_nofault\(arg,' "$NOVA_KERNEL/sulog/event.c"; then
  echo "SukiSU-Nova SUSFS event path still calls unsupported strncpy_from_user_nofault" >&2
  exit 1
fi

# On this Nova revision KSU_CAN_USE_KPM was enabled for every 4.4+ kernel,
# causing the bridge code to be compiled even with CONFIG_KPM=n. Gate that
# compile-time path on CONFIG_KPM so Step A links no KPM handlers or bridge.
if ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 4, 0) && defined(CONFIG_KPM)' \
    "$NOVA_KERNEL/kernel_compat.h"; then
  git -C "$NOVA_DIR" apply --check "$KPM_CONFIG_PATCH"
  git -C "$NOVA_DIR" apply "$KPM_CONFIG_PATCH"
fi
if ! grep -Fq '#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 4, 0) && defined(CONFIG_KPM)' \
    "$NOVA_KERNEL/kernel_compat.h"; then
  echo "SukiSU-Nova KPM compile path is not gated by CONFIG_KPM" >&2
  exit 1
fi

# Pinned builds need only the checked-out SHA. Prevent upstream Kbuild from
# deepening this checkout and fetching moving remote refs during compilation.
python3 - "$NOVA_KERNEL/Makefile" <<'PY'
from pathlib import Path
import sys

makefile = Path(sys.argv[1])
source = makefile.read_text()
unshallow = "$(shell cd $(KSU_SRC) 2>/dev/null && [ -f ../.git/shallow ] && $(GIT_BIN) fetch --unshallow 2>/dev/null)"
guard = "# The A05m build pins this checkout to one SHA; do not unshallow/fetch moving refs."
if unshallow in source:
    if source.count(unshallow) != 1:
        raise SystemExit("unexpected count of SukiSU-Nova unshallow commands")
    source = source.replace(unshallow, guard)
elif guard not in source:
    raise SystemExit("unexpected SukiSU-Nova Kbuild fetch logic")
makefile.write_text(source)
PY
if grep -q 'fetch --unshallow' "$NOVA_KERNEL/Makefile" || \
   ! grep -q 'A05m build pins this checkout to one SHA' "$NOVA_KERNEL/Makefile"; then
  echo "Failed to disable SukiSU-Nova's unpinned Kbuild fetch" >&2
  exit 1
fi
git -C "$NOVA_DIR" diff --check

if [[ -e "$ROOT/drivers/kernelsu" && ! -L "$ROOT/drivers/kernelsu" ]]; then
  echo "Refusing to replace non-symlink drivers/kernelsu" >&2
  exit 1
fi
nova_target="$(realpath --relative-to="$ROOT/drivers" "$NOVA_KERNEL")"
ln -sfn "$nova_target" "$ROOT/drivers/kernelsu"

test -f "$ROOT/drivers/kernelsu/Kconfig"
test -f "$ROOT/drivers/kernelsu/Makefile"
test "$(git -C "$NOVA_DIR" rev-parse HEAD)" = "$NOVA_COMMIT"

printf 'SukiSU-Nova builtin pinned: %s\n' "$actual_commit"
printf 'SUSFS source: v2.3.0 NON-GKI (known-booting source restored)\n'
printf 'KPM: gated by CONFIG_KPM; Step A config must keep it disabled\n'
