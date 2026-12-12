#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NOVA_DIR="${NOVA_DIR:-$ROOT/sukisu_nova}"
NOVA_REPO="https://github.com/SukiSU-Nova/SukiSU-Nova.git"
NOVA_COMMIT="4bec532dd447e2852aa8932afa768255350c103a"
PATCH="$ROOT/scripts/sukisu-nova/0001-susfs-v2.4-dispatch.patch"
COMPAT_PATCH="$ROOT/scripts/sukisu-nova/0002-linux419-static-call-header.patch"
KPM_COMPAT_PATCH="$ROOT/scripts/sukisu-nova/0003-linux419-kpm-access-ok.patch"
SULOG_COMPAT_PATCH="$ROOT/scripts/sukisu-nova/0004-linux419-sulog-nofault.patch"

cd "$ROOT"

if ! sha256sum --check --status <<'EOF'
64a1b1f7d04f63959b40e0b7d99ef59f1999f3a86c002c0b562b61a8ce976d80  scripts/sukisu-nova/0001-susfs-v2.4-dispatch.patch
dd7528ceebe394240f3ccd148854f6efaa52d4a08bb11e150a381131e371bae5  scripts/sukisu-nova/0002-linux419-static-call-header.patch
484ce53e5beaf1c2c73bcde5d10236f8ab392167408926dd8c3669db114d3f91  scripts/sukisu-nova/0003-linux419-kpm-access-ok.patch
c1074a6e8b4b06b21e2daa83e5591c5a656092e6305b21661741bc954f6dc5a9  scripts/sukisu-nova/0004-linux419-sulog-nofault.patch
EOF
then
  echo "SukiSU-Nova integration patch checksum mismatch" >&2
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
    extension/kpm/kpm.c extension/kpm/super_access.c \
    feature/sucompat.c runtime/ksud.c sulog/event.c supercall/dispatch.c \
    manager/pkg_observer.c; do
  if [[ ! -f "$NOVA_KERNEL/$source_file" ]]; then
    echo "Pinned SukiSU-Nova source is incomplete: kernel/$source_file" >&2
    exit 1
  fi
done

# builtin/4bec532 contains the 4.4+ KPM compile guard used for this Linux 4.19
# target. The adjacent upstream comment says 5.10+, so this is checked
# explicitly and the KPM link/runtime handshake remains a build/test criterion.
grep -q '^config KPM$' "$NOVA_KERNEL/Kconfig"
grep -Fq 'KERNEL_VERSION(4, 4, 0)' "$NOVA_KERNEL/kernel_compat.h"
grep -q 'KSU_CAN_USE_KPM' "$NOVA_KERNEL/kernel_compat.h"

# SUSFS v2.4 adds both command dispatch and a package-list refresh for the
# sus-path UID filter. The patch is pinned to the exact Nova source above.
if ! grep -q 'susfs_parse_sus_path_app_strings' "$NOVA_KERNEL/manager/pkg_observer.c" || \
   ! grep -q 'CMD_SUSFS_SET_SUS_PATH_UID_FILTER' "$NOVA_KERNEL/supercall/dispatch.c"; then
  git -C "$NOVA_DIR" apply --check "$PATCH"
  git -C "$NOVA_DIR" apply "$PATCH"
fi

grep -q 'susfs_parse_sus_path_app_strings' "$NOVA_KERNEL/manager/pkg_observer.c"
grep -q 'CMD_SUSFS_SET_SUS_PATH_UID_FILTER' "$NOVA_KERNEL/supercall/dispatch.c"

# static_call.h is not part of Linux 4.19; Nova does not use static-call APIs
# directly here, so keep its header include version-gated.
if grep -q '^#include <linux/static_call.h>$' "$NOVA_KERNEL/kernel_includes.h"; then
  git -C "$NOVA_DIR" apply --check "$COMPAT_PATCH"
  git -C "$NOVA_DIR" apply "$COMPAT_PATCH"
fi
if ! awk '
  /#include <linux\/static_call.h>/ && previous ~ /KERNEL_VERSION\(5, 10, 0\)/ { found = 1 }
  { previous = $0 }
  END { exit !found }
' "$NOVA_KERNEL/kernel_includes.h"; then
  echo "SukiSU-Nova static_call include is not guarded for Linux 4.19" >&2
  exit 1
fi

# Linux 4.19 still requires the VERIFY_WRITE argument to access_ok().
if ! grep -q '^#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 0, 0)$' "$NOVA_KERNEL/extension/kpm/kpm.c"; then
  git -C "$NOVA_DIR" apply --check "$KPM_COMPAT_PATCH"
  git -C "$NOVA_DIR" apply "$KPM_COMPAT_PATCH"
fi
if ! grep -Fq 'access_ok(VERIFY_WRITE, u64_to_user_ptr(cmd.result_code), sizeof(result))' "$NOVA_KERNEL/extension/kpm/kpm.c" ||
   ! grep -qx '#else' "$NOVA_KERNEL/extension/kpm/kpm.c" ||
   ! grep -Fq 'access_ok(u64_to_user_ptr(cmd.result_code), sizeof(result))' "$NOVA_KERNEL/extension/kpm/kpm.c"; then
  echo "SukiSU-Nova KPM access_ok API is not guarded for Linux 4.19" >&2
  exit 1
fi

# Linux 4.19 lacks strncpy_from_user_nofault(); route this SUSFS event path
# through Nova's version-compatible wrapper instead of leaving an unresolved
# symbol in vmlinux.
if grep -Eq '^[[:space:]]+strncpy_from_user_nofault\(arg,' "$NOVA_KERNEL/sulog/event.c"; then
  git -C "$NOVA_DIR" apply --check "$SULOG_COMPAT_PATCH"
  git -C "$NOVA_DIR" apply "$SULOG_COMPAT_PATCH"
fi
if grep -Eq '^[[:space:]]+strncpy_from_user_nofault\(arg,' "$NOVA_KERNEL/sulog/event.c"; then
  echo "SukiSU-Nova SUSFS event path still calls unsupported strncpy_from_user_nofault" >&2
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
grep -q '^config KPM$' "$ROOT/drivers/kernelsu/Kconfig"
grep -q 'KSU_CAN_USE_KPM' "$ROOT/drivers/kernelsu/kernel_compat.h"

echo "SukiSU-Nova integrated: builtin $actual_commit"
echo "SUSFS source: v2.4.0 NON-GKI; v2.4 UID-filter dispatch patch applied"
echo "KPM is exposed by this pinned source on 4.19; verify CONFIG_KPM and the final bridge symbols in the build"
