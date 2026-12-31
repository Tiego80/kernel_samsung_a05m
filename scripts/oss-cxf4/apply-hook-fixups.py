#!/usr/bin/env python3
"""Insert production manual-KSU hook call sites into the extracted Samsung OSS tree.

scripts/oss-cxf4/kernel-delta.patch is generated against the fork base b0430b0;
the A055FXXS5CXF4 OSS tree diverges around the legacy in-kernel hook regions, so
the old-block removal hunks reject (the legacy blocks are already absent) and the
manual-hook addition hunks are skipped with them. This script re-applies ONLY the
additions at their production anchors, idempotently, and verifies the final wiring.
Run it right after kernel-delta.patch has been applied to $OSS_ROOT.

Exit codes: 0 success (applied or already present); 1 anchor/marker failure.
"""
import os
import re
import sys

BLOCKS = {
    "EXEC_EXTERN": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\nextern int ksu_handle_execve_ksud(const char __user *filename_user,\n\t\t\t\t  const char __user *const __user *argv);\nextern long ksu_handle_execve_sucompat_manual(const char __user **filename_user,\n\t\t\t\t\t      const char __user *const __user *argv_user,\n\t\t\t\t\t      bool execveat, int fd, int flags);\n#endif",
    "EXEC_CALL": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n\tksu_handle_execve_ksud(filename, argv);\n\tksu_handle_execve_sucompat_manual(&filename, argv, false, AT_FDCWD, 0);\n#endif",
    "EXECVEAT_CALL": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n\tif (fd == AT_FDCWD && flags == 0) {\n\t\tksu_handle_execve_ksud(filename, argv);\n\t\tksu_handle_execve_sucompat_manual(&filename, argv, true, fd, flags);\n\t}\n#endif",
    "COMPAT_EXEC_EXTERN": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\nextern int ksu_handle_compat_execve_ksud(const char __user *filename_user,\n\t\t\t\t       const compat_uptr_t __user *argv);\n#endif",
    "COMPAT_EXEC_CALL": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n\tksu_handle_compat_execve_ksud(filename, argv);\n\tksu_handle_execve_sucompat_manual(&filename, NULL, false, AT_FDCWD, 0);\n#endif",
    "COMPAT_EXECVEAT_CALL": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n\tif (fd == AT_FDCWD && flags == 0) {\n\t\tksu_handle_compat_execve_ksud(filename, argv);\n\t\tksu_handle_execve_sucompat_manual(&filename, NULL, true, fd, flags);\n\t}\n#endif",
    "FACCESSAT_EXTERN": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\nextern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,\n\t\t\t\tint *mode, int *flags);\n#endif",
    "FACCESSAT_CALL": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n#endif",
    "SYS_READ_EXTERN": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\nextern bool ksu_init_rc_hook __read_mostly;\nextern void ksu_handle_sys_read(unsigned int fd);\n#endif",
    "SYS_READ_CALL": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n\tif (unlikely(ksu_init_rc_hook))\n\t\tksu_handle_sys_read(fd);\n#endif",
    "INPUT_EXTERN": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\nextern bool ksu_input_hook __read_mostly;\nextern int ksu_handle_input_handle_event(unsigned int *type,\n\t\t\t\t\t unsigned int *code, int *value);\n#endif",
    "INPUT_CALL": "#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n\tif (unlikely(ksu_input_hook))\n\t\tksu_handle_input_handle_event(&type, &code, &value);\n#endif"
}

def load(path):
    with open(path, encoding='utf-8', errors='surrogateescape') as fh:
        return fh.read().split('\n')

def save(path, lines):
    with open(path, 'w', encoding='utf-8', errors='surrogateescape') as fh:
        fh.write('\n'.join(lines))

def find_startswith(lines, prefix, start=0):
    for i in range(start, len(lines)):
        if lines[i].strip().startswith(prefix):
            return i
    return -1

def find_exact(lines, needle, start=0):
    for i in range(start, len(lines)):
        if lines[i] == needle:
            return i
    return -1

def insert_before_anchor(lines, anchor_idx, block_text):
    """Insert block before anchor, keeping exactly one blank line on each side."""
    block = block_text.split('\n')
    ins = list(block) + ['']
    if anchor_idx == 0 or lines[anchor_idx - 1].strip() != '':
        ins = [''] + ins
    lines[anchor_idx:anchor_idx] = ins

def brace_after(lines, anchor_idx):
    i = find_exact(lines, '{', anchor_idx)
    if i < 0:
        raise SystemExit(f'anchor: no opening brace after line {anchor_idx + 1}')
    return i

def insert_call_after_brace(lines, brace_idx, block_text):
    block = block_text.split('\n')
    lines[brace_idx + 1:brace_idx + 1] = block

def insert_after_lookup(lines, anchor_prefix, block_text):
    """After the syscall's lookup_flags line: blank + call block, one blank each side."""
    li = find_startswith(lines, 'int lookup_flags = (flags & AT_EMPTY_PATH) ? LOOKUP_EMPTY : 0;', anchor_prefix)
    if li < 0:
        raise SystemExit('anchor: lookup_flags line not found after syscall')
    block = block_text.split('\n')
    nxt_blank = li + 1 < len(lines) and lines[li + 1].strip() == ''
    ins = [''] + block if nxt_blank else [''] + block + ['']
    lines[li + 1:li + 1] = ins

def already(lines_text, marker):
    return marker in lines_text

def _require(text, cond, msg):
    if not cond:
        raise SystemExit(msg)

def verify_exec(text):
    n = text.count('ksu_handle_execve_sucompat_manual')
    _require(text, n >= 5, f'fs/exec.c: expected >=5 sucompat_manual mentions (4 calls + extern), found {n}')
    _require(text, 'ksu_handle_execve_ksud(filename, argv);' in text, 'fs/exec.c: ksud call missing')

def verify_open(text):
    _require(text, 'ksu_handle_faccessat(&dfd, &filename, &mode, NULL);' in text, 'fs/open.c: faccessat call missing')
    _require(text, 'int *mode, int *flags);' in text, 'fs/open.c: faccessat extern missing')

def verify_read_write(text):
    _require(text, 'ksu_handle_sys_read(fd);' in text, 'fs/read_write.c: sys_read call missing')
    _require(text, 'extern void ksu_handle_sys_read(unsigned int fd);' in text, 'fs/read_write.c: sys_read extern missing')

def verify_input(text):
    _require(text, 'ksu_handle_input_handle_event(&type, &code, &value);' in text, 'drivers/input/input.c: input call missing')
    _require(text, 'unsigned int *code, int *value);' in text, 'drivers/input/input.c: input extern missing')

def fix_exec(root):
    path = root + '/fs/exec.c'
    if not os.path.exists(path):
        print('fs/exec.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if already(text, '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)'):
        print('fs/exec.c: manual hooks already present, skipping')
        verify_exec(text)
        return
    lines = load(path)
    sy3 = find_startswith(lines, 'SYSCALL_DEFINE3(execve,')
    if sy3 < 0:
        raise SystemExit('fs/exec.c: SYSCALL_DEFINE3(execve, not found')
    insert_before_anchor(lines, sy3, BLOCKS['EXEC_EXTERN'])
    sy3 = find_startswith(lines, 'SYSCALL_DEFINE3(execve,')
    insert_call_after_brace(lines, brace_after(lines, sy3), BLOCKS['EXEC_CALL'])
    sy5 = find_startswith(lines, 'SYSCALL_DEFINE5(execveat,')
    if sy5 < 0:
        raise SystemExit('fs/exec.c: SYSCALL_DEFINE5(execveat, not found')
    insert_after_lookup(lines, sy5, BLOCKS['EXECVEAT_CALL'])
    csy3 = find_startswith(lines, 'COMPAT_SYSCALL_DEFINE3(execve,')
    if csy3 < 0:
        raise SystemExit('fs/exec.c: COMPAT_SYSCALL_DEFINE3(execve, not found')
    insert_before_anchor(lines, csy3, BLOCKS['COMPAT_EXEC_EXTERN'])
    csy3 = find_startswith(lines, 'COMPAT_SYSCALL_DEFINE3(execve,')
    insert_call_after_brace(lines, brace_after(lines, csy3), BLOCKS['COMPAT_EXEC_CALL'])
    csy5 = find_startswith(lines, 'COMPAT_SYSCALL_DEFINE5(execveat,')
    if csy5 < 0:
        raise SystemExit('fs/exec.c: COMPAT_SYSCALL_DEFINE5(execveat, not found')
    insert_after_lookup(lines, csy5, BLOCKS['COMPAT_EXECVEAT_CALL'])
    save(path, lines)
    verify_exec('\n'.join(lines))
    print('fs/exec.c: manual execve/execveat hooks wired')

def fix_open(root):
    path = root + '/fs/open.c'
    if not os.path.exists(path):
        print('fs/open.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if already(text, 'ksu_handle_faccessat('):
        print('fs/open.c: faccessat hook already present, skipping')
        verify_open(text)
        return
    lines = load(path)
    sy = find_startswith(lines, 'SYSCALL_DEFINE3(faccessat')
    if sy < 0:
        raise SystemExit('fs/open.c: SYSCALL_DEFINE3(faccessat not found')
    insert_before_anchor(lines, sy, BLOCKS['FACCESSAT_EXTERN'])
    sy = find_startswith(lines, 'SYSCALL_DEFINE3(faccessat')
    insert_call_after_brace(lines, brace_after(lines, sy), BLOCKS['FACCESSAT_CALL'])
    save(path, lines)
    verify_open('\n'.join(lines))
    print('fs/open.c: faccessat manual hook wired')

def fix_read_write(root):
    path = root + '/fs/read_write.c'
    if not os.path.exists(path):
        print('fs/read_write.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if already(text, 'ksu_handle_sys_read('):
        print('fs/read_write.c: sys_read hook already present, skipping')
        verify_read_write(text)
        return
    lines = load(path)
    sy = find_startswith(lines, 'SYSCALL_DEFINE3(read,')
    if sy < 0:
        raise SystemExit('fs/read_write.c: SYSCALL_DEFINE3(read, not found')
    insert_before_anchor(lines, sy, BLOCKS['SYS_READ_EXTERN'])
    sy = find_startswith(lines, 'SYSCALL_DEFINE3(read,')
    insert_call_after_brace(lines, brace_after(lines, sy), BLOCKS['SYS_READ_CALL'])
    save(path, lines)
    verify_read_write('\n'.join(lines))
    print('fs/read_write.c: sys_read manual hook wired')

def fix_input(root):
    path = root + '/drivers/input/input.c'
    if not os.path.exists(path):
        print('drivers/input/input.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if already(text, 'ksu_handle_input_handle_event('):
        print('drivers/input/input.c: input hook already present, skipping')
        verify_input(text)
        return
    lines = load(path)
    sy = find_startswith(lines, 'void input_event(')
    if sy < 0:
        raise SystemExit('drivers/input/input.c: void input_event( not found')
    insert_before_anchor(lines, sy, BLOCKS['INPUT_EXTERN'])
    sy = find_startswith(lines, 'void input_event(')
    fl = find_exact(lines, '\tunsigned long flags;', sy)
    if fl < 0:
        fl = find_startswith(lines, 'unsigned long flags;', sy)
    if fl < 0:
        raise SystemExit('drivers/input/input.c: flags line in input_event not found')
    ins = [''] + BLOCKS['INPUT_CALL'].split('\n')
    lines[fl + 1:fl + 1] = ins
    save(path, lines)
    verify_input('\n'.join(lines))
    print('drivers/input/input.c: input manual hook wired')

def fix_label_declarations(root, delta_patch=None):
    """A delta-added goto label can end up directly before a declaration from
    the Samsung tree (e.g. orig_flow: + #endif + comment + `u32 mask = ...`).
    A declaration directly after a label is illegal before C23, so clang rejects
    it with 'expected expression'. Append an empty statement to such labels.
    Scans every .c file the delta touches; idempotent (fixed labels no longer
    match the label pattern)."""
    files = []
    if delta_patch and os.path.exists(delta_patch):
        with open(delta_patch, errors='surrogateescape') as fh:
            for line in fh:
                if line.startswith('+++ b/') and line.strip().endswith('.c'):
                    files.append(line[6:].strip())
    if not files:
        files = ['fs/notify/fdinfo.c']
    label_re = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*:$')
    decl_re = re.compile(
        r'^\s*(u32|u16|u8|s32|s16|int|long|bool|char|const|unsigned|struct|'
        r'union|enum|dev_t|ino_t|size_t|ssize_t|loff_t)\b[^;()]*=')
    fixed = 0
    scanned = 0
    for rel in files:
        path = root + '/' + rel
        if not os.path.exists(path):
            continue
        scanned += 1
        lines = load(path)
        changed = False
        i = 0
        while i < len(lines):
            if label_re.match(lines[i].strip()):
                j = i + 1
                while j < len(lines):
                    s = lines[j].strip()
                    if s.startswith('#endif') or s == '':
                        j += 1
                        continue
                    if s.startswith('/*'):
                        while j < len(lines) and '*/' not in lines[j]:
                            j += 1
                        j += 1
                        continue
                    break
                if j < len(lines) and decl_re.match(lines[j]):
                    lines[i] = lines[i] + ' ;'
                    changed = True
                    fixed += 1
                    print(f'{rel}: label `{lines[i].strip().rsplit(" ;", 1)[0]}` now carries an empty statement before the following declaration')
                i = max(j, i)
            i += 1
        if changed:
            save(path, lines)
    if fixed == 0:
        print(f'label/declaration scan: no label precedes a declaration ({scanned} delta .c files scanned)')


def fix_inotify_header(root):
    """Production's fdinfo spoof code calls inotify_mark_user_mask(), a static
    inline defined in production's fs/notify/inotify/inotify.h that the OSS
    tree does not have. Insert the byte-exact production block after INOTIFY_E."""
    path = root + '/fs/notify/inotify/inotify.h'
    if not os.path.exists(path):
        print('fs/notify/inotify/inotify.h: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'inotify_mark_user_mask' in text:
        print('fs/notify/inotify/inotify.h: inotify_mark_user_mask already present')
        return
    anchor = '''static inline struct inotify_event_info *INOTIFY_E(struct fsnotify_event *fse)
{
	return container_of(fse, struct inotify_event_info, fse);
}'''
    block = """

/*
 * INOTIFY_USER_FLAGS represents all of the mask bits that we expose to
 * userspace.  There is at least one bit (FS_EVENT_ON_CHILD) which is
 * used only internally to the kernel.
 */
#define INOTIFY_USER_MASK (IN_ALL_EVENTS | IN_ONESHOT | IN_EXCL_UNLINK)

static inline __u32 inotify_mark_user_mask(struct fsnotify_mark *fsn_mark)
{
	return fsn_mark->mask & INOTIFY_USER_MASK;
}"""
    if anchor not in text:
        print('fs/notify/inotify/inotify.h: ANCHOR NOT FOUND (INOTIFY_E)')
        raise SystemExit('fixup failed: INOTIFY_E anchor missing in fs/notify/inotify/inotify.h')
    text = text.replace(anchor, anchor + block, 1)
    save(path, text.split('\n'))
    print('fs/notify/inotify/inotify.h: inotify_mark_user_mask production block added')


def fix_path_umount(root):
    """KSU's kernel_umount feature calls path_umount(), which production's
    fs/namespace.c carries under #ifdef CONFIG_KSU but the OSS tree lacks
    (the delta only transported the prototype in fs/internal.h). Insert the
    byte-exact production block before the stable umount comment."""
    path = root + '/fs/namespace.c'
    if not os.path.exists(path):
        print('fs/namespace.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if '\nint path_umount(struct path *path, int flags)\n{' in text:
        print('fs/namespace.c: path_umount already present')
        return
    anchor = """/*
 * Now umount can handle mount points as well as block devices.
 * This is important for filesystems which use unnamed block devices.
 *
 * We now support a flag for forced unmount like the other 'big iron'
 * unixes. Our API is identical to OSF/1 to avoid making a mess of AMD
 */"""
    block = """
#ifdef CONFIG_KSU
static int can_umount(const struct path *path, int flags)
{
	struct mount *mnt = real_mount(path->mnt);
	if (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))
		return -EINVAL;
	if (!may_mount())
		return -EPERM;
	if (path->dentry != path->mnt->mnt_root)
		return -EINVAL;
	if (!check_mnt(mnt))
		return -EINVAL;
	if (mnt->mnt.mnt_flags & MNT_LOCKED) /* Check optimistically */
		return -EINVAL;
	if (flags & MNT_FORCE && !capable(CAP_SYS_ADMIN))
		return -EPERM;
	return 0;
}
int path_umount(struct path *path, int flags)
{
	struct mount *mnt = real_mount(path->mnt);
	int ret;
	ret = can_umount(path, flags);
	if (!ret)
		ret = do_umount(mnt, flags);
	/* we mustn't call path_put() as that would clear mnt_expiry_mark */
	dput(path->dentry);
	mntput_no_expire(mnt);
	return ret;
}
#endif
"""
    if anchor not in text:
        print('fs/namespace.c: ANCHOR NOT FOUND (umount comment)')
        raise SystemExit('fixup failed: umount comment anchor missing in fs/namespace.c')
    text = text.replace(anchor, block + '\n' + anchor, 1)
    save(path, text.split('\n'))
    print('fs/namespace.c: path_umount + can_umount production block added')


BAKASU_EXEC_DECLS = (
    '#ifdef CONFIG_KSU\n'
    '__attribute__((hot))\n'
    'extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,\n'
    '\t\t\t\tvoid *argv, void *envp, int *flags);\n'
    '__attribute__((hot))\n'
    'extern int ksu_handle_post_execveat(int *fd, struct filename **filename_ptr,\n'
    '\t\t\t\tvoid *argv, void *envp, int *flags, int *retval);\n'
    '#endif'
)

GUARD_RELAX_FILES = (
    'fs/exec.c', 'fs/open.c', 'fs/read_write.c', 'fs/stat.c', 'fs/devpts/inode.c',
    'drivers/input/input.c', 'kernel/sys.c', 'kernel/reboot.c',
    'fs/namespace.c', 'fs/namei.c',
)


def fix_exec_bakasu(root):
    """BakaSU (non-GKI) exec wiring per bakasu.org manual-integrate, adapted to
    4.19 where the common body lives in __do_execve_file. Guarded by CONFIG_KSU
    only, so the call sites stay active in SUSFS Inline mode (KSU_SUSFS=y) and
    also in the Manual-hook config fallback."""
    path = root + '/fs/exec.c'
    if not os.path.exists(path):
        print('fs/exec.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_handle_execveat(&fd' in text:
        print('fs/exec.c: BakaSU exec hooks already present, skipping')
        return
    lines = load(path)
    anchor_idx = find_startswith(lines, 'static int __do_execve_file(')
    if anchor_idx < 0:
        raise SystemExit('fs/exec.c: __do_execve_file not found')
    insert_before_anchor(lines, anchor_idx, BAKASU_EXEC_DECLS)
    text = '\n'.join(lines)

    early_anchor = (
        '\tstruct files_struct *displaced;\n'
        '\tint retval;\n'
        '\n'
        '\tif (IS_ERR(filename))\n'
        '\t\treturn PTR_ERR(filename);\n'
    )
    if text.count(early_anchor) != 1:
        raise SystemExit(
            'fs/exec.c: __do_execve_file entry anchor missing or not unique (%d)'
            % text.count(early_anchor))
    early_new = (
        '\tstruct files_struct *displaced;\n'
        '\tint retval;\n'
        '\n'
        '#ifdef CONFIG_KSU\n'
        '\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n'
        '#endif\n'
        '\n'
        '\tif (IS_ERR(filename))\n'
        '\t\treturn PTR_ERR(filename);\n'
    )
    text = text.replace(early_anchor, early_new, 1)

    post_anchor = (
        'out_ret:\n'
        '\tif (filename)\n'
        '\t\tputname(filename);\n'
        '\treturn retval;\n'
    )
    if text.count(post_anchor) != 1:
        raise SystemExit(
            'fs/exec.c: out_ret anchor missing or not unique (%d)'
            % text.count(post_anchor))
    post_new = (
        'out_ret:\n'
        '#ifdef CONFIG_KSU\n'
        '\tksu_handle_post_execveat(&fd, &filename, &argv, &envp, &flags, &retval);\n'
        '#endif\n'
        '\tif (filename)\n'
        '\t\tputname(filename);\n'
        '\treturn retval;\n'
    )
    text = text.replace(post_anchor, post_new, 1)

    if 'ksu_handle_execveat' not in text or 'ksu_handle_post_execveat' not in text:
        raise SystemExit('fs/exec.c: BakaSU exec wiring verification failed')
    save(path, text.split('\n'))
    print('fs/exec.c: BakaSU ksu_handle_execveat/ksu_handle_post_execveat wired (CONFIG_KSU guard)')


def fix_input_bakasu(root):
    """SUSFS-Inline input wiring: flagless ksu_handle_input_handle_event call.
    BakaSU defines ksu_input_hook only under CONFIG_KSU_MANUAL_HOOK, so the
    KSUN-style runtime flag would be an undefined reference (and the inline
    hook checker rejects the flag name outright). The handler self-gates via
    the ksu_is_input_hook_enabled static key."""
    path = root + '/drivers/input/input.c'
    if not os.path.exists(path):
        print('drivers/input/input.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_input_hook' in text:
        old_decl = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            'extern bool ksu_input_hook __read_mostly;\n'
            'extern int ksu_handle_input_handle_event(unsigned int *type,\n'
            '\t\t\t\t\t unsigned int *code, int *value);\n'
            '#endif\n'
        )
        new_decl = (
            '#if defined(CONFIG_KSU)\n'
            'extern int ksu_handle_input_handle_event(unsigned int *type,\n'
            '\t\t\t\t\t unsigned int *code, int *value);\n'
            '#endif\n'
        )
        if old_decl not in text:
            raise SystemExit('drivers/input/input.c: KSUN decl block not found for rewrite')
        text = text.replace(old_decl, new_decl, 1)
        old_call = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            '\tif (unlikely(ksu_input_hook))\n'
            '\t\tksu_handle_input_handle_event(&type, &code, &value);\n'
            '#endif\n'
        )
        new_call = (
            '#if defined(CONFIG_KSU)\n'
            '\tksu_handle_input_handle_event(&type, &code, &value);\n'
            '#endif\n'
        )
        if old_call not in text:
            raise SystemExit('drivers/input/input.c: KSUN call block not found for rewrite')
        text = text.replace(old_call, new_call, 1)
        save(path, text.split('\n'))
        print('drivers/input/input.c: rewrote KSUN flag hook to flagless SUSFS-mode call')
        return
    if 'ksu_handle_input_handle_event(' in text:
        print('drivers/input/input.c: BakaSU input hook already present, skipping')
        return
    anchor = (
        'void input_event(struct input_dev *dev,\n'
        '\t\t unsigned int type, unsigned int code, int value)\n'
        '{\n'
        '\tunsigned long flags;\n'
    )
    if text.count(anchor) != 1:
        raise SystemExit(
            'drivers/input/input.c: input_event anchor missing or not unique (%d)'
            % text.count(anchor))
    decl = (
        '#if defined(CONFIG_KSU)\n'
        'extern int ksu_handle_input_handle_event(unsigned int *type,\n'
        '\t\t\t\t\t unsigned int *code, int *value);\n'
        '#endif\n'
        '\n'
    )
    call = (
        '\n'
        '#if defined(CONFIG_KSU)\n'
        '\tksu_handle_input_handle_event(&type, &code, &value);\n'
        '#endif\n'
    )
    text = text.replace(anchor, decl + anchor + call, 1)
    save(path, text.split('\n'))
    print('drivers/input/input.c: BakaSU ksu_handle_input_handle_event wired (flagless, CONFIG_KSU guard)')


def fix_read_write_bakasu(root):
    """SUSFS-Inline sys_read wiring per susfs4ksu kernel patch: gate on the
    ksu_is_init_rc_hook_enabled static key and pass NULL buf/count (the
    handler only uses fd). BakaSU has no ksu_init_rc_hook bool in this mode."""
    path = root + '/fs/read_write.c'
    if not os.path.exists(path):
        print('fs/read_write.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_init_rc_hook' in text:
        old_decl = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            'extern bool ksu_init_rc_hook __read_mostly;\n'
            'extern void ksu_handle_sys_read(unsigned int fd);\n'
            '#endif\n\n'
        )
        if old_decl not in text:
            raise SystemExit('fs/read_write.c: KSUN sys_read decl block not found')
        text = text.replace(old_decl, '', 1)
        old_call = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            '\tif (unlikely(ksu_init_rc_hook))\n'
            '\t\tksu_handle_sys_read(fd);\n'
            '#endif\n'
        )
        if old_call not in text:
            raise SystemExit('fs/read_write.c: KSUN sys_read call block not found')
        text = text.replace(old_call, '', 1)
        print('fs/read_write.c: removed KSUN flag sys_read wiring')
    if 'ksu_handle_sys_read(' in text:
        save(path, text.split('\n'))
        print('fs/read_write.c: ksu_handle_sys_read already present, skipping add')
        return
    anchor = (
        'SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n'
        '{\n'
    )
    if text.count(anchor) != 1:
        raise SystemExit('fs/read_write.c: read syscall anchor missing or not unique (%d)'
                         % text.count(anchor))
    decl = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '#include <linux/jump_label.h>\n'
        'extern struct static_key_true ksu_is_init_rc_hook_enabled;\n'
        'extern __attribute__((cold)) int ksu_handle_sys_read(unsigned int fd,\n'
        '\t\t\t\t\t char __user **buf_ptr, size_t *count_ptr);\n'
        '#endif\n'
        '\n'
    )
    call = (
        '\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n'
        '\t\tksu_handle_sys_read(fd, NULL, NULL);\n'
        '#endif\n'
    )
    text = text.replace(anchor, decl + anchor + call, 1)
    save(path, text.split('\n'))
    print('fs/read_write.c: BakaSU SUSFS sys_read wired (static key gate, 3-arg NULL buf/count)')


def fix_open_bakasu(root):
    """SUSFS-Inline faccessat wiring: resolve the path with getname_flags, let
    ksu_handle_faccessat (struct filename ** variant) see the same kernel
    buffer, then walk it via filename_lookup -- mirroring susfs4ksu's
    kernel patch. Replaces the KSUN user-pointer syscall-entry call, which
    would be a type-confused dereference under CONFIG_KSU_SUSFS."""
    path = root + '/fs/open.c'
    if not os.path.exists(path):
        print('fs/open.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_handle_faccessat(&dfd, &filename, &mode, NULL)' in text:
        old_decl = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            'extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,\n'
            '\t\t\t\tint *mode, int *flags);\n'
            '#endif\n\n'
        )
        if old_decl not in text:
            raise SystemExit('fs/open.c: KSUN faccessat decl block not found')
        text = text.replace(old_decl, '', 1)
        old_call = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            '\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n'
            '#endif\n'
        )
        if old_call not in text:
            raise SystemExit('fs/open.c: KSUN faccessat call block not found')
        text = text.replace(old_call, '', 1)
        print('fs/open.c: removed KSUN user-pointer faccessat wiring')
    if 'ksu_handle_faccessat(&dfd, &fname' in text:
        save(path, text.split('\n'))
        print('fs/open.c: SUSFS-mode faccessat already present, skipping add')
        return
    fn_anchor = 'long do_faccessat(int dfd, const char __user *filename, int mode)\n{\n'
    if text.count(fn_anchor) != 1:
        raise SystemExit('fs/open.c: do_faccessat anchor missing or not unique (%d)'
                         % text.count(fn_anchor))
    decl = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        'extern struct filename *getname_flags(const char __user *, int, int *);\n'
        'extern int ksu_handle_faccessat(int *dfd, struct filename **filename,\n'
        '\t\t\t\tint *mode, int *__unused_flags);\n'
        'extern int filename_lookup(int dfd, struct filename *name, unsigned flags,\n'
        '\t\t\t\tstruct path *path, struct path *root);\n'
        '#endif\n'
        '\n'
    )
    text = text.replace(fn_anchor, decl + fn_anchor, 1)
    retry_anchor = (
        '\told_cred = override_creds(override_cred);\n'
        'retry:\n'
        '\tres = user_path_at(dfd, filename, lookup_flags, &path);\n'
    )
    if text.count(retry_anchor) != 1:
        raise SystemExit('fs/open.c: do_faccessat retry anchor missing or not unique (%d)'
                         % text.count(retry_anchor))
    retry_new = (
        '\told_cred = override_creds(override_cred);\n'
        'retry:\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\t{\n'
        '\t\tstruct filename *fname = getname_flags(filename, lookup_flags, NULL);\n'
        '\n'
        '\t\tksu_handle_faccessat(&dfd, &fname, &mode, NULL);\n'
        '\t\tres = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n'
        '\t}\n'
        '#else\n'
        '\tres = user_path_at(dfd, filename, lookup_flags, &path);\n'
        '#endif\n'
    )
    text = text.replace(retry_anchor, retry_new, 1)
    save(path, text.split('\n'))
    print('fs/open.c: BakaSU SUSFS faccessat wired (getname_flags + filename_lookup)')


def fix_stat_bakasu(root):
    """SUSFS-Inline stat wiring. Removes the KSUN user-pointer ksu_handle_stat
    sites (delta applies them byte-exact, so they are present in CI) and hooks
    vfs_statx / vfs_statx_fd the way susfs4ksu's kernel patch does: the
    struct filename ** handler sees the same buffer that filename_lookup
    walks. Also adds the required ksu_handle_vfs_fstat site."""
    path = root + '/fs/stat.c'
    if not os.path.exists(path):
        print('fs/stat.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_handle_stat(&dfd, &fname' in text:
        print('fs/stat.c: SUSFS-mode stat wiring already present, skipping')
        return
    removed = 0
    old_ext = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
        'extern int ksu_handle_stat(int *dfd, const char __user **filename_user,\n'
        '\t\t\t   int *flags);\n'
        '#endif\n'
    )
    if old_ext in text:
        text = text.replace(old_ext, '', 1)
        removed += 1
    old_call = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
        '\tksu_handle_stat(&dfd, &filename, &flag);\n'
        '#endif\n'
    )
    n = text.count(old_call)
    if n:
        text = text.replace(old_call, '')
        removed += n
    old_dfd = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
        '\tint ksu_dfd = (int)dfd;\n'
        '\n'
        '\tksu_handle_stat(&ksu_dfd, &filename, &flag);\n'
        '\tdfd = ksu_dfd;\n'
        '#endif\n'
    )
    if old_dfd in text:
        text = text.replace(old_dfd, '', 1)
        removed += 1
    if removed:
        print('fs/stat.c: removed %d KSUN user-pointer ksu_handle_stat block(s)' % removed)
    # Decl must precede the FIRST use (vfs_statx_fd at ~line 176, which sits
    # above vfs_statx) or clang reports implicit-declaration/void-type errors.
    vfs_anchor = (
        'int vfs_statx_fd(unsigned int fd, struct kstat *stat,\n'
        '\t\t u32 request_mask, unsigned int query_flags)\n'
        '{\n'
    )
    if text.count(vfs_anchor) != 1:
        raise SystemExit('fs/stat.c: vfs_statx_fd anchor missing or not unique (%d)'
                         % text.count(vfs_anchor))
    decl = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '#include <linux/jump_label.h>\n'
        'extern struct filename *getname_flags(const char __user *, int, int *);\n'
        'extern int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);\n'
        'extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);\n'
        'extern struct static_key_true ksu_is_init_rc_hook_enabled;\n'
        'extern int filename_lookup(int dfd, struct filename *name, unsigned flags,\n'
        '\t\t\t   struct path *path, struct path *root);\n'
        '#endif\n'
        '\n'
    )
    text = text.replace(vfs_anchor, decl + vfs_anchor, 1)
    retry_anchor = (
        'retry:\n'
        '\terror = user_path_at(dfd, filename, lookup_flags, &path);\n'
    )
    if text.count(retry_anchor) != 1:
        raise SystemExit('fs/stat.c: vfs_statx retry anchor missing or not unique (%d)'
                         % text.count(retry_anchor))
    retry_new = (
        'retry:\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\t{\n'
        '\t\tstruct filename *fname = getname_flags(filename, lookup_flags, NULL);\n'
        '\n'
        '\t\tksu_handle_stat(&dfd, &fname, &flags);\n'
        '\t\terror = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n'
        '\t}\n'
        '#else\n'
        '\terror = user_path_at(dfd, filename, lookup_flags, &path);\n'
        '#endif\n'
    )
    text = text.replace(retry_anchor, retry_new, 1)
    fd_anchor = (
        '\t\terror = vfs_getattr(&f.file->f_path, stat,\n'
        '\t\t\t\t    request_mask, query_flags);\n'
        '\t\tfdput(f);\n'
    )
    if text.count(fd_anchor) != 1:
        raise SystemExit('fs/stat.c: vfs_statx_fd anchor missing or not unique (%d)'
                         % text.count(fd_anchor))
    fd_new = (
        '\t\terror = vfs_getattr(&f.file->f_path, stat,\n'
        '\t\t\t\t    request_mask, query_flags);\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\t\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n'
        '\t\t\tksu_handle_vfs_fstat(fd, &stat->size);\n'
        '#endif\n'
        '\t\tfdput(f);\n'
    )
    text = text.replace(fd_anchor, fd_new, 1)
    save(path, text.split('\n'))
    print('fs/stat.c: BakaSU SUSFS stat/vfs_fstat wired (vfs_statx + vfs_statx_fd)')


def fix_reboot_bakasu(root):
    """Relax the MANUAL_HOOK guards around ksu_handle_sys_reboot so the call
    site survives SUSFS Inline mode (MANUAL_HOOK=n). The KSU_SUSFS_LEGACY
    ksu_handle_susfs_sys_reboot block stays as-is: the build disables
    CONFIG_KSU_SUSFS_LEGACY_REBOOT_COMPAT, so it compiles out and does not
    need a symbol BakaSU does not export."""
    path = root + '/kernel/reboot.c'
    if not os.path.exists(path):
        print('kernel/reboot.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    subs = (
        (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            'extern int ksu_handle_sys_reboot(',
            '#if defined(CONFIG_KSU)\n'
            'extern int ksu_handle_sys_reboot(',
        ),
        (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            '\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n'
            '#endif',
            '#if defined(CONFIG_KSU)\n'
            '\tksu_handle_sys_reboot(magic1, magic2, cmd, &arg);\n'
            '#endif',
        ),
    )
    applied = 0
    for old, new in subs:
        if old in text:
            text = text.replace(old, new, 1)
            applied += 1
    if applied:
        save(path, text.split('\n'))
        print('kernel/reboot.c: relaxed %d ksu_handle_sys_reboot guard(s) to CONFIG_KSU' % applied)
    elif 'ksu_handle_sys_reboot(' in text:
        print('kernel/reboot.c: ksu_handle_sys_reboot guards already relaxed, skipping')
    else:
        raise SystemExit('kernel/reboot.c: ksu_handle_sys_reboot call site not found')


def fix_setresuid_bakasu(root):
    """Wire ksu_handle_setresuid into __sys_setresuid per BakaSU
    manual-integrate (4.18+ variant; 4.19 uses __sys_setresuid, not the
    SYSCALL_DEFINE3 path). The delta never carried this hook (production
    KSUN legacy did not need it), but inline_hook_check requires the symbol
    text in kernel/sys.c. Guarded by CONFIG_KSU so it is active in
    SUSFS-Inline mode; the handler self-gates internally."""
    path = root + '/kernel/sys.c'
    if not os.path.exists(path):
        print('kernel/sys.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_handle_setresuid(' in text:
        print('kernel/sys.c: ksu_handle_setresuid already present, skipping')
        return
    extern_anchor = (
        '/*\n'
        ' * This function implements a generic ability to update ruid, euid,\n'
        ' * and suid.  This allows you to implement the 4.4 compatible seteuid().\n'
        ' */\n'
        'long __sys_setresuid(uid_t ruid, uid_t euid, uid_t suid)\n'
    )
    if text.count(extern_anchor) != 1:
        raise SystemExit('kernel/sys.c: __sys_setresuid comment anchor missing or not unique (%d)'
                         % text.count(extern_anchor))
    extern_new = (
        '#if defined(CONFIG_KSU)\n'
        'extern int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid);\n'
        '#endif\n'
        '\n' + extern_anchor
    )
    text = text.replace(extern_anchor, extern_new, 1)
    call_anchor = (
        '\tkuid_t kruid, keuid, ksuid;\n'
        '\n'
        '\tkruid = make_kuid(ns, ruid);\n'
    )
    if text.count(call_anchor) != 1:
        raise SystemExit('kernel/sys.c: setresuid call anchor missing or not unique (%d)'
                         % text.count(call_anchor))
    call_new = (
        '\tkuid_t kruid, keuid, ksuid;\n'
        '\n'
        '#if defined(CONFIG_KSU)\n'
        '\t(void)ksu_handle_setresuid(ruid, euid, suid);\n'
        '#endif\n'
        '\n'
        '\tkruid = make_kuid(ns, ruid);\n'
    )
    text = text.replace(call_anchor, call_new, 1)
    save(path, text.split('\n'))
    print('kernel/sys.c: BakaSU ksu_handle_setresuid wired in __sys_setresuid (CONFIG_KSU guard)')


def expose_filename_lookup(root):
    """filename_lookup() is static in fs/namei.c; the SUSFS-mode stat/faccessat
    call sites in fs/stat.c and fs/open.c need it to walk the same struct
    filename the handler may have just rewritten. Drop 'static' and publish
    the declaration in include/linux/namei.h (built-in only, no export
    needed)."""
    path = root + '/fs/namei.c'
    if not os.path.exists(path):
        print('fs/namei.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    old = 'static int filename_lookup(int dfd, struct filename *name, unsigned flags,'
    new = 'int filename_lookup(int dfd, struct filename *name, unsigned flags,'
    if old in text:
        text = text.replace(old, new, 1)
        save(path, text.split('\n'))
        print('fs/namei.c: filename_lookup made non-static')
    elif new in text:
        print('fs/namei.c: filename_lookup already non-static, skipping')
    else:
        raise SystemExit('fs/namei.c: filename_lookup definition not found')
    hpath = root + '/include/linux/namei.h'
    if not os.path.exists(hpath):
        print('include/linux/namei.h: not present, skipping decl')
        return
    htext = '\n'.join(load(hpath))
    if 'extern int filename_lookup(' in htext:
        print('include/linux/namei.h: filename_lookup decl already present, skipping')
        return
    anchor = 'extern int user_path_at_empty(int, const char __user *, unsigned, struct path *, int *empty);\n'
    if htext.count(anchor) != 1:
        raise SystemExit('include/linux/namei.h: user_path_at_empty anchor missing or not unique (%d)'
                         % htext.count(anchor))
    add = (
        anchor +
        '\nstruct filename;\n\n'
        'extern int filename_lookup(int dfd, struct filename *name, unsigned flags,\n'
        '\t\t\t   struct path *path, struct path *root);\n'
    )
    htext = htext.replace(anchor, add, 1)
    save(hpath, htext.split('\n'))
    print('include/linux/namei.h: filename_lookup declaration added')


def relax_manual_guards(root):
    """SUSFS Inline mode (CONFIG_KSU_SUSFS) compiles with CONFIG_KSU_MANUAL_HOOK=n.
    Rewrite the manual-hook guards around delta/fixup call sites to CONFIG_KSU so
    the call sites stay active; the guard text still satisfies BakaSU's
    inline_hook_check/manual_hook_check greps."""
    subs = (
        ('defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)', 'defined(CONFIG_KSU)'),
        ('defined(CONFIG_KSU_MANUAL_HOOK) && defined(CONFIG_KSU)', 'defined(CONFIG_KSU)'),
        ('#ifdef CONFIG_KSU_MANUAL_HOOK', '#ifdef CONFIG_KSU'),
        ('#if defined(CONFIG_KSU_MANUAL_HOOK)', '#if defined(CONFIG_KSU)'),
    )
    for rel in GUARD_RELAX_FILES:
        path = root + '/' + rel
        if not os.path.exists(path):
            print(rel + ': not present, guard relax skipped')
            continue
        text = '\n'.join(load(path))
        orig = text
        for old, new in subs:
            text = text.replace(old, new)
        if text != orig:
            relaxed = orig.count('CONFIG_KSU_MANUAL_HOOK') - text.count('CONFIG_KSU_MANUAL_HOOK')
            save(path, text.split('\n'))
            print(rel + ': relaxed ' + str(relaxed) + ' CONFIG_KSU_MANUAL_HOOK guard(s) to CONFIG_KSU')
        else:
            print(rel + ': no manual-hook guards to relax')


NOVA_EXEC_DECLS = (
    '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
    '#include <linux/jump_label.h>\n'
    'extern struct static_key_true ksu_su_compat_enabled;\n'
    'extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,\n'
    '\t\t\t\tvoid *argv, void *envp, int *flags);\n'
    'extern int ksu_handle_post_execveat_sucompat(int *fd,\n'
    '\t\t\t\tstruct filename **filename_ptr, void *argv_user,\n'
    '\t\t\t\tvoid *envp_user, int *flags, int *retval);\n'
    '#endif'
)


def fix_exec_nova(root):
    """SukiSU-Nova (builtin-new) SUSFS-Inline exec wiring. Nova's SUSFS ABI
    (kernel/feature/sucompat.c comments) expects the kernel side to reference
    the ksu_su_compat_enabled static key in fs/exec.c and to call
    ksu_handle_execveat() before do_execveat_common plus
    ksu_handle_post_execveat_sucompat() on the way out (there is no plain
    ksu_handle_post_execveat on this branch). Anchors match fix_exec_bakasu
    (proven against the pristine OSS __do_execve_file)."""
    path = root + '/fs/exec.c'
    if not os.path.exists(path):
        print('fs/exec.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_handle_execveat(&fd' in text:
        print('fs/exec.c: Nova exec hooks already present, skipping')
        return
    lines = load(path)
    anchor_idx = find_startswith(lines, 'static int __do_execve_file(')
    if anchor_idx < 0:
        raise SystemExit('fs/exec.c: __do_execve_file not found')
    insert_before_anchor(lines, anchor_idx, NOVA_EXEC_DECLS)
    text = '\n'.join(lines)

    early_anchor = (
        '\tstruct files_struct *displaced;\n'
        '\tint retval;\n'
        '\n'
        '\tif (IS_ERR(filename))\n'
        '\t\treturn PTR_ERR(filename);\n'
    )
    if text.count(early_anchor) != 1:
        raise SystemExit(
            'fs/exec.c: __do_execve_file entry anchor missing or not unique (%d)'
            % text.count(early_anchor))
    early_new = (
        '\tstruct files_struct *displaced;\n'
        '\tint retval;\n'
        '\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\tif (static_branch_likely(&ksu_su_compat_enabled))\n'
        '\t\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n'
        '#endif\n'
        '\n'
        '\tif (IS_ERR(filename))\n'
        '\t\treturn PTR_ERR(filename);\n'
    )
    text = text.replace(early_anchor, early_new, 1)

    post_anchor = (
        'out_ret:\n'
        '\tif (filename)\n'
        '\t\tputname(filename);\n'
        '\treturn retval;\n'
    )
    if text.count(post_anchor) != 1:
        raise SystemExit(
            'fs/exec.c: out_ret anchor missing or not unique (%d)'
            % text.count(post_anchor))
    post_new = (
        'out_ret:\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\tif (static_branch_likely(&ksu_su_compat_enabled))\n'
        '\t\tksu_handle_post_execveat_sucompat(&fd, &filename, &argv, &envp,\n'
        '\t\t\t\t\t\t  &flags, &retval);\n'
        '#endif\n'
        '\tif (filename)\n'
        '\t\tputname(filename);\n'
        '\treturn retval;\n'
    )
    text = text.replace(post_anchor, post_new, 1)

    if 'ksu_handle_execveat' not in text or 'ksu_handle_post_execveat_sucompat' not in text:
        raise SystemExit('fs/exec.c: Nova exec wiring verification failed')
    save(path, text.split('\n'))
    print('fs/exec.c: Nova ksu_handle_execveat/ksu_handle_post_execveat_sucompat wired (su_compat static key gate)')


FINASU_EXEC_DECLS = (
    '#ifdef CONFIG_KSU\n'
    'extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,\n'
    '\t\t\t\tvoid *argv, void *envp, int *flags);\n'
    'extern int ksu_handle_execveat_sucompat(int *fd,\n'
    '\t\t\t\tstruct filename **filename_ptr, void *argv,\n'
    '\t\t\t\tvoid *envp, int *flags);\n'
    'extern int ksu_handle_post_execveat_sucompat(int *fd,\n'
    '\t\t\t\tstruct filename **filename_ptr, void *argv_user,\n'
    '\t\t\t\tvoid *envp_user, int *flags, int *retval);\n'
    'extern int ksu_setup_preinit_file(struct filename **filename_ptr,\n'
    '\t\t\t\tstruct user_arg_ptr *argv_user);\n'
    'extern int ksu_preinit_handle_post_execveat(int *fd,\n'
    '\t\t\t\tstruct filename **filename_ptr, void *argv_user,\n'
    '\t\t\t\tvoid *envp_user, int *flags, int *retval,\n'
    '\t\t\t\tint *preinit_fd);\n'
    '#endif'
)


def fix_exec_finasu(root):
    """FinaSU (master/v2.0.6) SUSFS-Inline exec wiring for fs/exec.c,
    satisfying kernel/tools/check_susfs_inline.sh: ksu_handle_execveat,
    ksu_handle_execveat_sucompat, ksu_handle_post_execveat_sucompat,
    ksu_setup_preinit_file and ksu_preinit_handle_post_execveat must all be
    called from fs/exec.c. The two execveat handlers alias the same FinaSU
    entry point, so do_execveat_common picks exactly one through argv.is_compat
    (mirroring the legacy flag block's if/else) instead of running it twice.
    The preinit pair brackets __do_execve_file: ksu_setup_preinit_file swaps
    the runner in before the exec; ksu_preinit_handle_post_execveat runs at
    out_ret before putname so the swapped and original filenames are each
    freed exactly once. The legacy ksu_execveat_hook block (undefined by
    FinaSU and rejected by the checker) is removed from the OSS base."""
    path = root + '/fs/exec.c'
    if not os.path.exists(path):
        print('fs/exec.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_setup_preinit_file' in text:
        print('fs/exec.c: FinaSU exec hooks already present, skipping')
        return

    if 'ksu_execveat_hook' in text:
        legacy_externs = (
            '#ifdef CONFIG_KSU\n'
            'extern bool ksu_execveat_hook __read_mostly;\n'
            'extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv,\n'
            '\t\t\tvoid *envp, int *flags);\n'
            'extern int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr,\n'
            '\t\t\t\t void *argv, void *envp, int *flags);\n'
            '#endif\n')
        legacy_call = (
            '#ifdef CONFIG_KSU\n'
            '\tif (unlikely(ksu_execveat_hook))\n'
            '\t\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n'
            '\telse\n'
            '\t\tksu_handle_execveat_sucompat(&fd, &filename, &argv, &envp, &flags);\n'
            '#endif\n')
        if text.count(legacy_externs) != 1 or text.count(legacy_call) != 1:
            raise SystemExit(
                'fs/exec.c: legacy ksu_execveat_hook block missing or not unique '
                '(externs %d, call %d)' % (text.count(legacy_externs),
                                           text.count(legacy_call)))
        text = text.replace(legacy_externs, '', 1)
        text = text.replace(legacy_call, '', 1)
        print('fs/exec.c: legacy ksu_execveat_hook block removed (FinaSU defines no such flag)')
    elif 'ksu_handle_execve_ksud' in text:
        raise SystemExit('fs/exec.c: unexpected KSUN manual exec blocks in the OSS base')

    lines = text.split('\n')
    anchor_idx = find_startswith(lines, 'static int __do_execve_file(')
    if anchor_idx < 0:
        raise SystemExit('fs/exec.c: __do_execve_file not found')
    insert_before_anchor(lines, anchor_idx, FINASU_EXEC_DECLS)
    text = '\n'.join(lines)

    common_old = (
        '{\n'
        '\treturn __do_execve_file(fd, filename, argv, envp, flags, NULL);\n'
        '}\n')
    common_new = (
        '{\n'
        '#ifdef CONFIG_KSU\n'
        '#ifdef CONFIG_COMPAT\n'
        '\tif (argv.is_compat)\n'
        '\t\tksu_handle_execveat_sucompat(&fd, &filename, &argv, &envp, &flags);\n'
        '\telse\n'
        '\t\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n'
        '#else\n'
        '\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n'
        '\tksu_handle_execveat_sucompat(&fd, &filename, &argv, &envp, &flags);\n'
        '#endif\n'
        '\tksu_setup_preinit_file(&filename, &argv);\n'
        '#endif\n'
        '\treturn __do_execve_file(fd, filename, argv, envp, flags, NULL);\n'
        '}\n')
    if text.count(common_old) != 1:
        raise SystemExit('fs/exec.c: do_execveat_common body anchor missing or not unique (%d)'
                         % text.count(common_old))
    text = text.replace(common_old, common_new, 1)

    post_anchor = (
        'out_ret:\n'
        '\tif (filename)\n'
        '\t\tputname(filename);\n'
        '\treturn retval;\n')
    if text.count(post_anchor) != 1:
        raise SystemExit('fs/exec.c: out_ret anchor missing or not unique (%d)'
                         % text.count(post_anchor))
    post_new = (
        'out_ret:\n'
        '#ifdef CONFIG_KSU\n'
        '\tksu_handle_post_execveat_sucompat(&fd, &filename, &argv, &envp,\n'
        '\t\t\t\t\t  &flags, &retval);\n'
        '\tksu_preinit_handle_post_execveat(&fd, &filename, &argv, &envp, &flags,\n'
        '\t\t\t\t\t  &retval, NULL);\n'
        '#endif\n'
        '\tif (filename)\n'
        '\t\tputname(filename);\n'
        '\treturn retval;\n')
    text = text.replace(post_anchor, post_new, 1)

    for name in ('ksu_handle_execveat(', 'ksu_handle_execveat_sucompat(',
                 'ksu_handle_post_execveat_sucompat(', 'ksu_setup_preinit_file(',
                 'ksu_preinit_handle_post_execveat('):
        if name not in text:
            raise SystemExit('fs/exec.c: FinaSU wiring verification failed, missing ' + name)
    save(path, text.split('\n'))
    print('fs/exec.c: FinaSU SUSFS-Inline call sites wired (execveat pair via is_compat, '
          'preinit handoff/rollback, post handlers at out_ret)')


def fix_open_nova(root):
    """SukiSU-Nova SUSFS-Inline faccessat wiring. Same struct filename **
    restructure as fix_open_bakasu, but Nova's SUSFS handler does not check
    sucompat internally, so the call site must test the ksu_su_compat_enabled
    static key (sucompat.c: 'the kernel side needs a real symbol named
    ksu_su_compat_enabled')."""
    path = root + '/fs/open.c'
    if not os.path.exists(path):
        print('fs/open.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_handle_faccessat(&dfd, &filename, &mode, NULL)' in text:
        old_decl = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            'extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user,\n'
            '\t\t\t\tint *mode, int *flags);\n'
            '#endif\n\n'
        )
        if old_decl not in text:
            raise SystemExit('fs/open.c: KSUN faccessat decl block not found')
        text = text.replace(old_decl, '', 1)
        old_call = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            '\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n'
            '#endif\n'
        )
        if old_call not in text:
            raise SystemExit('fs/open.c: KSUN faccessat call block not found')
        text = text.replace(old_call, '', 1)
        print('fs/open.c: removed KSUN user-pointer faccessat wiring')
    if 'ksu_handle_faccessat(&dfd, &fname' in text:
        save(path, text.split('\n'))
        print('fs/open.c: Nova SUSFS faccessat already present, skipping add')
        return
    fn_anchor = 'long do_faccessat(int dfd, const char __user *filename, int mode)\n{\n'
    if text.count(fn_anchor) != 1:
        raise SystemExit('fs/open.c: do_faccessat anchor missing or not unique (%d)'
                         % text.count(fn_anchor))
    decl = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '#include <linux/jump_label.h>\n'
        'extern struct static_key_true ksu_su_compat_enabled;\n'
        'extern struct filename *getname_flags(const char __user *, int, int *);\n'
        'extern int ksu_handle_faccessat(int *dfd, struct filename **filename,\n'
        '\t\t\t\tint *mode, int *__unused_flags);\n'
        'extern int filename_lookup(int dfd, struct filename *name, unsigned flags,\n'
        '\t\t\t\tstruct path *path, struct path *root);\n'
        '#endif\n'
        '\n'
    )
    text = text.replace(fn_anchor, decl + fn_anchor, 1)
    retry_anchor = (
        '\told_cred = override_creds(override_cred);\n'
        'retry:\n'
        '\tres = user_path_at(dfd, filename, lookup_flags, &path);\n'
    )
    if text.count(retry_anchor) != 1:
        raise SystemExit('fs/open.c: do_faccessat retry anchor missing or not unique (%d)'
                         % text.count(retry_anchor))
    retry_new = (
        '\told_cred = override_creds(override_cred);\n'
        'retry:\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\t{\n'
        '\t\tstruct filename *fname = getname_flags(filename, lookup_flags, NULL);\n'
        '\n'
        '\t\tif (static_branch_likely(&ksu_su_compat_enabled))\n'
        '\t\t\tksu_handle_faccessat(&dfd, &fname, &mode, NULL);\n'
        '\t\tres = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n'
        '\t}\n'
        '#else\n'
        '\tres = user_path_at(dfd, filename, lookup_flags, &path);\n'
        '#endif\n'
    )
    text = text.replace(retry_anchor, retry_new, 1)
    save(path, text.split('\n'))
    print('fs/open.c: Nova SUSFS faccessat wired (getname_flags + filename_lookup, su_compat gate)')


def fix_read_write_nova(root):
    """SukiSU-Nova SUSFS-Inline sys_read wiring: the delta ships the KSUN
    flag variant (ksu_init_rc_hook bool, MANUAL_HOOK guard); Nova's SUSFS ABI
    is the1-arg handler gated at the call site by the
    ksu_is_init_rc_hook_enabled static key (ksud_integration.c comment:
    'Referenced by the SUSFS fs/read_write.c ... inline hooks')."""
    path = root + '/fs/read_write.c'
    if not os.path.exists(path):
        print('fs/read_write.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_init_rc_hook' in text:
        old_decl = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            'extern bool ksu_init_rc_hook __read_mostly;\n'
            'extern void ksu_handle_sys_read(unsigned int fd);\n'
            '#endif\n\n'
        )
        if old_decl not in text:
            raise SystemExit('fs/read_write.c: KSUN sys_read decl block not found')
        text = text.replace(old_decl, '', 1)
        old_call = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            '\tif (unlikely(ksu_init_rc_hook))\n'
            '\t\tksu_handle_sys_read(fd);\n'
            '#endif\n'
        )
        if old_call not in text:
            raise SystemExit('fs/read_write.c: KSUN sys_read call block not found')
        text = text.replace(old_call, '', 1)
        print('fs/read_write.c: removed KSUN flag sys_read wiring')
    if 'ksu_handle_sys_read(' in text:
        save(path, text.split('\n'))
        print('fs/read_write.c: ksu_handle_sys_read already present, skipping add')
        return
    anchor = (
        'SYSCALL_DEFINE3(read, unsigned int, fd, char __user *, buf, size_t, count)\n'
        '{\n'
    )
    if text.count(anchor) != 1:
        raise SystemExit('fs/read_write.c: read syscall anchor missing or not unique (%d)'
                         % text.count(anchor))
    decl = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '#include <linux/jump_label.h>\n'
        'extern struct static_key_true ksu_is_init_rc_hook_enabled;\n'
        'extern void ksu_handle_sys_read(unsigned int fd);\n'
        '#endif\n'
        '\n'
    )
    call = (
        '\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n'
        '\t\tksu_handle_sys_read(fd);\n'
        '#endif\n'
    )
    text = text.replace(anchor, decl + anchor + call, 1)
    save(path, text.split('\n'))
    print('fs/read_write.c: Nova SUSFS sys_read wired (static key gate, 1-arg)')


def fix_stat_nova(root):
    """SukiSU-Nova SUSFS-Inline stat wiring: same restructure as
    fix_stat_bakasu, plus the ksu_su_compat_enabled call-site gate Nova's
    sucompat.c requires for fs/stat.c."""
    path = root + '/fs/stat.c'
    if not os.path.exists(path):
        print('fs/stat.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_handle_stat(&dfd, &fname' in text:
        print('fs/stat.c: Nova SUSFS stat wiring already present, skipping')
        return
    removed = 0
    old_ext = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
        'extern int ksu_handle_stat(int *dfd, const char __user **filename_user,\n'
        '\t\t\t   int *flags);\n'
        '#endif\n'
    )
    if old_ext in text:
        text = text.replace(old_ext, '', 1)
        removed += 1
    old_call = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
        '\tksu_handle_stat(&dfd, &filename, &flag);\n'
        '#endif\n'
    )
    n = text.count(old_call)
    if n:
        text = text.replace(old_call, '')
        removed += n
    old_dfd = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
        '\tint ksu_dfd = (int)dfd;\n'
        '\n'
        '\tksu_handle_stat(&ksu_dfd, &filename, &flag);\n'
        '\tdfd = ksu_dfd;\n'
        '#endif\n'
    )
    if old_dfd in text:
        text = text.replace(old_dfd, '', 1)
        removed += 1
    if removed:
        print('fs/stat.c: removed %d KSUN user-pointer ksu_handle_stat block(s)' % removed)
    vfs_anchor = (
        'int vfs_statx_fd(unsigned int fd, struct kstat *stat,\n'
        '\t\t u32 request_mask, unsigned int query_flags)\n'
        '{\n'
    )
    if text.count(vfs_anchor) != 1:
        raise SystemExit('fs/stat.c: vfs_statx_fd anchor missing or not unique (%d)'
                         % text.count(vfs_anchor))
    decl = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '#include <linux/jump_label.h>\n'
        'extern struct static_key_true ksu_su_compat_enabled;\n'
        'extern struct static_key_true ksu_is_init_rc_hook_enabled;\n'
        'extern struct filename *getname_flags(const char __user *, int, int *);\n'
        'extern int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);\n'
        'extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);\n'
        'extern int filename_lookup(int dfd, struct filename *name, unsigned flags,\n'
        '\t\t\t   struct path *path, struct path *root);\n'
        '#endif\n'
        '\n'
    )
    text = text.replace(vfs_anchor, decl + vfs_anchor, 1)
    retry_anchor = (
        'retry:\n'
        '\terror = user_path_at(dfd, filename, lookup_flags, &path);\n'
    )
    if text.count(retry_anchor) != 1:
        raise SystemExit('fs/stat.c: vfs_statx retry anchor missing or not unique (%d)'
                         % text.count(retry_anchor))
    retry_new = (
        'retry:\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\t{\n'
        '\t\tstruct filename *fname = getname_flags(filename, lookup_flags, NULL);\n'
        '\n'
        '\t\tif (static_branch_likely(&ksu_su_compat_enabled))\n'
        '\t\t\tksu_handle_stat(&dfd, &fname, &flags);\n'
        '\t\terror = filename_lookup(dfd, fname, lookup_flags, &path, NULL);\n'
        '\t}\n'
        '#else\n'
        '\terror = user_path_at(dfd, filename, lookup_flags, &path);\n'
        '#endif\n'
    )
    text = text.replace(retry_anchor, retry_new, 1)
    fd_anchor = (
        '\t\terror = vfs_getattr(&f.file->f_path, stat,\n'
        '\t\t\t\t    request_mask, query_flags);\n'
        '\t\tfdput(f);\n'
    )
    if text.count(fd_anchor) != 1:
        raise SystemExit('fs/stat.c: vfs_statx_fd anchor missing or not unique (%d)'
                         % text.count(fd_anchor))
    fd_new = (
        '\t\terror = vfs_getattr(&f.file->f_path, stat,\n'
        '\t\t\t\t    request_mask, query_flags);\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\t\tif (static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n'
        '\t\t\tksu_handle_vfs_fstat(fd, &stat->size);\n'
        '#endif\n'
        '\t\tfdput(f);\n'
    )
    text = text.replace(fd_anchor, fd_new, 1)
    save(path, text.split('\n'))
    print('fs/stat.c: Nova SUSFS stat/vfs_fstat wired (su_compat + init_rc static key gates)')


def fix_input_nova(root):
    """SukiSU-Nova SUSFS-Inline input wiring: replace the KSUN runtime-flag
    variant (ksu_input_hook bool, absent from Nova) with the ABI Nova
    documents for drivers/input/input.c: extern struct static_key_true
    ksu_is_input_hook_enabled, tested with static_branch_unlikely() at the
    call site."""
    path = root + '/drivers/input/input.c'
    if not os.path.exists(path):
        print('drivers/input/input.c: not present, skipping')
        return
    text = '\n'.join(load(path))
    if 'ksu_input_hook' in text:
        old_decl = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            'extern bool ksu_input_hook __read_mostly;\n'
            'extern int ksu_handle_input_handle_event(unsigned int *type,\n'
            '\t\t\t\t\t unsigned int *code, int *value);\n'
            '#endif\n'
        )
        new_decl = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
            '#include <linux/jump_label.h>\n'
            'extern struct static_key_true ksu_is_input_hook_enabled;\n'
            'extern int ksu_handle_input_handle_event(unsigned int *type,\n'
            '\t\t\t\t\t unsigned int *code, int *value);\n'
            '#endif\n'
        )
        if old_decl not in text:
            raise SystemExit('drivers/input/input.c: KSUN decl block not found for rewrite')
        text = text.replace(old_decl, new_decl, 1)
        old_call = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)\n'
            '\tif (unlikely(ksu_input_hook))\n'
            '\t\tksu_handle_input_handle_event(&type, &code, &value);\n'
            '#endif\n'
        )
        new_call = (
            '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
            '\tif (static_branch_unlikely(&ksu_is_input_hook_enabled))\n'
            '\t\tksu_handle_input_handle_event(&type, &code, &value);\n'
            '#endif\n'
        )
        if old_call not in text:
            raise SystemExit('drivers/input/input.c: KSUN call block not found for rewrite')
        text = text.replace(old_call, new_call, 1)
        save(path, text.split('\n'))
        print('drivers/input/input.c: rewrote KSUN flag hook to Nova static-key gated call')
        return
    if 'ksu_handle_input_handle_event(' in text:
        print('drivers/input/input.c: input hook already present, skipping')
        return
    anchor = (
        'void input_event(struct input_dev *dev,\n'
        '\t\t unsigned int type, unsigned int code, int value)\n'
        '{\n'
        '\tunsigned long flags;\n'
    )
    if text.count(anchor) != 1:
        raise SystemExit('drivers/input/input.c: input_event anchor missing or not unique (%d)'
                         % text.count(anchor))
    decl = (
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '#include <linux/jump_label.h>\n'
        'extern struct static_key_true ksu_is_input_hook_enabled;\n'
        'extern int ksu_handle_input_handle_event(unsigned int *type,\n'
        '\t\t\t\t\t unsigned int *code, int *value);\n'
        '#endif\n'
        '\n'
    )
    call = (
        '\n'
        '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_SUSFS)\n'
        '\tif (static_branch_unlikely(&ksu_is_input_hook_enabled))\n'
        '\t\tksu_handle_input_handle_event(&type, &code, &value);\n'
        '#endif\n'
    )
    text = text.replace(anchor, decl + anchor + call, 1)
    save(path, text.split('\n'))
    print('drivers/input/input.c: Nova ksu_handle_input_handle_event wired (static key gate)')


def main():
    args = sys.argv[1:]
    if not args or len(args) > 3:
        raise SystemExit('usage: apply-hook-fixups.py <oss-kernel-root> [kernel-delta.patch] [bakasu|nova|finasu|nova-compat]')
    root = args[0]
    delta_patch = None
    bakasu = False
    nova = False
    finasu = False
    nova_compat = False
    for a in args[1:]:
        if a == 'bakasu':
            bakasu = True
        elif a == 'nova':
            nova = True
        elif a == 'finasu':
            finasu = True
        elif a == 'nova-compat':
            nova_compat = True
        else:
            delta_patch = a
    if (bakasu + nova + finasu + nova_compat) > 1:
        raise SystemExit('bakasu, nova, finasu and nova-compat modes are mutually exclusive')
    if nova_compat:
        # SukiSU-Nova builtin installs the manager's [ksu_driver] fd from
        # ksu_handle_setresuid (hook/lsm_hook.c, CONFIG_KSU_SUSFS branch,
        # 3-arg ruid/euid/suid ABI, self-gated on cur_uid==0 + zygote SID).
        # The committed a05m tree has no setresuid call site and the default
        # (KSUN production) pass must not carry one, so the Nova flow runs
        # this second pass after the default one. fix_setresuid_bakasu's
        # 3-arg signature matches the builtin handler exactly.
        fix_setresuid_bakasu(root)
        print('nova-compat mode: ksu_handle_setresuid wired into __sys_setresuid (SukiSU-Nova manager fd install)')
        print('hook fixups complete')
        return
    if finasu:
        fix_exec_finasu(root)
        fix_open_bakasu(root)
        fix_read_write_nova(root)
        fix_stat_bakasu(root)
        fix_reboot_bakasu(root)
        fix_setresuid_bakasu(root)
        fix_input_nova(root)
        expose_filename_lookup(root)
    elif nova:
        fix_exec_nova(root)
        fix_open_nova(root)
        fix_read_write_nova(root)
        fix_stat_nova(root)
        fix_reboot_bakasu(root)
        fix_setresuid_bakasu(root)
        fix_input_nova(root)
        expose_filename_lookup(root)
    elif bakasu:
        fix_exec_bakasu(root)
        fix_open_bakasu(root)
        fix_read_write_bakasu(root)
        fix_stat_bakasu(root)
        fix_reboot_bakasu(root)
        fix_setresuid_bakasu(root)
        fix_input_bakasu(root)
        expose_filename_lookup(root)
    else:
        fix_exec(root)
        fix_open(root)
        fix_read_write(root)
        fix_input(root)
    fix_label_declarations(root, delta_patch)
    fix_inotify_header(root)
    fix_path_umount(root)
    if nova:
        relax_manual_guards(root)
        print('nova mode: KSUN flag/syscall-entry wiring replaced with SukiSU-Nova SUSFS-Inline call sites (static-key gated)')
    elif bakasu:
        relax_manual_guards(root)
        print('bakasu mode: KSUN flag/syscall-entry wiring replaced with SUSFS-Inline call sites')
    elif finasu:
        relax_manual_guards(root)
        print('finasu mode: KSUN flag/syscall-entry wiring replaced with FinaSU SUSFS-Inline call sites (is_compat execveat pair, preinit handoff)')
    print('hook fixups complete')

if __name__ == '__main__':
    main()
