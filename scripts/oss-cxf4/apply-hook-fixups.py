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
    if already(text, '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)'):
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
    if already(text, '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)'):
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
    if already(text, '#if defined(CONFIG_KSU) && defined(CONFIG_KSU_MANUAL_HOOK)'):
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


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit('usage: apply-hook-fixups.py <oss-kernel-root> [kernel-delta.patch]')
    root = sys.argv[1]
    delta_patch = sys.argv[2] if len(sys.argv) == 3 else None
    fix_exec(root)
    fix_open(root)
    fix_read_write(root)
    fix_input(root)
    fix_label_declarations(root, delta_patch)
    print('hook fixups complete')

if __name__ == '__main__':
    main()
