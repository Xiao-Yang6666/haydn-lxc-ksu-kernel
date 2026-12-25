#!/usr/bin/env python3
"""Gate the rebuilt haydn kernel config against the stock LineageOS 23.2 config.

Rules:
1. Every symbol that was enabled (=y or =m) in the stock config must stay enabled,
   except the explicitly allowed KSU hook-mode toggles.
2. Any effective difference must be in the intended change set
   (KSU/SUSFS, namespaces/IPC, DEVTMPFS, tmpfs xattr/acl, xt addrtype).
3. ABI-critical symbols must be unchanged and the intended features must be present.
"""
import re
import sys
from pathlib import Path

ALLOWED_PREFIXES = (
    'CONFIG_KSU',                 # CONFIG_KSU, CONFIG_KSU_SUSFS*, CONFIG_KSU_MANUAL_HOOK*
    'CONFIG_SYSVIPC',             # SYSVIPC + SYSVIPC_SYSCTL
    'CONFIG_POSIX_MQUEUE',        # POSIX_MQUEUE + POSIX_MQUEUE_SYSCTL
    'CONFIG_PID_NS',
    'CONFIG_IPC_NS',
    'CONFIG_USER_NS',
    'CONFIG_UTS_NS',
    'CONFIG_NET_NS',
    'CONFIG_NAMESPACES',
    'CONFIG_DEVTMPFS',
    'CONFIG_TMPFS_XATTR',
    'CONFIG_TMPFS_POSIX_ACL',
    'CONFIG_NETFILTER_XT_MATCH_ADDRTYPE',
    'CONFIG_BUILD_SALT',
)
ALLOWED_EXACT = {'CONFIG_BUILD_SALT'}

REQUIRED = {
    'CONFIG_KSU': 'y',
    'CONFIG_KSU_SUSFS': 'y',
    'CONFIG_KSU_MANUAL_HOOK': 'n',
    'CONFIG_KSU_TRACEPOINT_HOOK': 'n',
    'CONFIG_KSU_SUSFS_SUS_PATH': 'y',
    'CONFIG_KSU_SUSFS_SUS_MOUNT': 'y',
    'CONFIG_KSU_SUSFS_SUS_KSTAT': 'y',
    'CONFIG_KSU_SUSFS_SPOOF_UNAME': 'y',
    'CONFIG_KSU_SUSFS_ENABLE_LOG': 'n',
    'CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS': 'y',
    'CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG': 'y',
    'CONFIG_KSU_SUSFS_OPEN_REDIRECT': 'y',
    'CONFIG_KSU_SUSFS_SUS_MAP': 'y',
    'CONFIG_SYSVIPC': 'y',
    'CONFIG_POSIX_MQUEUE': 'y',
    'CONFIG_NAMESPACES': 'y',
    'CONFIG_PID_NS': 'y',
    'CONFIG_UTS_NS': 'y',
    'CONFIG_IPC_NS': 'y',
    'CONFIG_USER_NS': 'y',
    'CONFIG_NET_NS': 'y',
    'CONFIG_SECCOMP': 'y',
    'CONFIG_SECCOMP_FILTER': 'y',
    'CONFIG_DEVTMPFS': 'y',
    'CONFIG_DEVTMPFS_MOUNT': 'n',
    'CONFIG_TMPFS_XATTR': 'y',
    'CONFIG_TMPFS_POSIX_ACL': 'y',
    'CONFIG_NETFILTER_XT_MATCH_ADDRTYPE': 'y',
    'CONFIG_CFS_BANDWIDTH': 'n',
    'CONFIG_CGROUP_PIDS': 'n',
    'CONFIG_CGROUP_DEVICE': 'n',
}

ABI_CRITICAL = [
    'CONFIG_CC_IS_CLANG', 'CONFIG_CLANG_VERSION', 'CONFIG_LD_IS_LLD',
    'CONFIG_LTO', 'CONFIG_LTO_CLANG', 'CONFIG_THINLTO', 'CONFIG_CFI_CLANG',
    'CONFIG_CFI_CLANG_SHADOW', 'CONFIG_SHADOW_CALL_STACK', 'CONFIG_MODVERSIONS',
    'CONFIG_MODULES', 'CONFIG_MODULE_SIG', 'CONFIG_LOCALVERSION',
    'CONFIG_LOCALVERSION_AUTO', 'CONFIG_PREEMPT', 'CONFIG_KALLSYMS',
    'CONFIG_KALLSYMS_ALL', 'CONFIG_SECURITY_SELINUX', 'CONFIG_THREAD_INFO_IN_TASK',
    'CONFIG_CC_WERROR',
]


def parse(path):
    result = {}
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        if m := re.fullmatch(r'(CONFIG_\w+)=(.*)', line):
            result[m[1]] = m[2]
        elif m := re.fullmatch(r'# (CONFIG_\w+) is not set', line):
            result[m[1]] = 'n'
    return result


def allowed(key):
    return key in ALLOWED_EXACT or any(key == p or key.startswith(p + '_') for p in ALLOWED_PREFIXES)


def main():
    stock = parse(sys.argv[1])
    actual = parse(sys.argv[2])
    errors = []

    changes = []
    for key in sorted(stock.keys() | actual.keys()):
        s = stock.get(key, 'n')
        a = actual.get(key, 'n')
        if s != a:
            changes.append((key, s, a))

    print('=== effective differences vs stock ===')
    for key, s, a in changes:
        tag = 'allowed' if allowed(key) else 'UNEXPECTED'
        print(f'  [{tag}] {key}: {s} -> {a}')
        if not allowed(key):
            errors.append(f'unexpected config change: {key}: {s} -> {a}')
        if s in ('y', 'm') and a == 'n' and not key.startswith('CONFIG_KSU_'):
            errors.append(f'stock-enabled symbol lost: {key}: {s} -> {a}')
    print(f'total differences: {len(changes)}')

    print('=== required features ===')
    for key, want in REQUIRED.items():
        got = actual.get(key, 'n')
        ok = got == want
        print(f'  {"OK " if ok else "BAD"} {key}={got} (want {want})')
        if not ok:
            errors.append(f'required {key}={want}, got {got}')

    print('=== ABI-critical symbols ===')
    for key in ABI_CRITICAL:
        s = stock.get(key, 'n')
        a = actual.get(key, 'n')
        ok = s == a
        print(f'  {"OK " if ok else "BAD"} {key}: stock={s} rebuilt={a}')
        if not ok:
            errors.append(f'ABI-critical changed: {key}: {s} -> {a}')

    if errors:
        print('=== FAILED ===')
        for e in errors:
            print('ERROR:', e)
        raise SystemExit(1)
    print('CONFIG GATE PASSED')


if __name__ == '__main__':
    main()
