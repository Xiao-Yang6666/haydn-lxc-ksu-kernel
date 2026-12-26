#!/usr/bin/env python3
"""Gate the rebuilt haydn kernel config against the stock LineageOS 23.2 config.

Usage: check-config.py <stock.config> <actual.config> [--mode main|kvm-exp]

Rules (fail = exit 1):
1. Forbidden symbols must stay off: NF_TABLES/NFT_*, new cgroup controllers,
   CFS_BANDWIDTH, IP_VS, MPLS, CRYPTO_USER, IP_SCTP, IP_DCCP,
   NETFILTER_NETLINK_ACCT, NF_CT_NETLINK_TIMEOUT, CAN, DEBUG_FS, IPVLAN,
   NET_L3_MASTER_DEV, and (main mode only) the KVM group.
2. Every symbol enabled (=y/=m) in stock must stay enabled, except the
   explicitly allowed KSU hook-mode toggles.
3. ABI-critical symbols must be unchanged.
4. Required features (namespaces, KSU/SUSFS, capabilities list) must be present.
5. Every effective difference vs stock is reported: [expected] for symbols we
   set on purpose, [auto-dep] for symbols selected by Kconfig dependencies,
   [FORBIDDEN] for rule 1 violations.
"""
import re
import sys
from pathlib import Path

# --- intentionally enabled/changed by our fragments -------------------------
EXPECTED_EXACT = {
    # KSU / SUSFS
    'CONFIG_KSU', 'CONFIG_KSU_SUSFS', 'CONFIG_KSU_MANUAL_HOOK',
    'CONFIG_KSU_TRACEPOINT_HOOK', 'CONFIG_KSU_SUSFS_SUS_PATH',
    'CONFIG_KSU_SUSFS_SUS_MOUNT', 'CONFIG_KSU_SUSFS_SUS_KSTAT',
    'CONFIG_KSU_SUSFS_SPOOF_UNAME', 'CONFIG_KSU_SUSFS_ENABLE_LOG',
    'CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS',
    'CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG',
    'CONFIG_KSU_SUSFS_OPEN_REDIRECT', 'CONFIG_KSU_SUSFS_SUS_MAP',
    # droidspaces fragment
    'CONFIG_SYSVIPC', 'CONFIG_SYSVIPC_SYSCTL', 'CONFIG_POSIX_MQUEUE',
    'CONFIG_POSIX_MQUEUE_SYSCTL', 'CONFIG_NAMESPACES', 'CONFIG_PID_NS',
    'CONFIG_UTS_NS', 'CONFIG_IPC_NS', 'CONFIG_USER_NS', 'CONFIG_NET_NS',
    'CONFIG_SECCOMP', 'CONFIG_SECCOMP_FILTER', 'CONFIG_TMPFS_XATTR',
    'CONFIG_TMPFS_POSIX_ACL', 'CONFIG_DEVTMPFS', 'CONFIG_DEVTMPFS_MOUNT',
    'CONFIG_NETFILTER_XT_MATCH_ADDRTYPE',
    # capabilities fragment
    'CONFIG_BTRFS_FS', 'CONFIG_XFS_FS', 'CONFIG_NFS_FS', 'CONFIG_NFS_V4',
    'CONFIG_NFS_V4_1', 'CONFIG_NFS_V4_2', 'CONFIG_NFSD', 'CONFIG_NFSD_V4',
    'CONFIG_CIFS', 'CONFIG_SQUASHFS', 'CONFIG_SQUASHFS_ZLIB',
    'CONFIG_SQUASHFS_XZ', 'CONFIG_SQUASHFS_ZSTD', 'CONFIG_SQUASHFS_LZ4',
    'CONFIG_SQUASHFS_LZO', 'CONFIG_ISO9660_FS', 'CONFIG_ISO9660_FS_JOLIET',
    'CONFIG_UDF_FS', 'CONFIG_FANOTIFY', 'CONFIG_CUSE', 'CONFIG_OVERLAY_FS_INDEX',
    'CONFIG_KSM',
    'CONFIG_IP6_NF_NAT', 'CONFIG_IP6_NF_TARGET_MASQUERADE', 'CONFIG_MACVLAN',
    'CONFIG_VXLAN', 'CONFIG_VLAN_8021Q', 'CONFIG_BRIDGE_VLAN_FILTERING',
    'CONFIG_NET_SCH_FQ_CODEL', 'CONFIG_NET_SCH_CAKE',
    'CONFIG_NET_SCH_FQ', 'CONFIG_TCP_CONG_ADVANCED', 'CONFIG_TCP_CONG_BBR',
    'CONFIG_NETFILTER_XT_MATCH_TCPMSS', 'CONFIG_IP_NF_TARGET_ECN',
    'CONFIG_IP_NF_TARGET_TTL', 'CONFIG_NF_CONNTRACK_SIP', 'CONFIG_NET_CLS_FLOWER',
    'CONFIG_VSOCKETS', 'CONFIG_USB_CONFIGFS_RNDIS', 'CONFIG_USB_CONFIGFS_ECM',
    'CONFIG_BUILD_SALT',
}
EXPECTED_PREFIXES = ('CONFIG_KSU_', 'CONFIG_KSU')

# KVM experimental variant extras
KVM_EXPECTED_EXACT = {
    'CONFIG_VIRTUALIZATION', 'CONFIG_KVM', 'CONFIG_VHOST', 'CONFIG_VHOST_NET',
    'CONFIG_MMU_NOTIFIER', 'CONFIG_PREEMPT_NOTIFIERS', 'CONFIG_KVM_ARM_HOST',
    'CONFIG_KVM_ARM_PMU', 'CONFIG_KVM_MMIO', 'CONFIG_KVM_VFIO',
    'CONFIG_KVM_GENERIC_DIRTYLOG_READ_PROTECT', 'CONFIG_IRQ_BYPASS_MANAGER',
    'CONFIG_HAVE_KVM', 'CONFIG_KVM_COMMON', 'CONFIG_HAVE_KVM_EVENTFD',
    'CONFIG_HAVE_KVM_IRQFD', 'CONFIG_HAVE_KVM_IRQ_ROUTING', 'CONFIG_KVM_ARM_VGIC',
    'CONFIG_VHOST_NET', 'CONFIG_VHOST_IOTLB', 'CONFIG_VHOST_MENU',
}
KVM_EXPECTED_PREFIXES = ('CONFIG_KVM_', 'CONFIG_HAVE_KVM_', 'CONFIG_VHOST_')

# --- forbidden (ABI breaking / not allowed) ---------------------------------
FORBIDDEN_PREFIXES = (
    'CONFIG_NF_TABLES', 'CONFIG_NFT_', 'CONFIG_NF_TABLES_',
    'CONFIG_NETFILTER_NETLINK_ACCT', 'CONFIG_NF_CT_NETLINK_TIMEOUT',
    'CONFIG_IP_VS', 'CONFIG_MPLS', 'CONFIG_CRYPTO_USER', 'CONFIG_IP_SCTP',
    'CONFIG_IP_DCCP', 'CONFIG_CAN', 'CONFIG_DEBUG_FS', 'CONFIG_IPVLAN',
    'CONFIG_NET_L3_MASTER_DEV', 'CONFIG_CFS_BANDWIDTH',
    'CONFIG_CGROUP_DEVICE', 'CONFIG_CGROUP_NET_CLASSID', 'CONFIG_CGROUP_PERF',
    'CONFIG_CGROUP_NET_PRIO', 'CONFIG_CGROUP_HUGETLB', 'CONFIG_CGROUP_PIDS',
    'CONFIG_CGROUP_RDMA', 'CONFIG_CGROUP_DEBUG', 'CONFIG_CGROUP_BPF',
    'CONFIG_CGROUP_FREEZER', 'CONFIG_CPUSETS', 'CONFIG_MEMCG', 'CONFIG_BLK_CGROUP',
)
KVM_GROUP_PREFIXES = (
    'CONFIG_KVM', 'CONFIG_VHOST', 'CONFIG_VIRTUALIZATION', 'CONFIG_MMU_NOTIFIER',
    'CONFIG_PREEMPT_NOTIFIERS', 'CONFIG_HAVE_KVM', 'CONFIG_IRQ_BYPASS_MANAGER',
)

REQUIRED_BASE = {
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
    # capabilities
    'CONFIG_BTRFS_FS': 'y', 'CONFIG_XFS_FS': 'y', 'CONFIG_NFS_FS': 'y',
    'CONFIG_NFS_V4': 'y', 'CONFIG_NFSD': 'y', 'CONFIG_NFSD_V4': 'y',
    'CONFIG_CIFS': 'y', 'CONFIG_SQUASHFS': 'y', 'CONFIG_SQUASHFS_ZSTD': 'y',
    'CONFIG_SQUASHFS_XZ': 'y', 'CONFIG_ISO9660_FS': 'y', 'CONFIG_UDF_FS': 'y',
    'CONFIG_FANOTIFY': 'y', 'CONFIG_CUSE': 'y', 'CONFIG_OVERLAY_FS_INDEX': 'y',
    'CONFIG_KSM': 'y', 'CONFIG_IP6_NF_NAT': 'y', 'CONFIG_IP6_NF_TARGET_MASQUERADE': 'y',
    'CONFIG_MACVLAN': 'y', 'CONFIG_VXLAN': 'y', 'CONFIG_VLAN_8021Q': 'y',
    'CONFIG_BRIDGE_VLAN_FILTERING': 'y',
    'CONFIG_NET_SCH_FQ_CODEL': 'y', 'CONFIG_NET_SCH_CAKE': 'y', 'CONFIG_NET_SCH_FQ': 'y',
    'CONFIG_TCP_CONG_BBR': 'y', 'CONFIG_NETFILTER_XT_MATCH_TCPMSS': 'y',
    'CONFIG_IP_NF_TARGET_ECN': 'y', 'CONFIG_IP_NF_TARGET_TTL': 'y',
    'CONFIG_NF_CONNTRACK_SIP': 'y', 'CONFIG_NET_CLS_FLOWER': 'y',
    'CONFIG_VSOCKETS': 'y', 'CONFIG_USB_CONFIGFS_RNDIS': 'y', 'CONFIG_USB_CONFIGFS_ECM': 'y',
    # explicitly kept off
    'CONFIG_CFS_BANDWIDTH': 'n', 'CONFIG_CGROUP_PIDS': 'n', 'CONFIG_CGROUP_DEVICE': 'n',
    'CONFIG_DEBUG_FS': 'n', 'CONFIG_IPVLAN': 'n',
    # removed for kABI (vendor CRC) reasons, see README CRC section:
    # BRIDGE_NETFILTER grows struct sk_buff; FRONTSWAP grows struct swap_info_struct
    # (reachable from struct address_space_operations); ZSWAP/CHECKPOINT_RESTORE
    # were measured neutral but dropped together per policy.
    'CONFIG_BRIDGE_NETFILTER': 'n', 'CONFIG_FRONTSWAP': 'n',
    'CONFIG_ZSWAP': 'n', 'CONFIG_CHECKPOINT_RESTORE': 'n',
}
REQUIRED_KVM = {
    'CONFIG_VIRTUALIZATION': 'y', 'CONFIG_KVM': 'y',
    'CONFIG_VHOST': 'y', 'CONFIG_VHOST_NET': 'y',
}

ABI_CRITICAL = [
    'CONFIG_CC_IS_CLANG', 'CONFIG_CLANG_VERSION', 'CONFIG_LD_IS_LLD',
    'CONFIG_LTO', 'CONFIG_LTO_CLANG', 'CONFIG_THINLTO', 'CONFIG_CFI_CLANG',
    'CONFIG_CFI_CLANG_SHADOW', 'CONFIG_SHADOW_CALL_STACK', 'CONFIG_MODVERSIONS',
    'CONFIG_MODULES', 'CONFIG_MODULE_SIG', 'CONFIG_LOCALVERSION',
    'CONFIG_LOCALVERSION_AUTO', 'CONFIG_PREEMPT', 'CONFIG_KALLSYMS',
    'CONFIG_KALLSYMS_ALL', 'CONFIG_SECURITY_SELINUX', 'CONFIG_THREAD_INFO_IN_TASK',
    'CONFIG_CC_WERROR', 'CONFIG_LOCALVERSION_AUTO',
]


def parse(path):
    result = {}
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        if m := re.fullmatch(r'(CONFIG_\w+)=(.*)', line):
            result[m[1]] = m[2]
        elif m := re.fullmatch(r'# (CONFIG_\w+) is not set', line):
            result[m[1]] = 'n'
    return result


def _match(key, exact, prefixes):
    if key in exact:
        return True
    for p in prefixes:
        if p.endswith('_'):
            if key.startswith(p):
                return True
        elif key == p or key.startswith(p + '_'):
            return True
    return False


def main():
    args = sys.argv[1:]
    mode = 'main'
    if '--mode' in args:
        i = args.index('--mode')
        mode = args[i + 1]
        del args[i:i + 2]
    stock = parse(args[0])
    actual = parse(args[1])
    errors = []

    forbidden_prefixes = list(FORBIDDEN_PREFIXES)
    expected_exact = set(EXPECTED_EXACT)
    expected_prefixes = list(EXPECTED_PREFIXES)
    required = dict(REQUIRED_BASE)
    if mode == 'kvm-exp':
        expected_exact |= KVM_EXPECTED_EXACT
        expected_prefixes += list(KVM_EXPECTED_PREFIXES)
        required.update(REQUIRED_KVM)
    else:
        forbidden_prefixes += list(KVM_GROUP_PREFIXES)

    changes = []
    for key in sorted(stock.keys() | actual.keys()):
        s = stock.get(key, 'n')
        a = actual.get(key, 'n')
        if s != a:
            changes.append((key, s, a))

    print(f'=== mode: {mode} | effective differences vs stock ===')
    for key, s, a in changes:
        if a != 'n' and _match(key, set(), forbidden_prefixes):
            tag = 'FORBIDDEN'
            errors.append(f'forbidden symbol enabled: {key}={a}')
        elif _match(key, expected_exact, expected_prefixes):
            tag = 'expected'
        else:
            tag = 'auto-dep'
        print(f'  [{tag}] {key}: {s} -> {a}')
        if s in ('y', 'm') and a == 'n' and not key.startswith('CONFIG_KSU_'):
            errors.append(f'stock-enabled symbol lost: {key}: {s} -> {a}')
    print(f'total differences: {len(changes)}')

    print('=== forbidden symbols newly enabled (stock-off -> on) ===')
    bad_forbidden = [k for k, v in actual.items()
                     if v != 'n' and stock.get(k, 'n') == 'n'
                     and _match(k, set(), forbidden_prefixes)]
    print('  ' + (', '.join(bad_forbidden) if bad_forbidden else '(none)'))

    print('=== required features ===')
    for key, want in required.items():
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
