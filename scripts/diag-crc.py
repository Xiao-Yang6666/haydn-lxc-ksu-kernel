#!/usr/bin/env python3
"""Diagnostic: recompute genksyms CRCs for selected kernel objects under
several CONFIG variants (by toggling include/generated/autoconf.h in place)
and compare them against the stock vendor-module __versions baseline.

Usage: diag-crc.py <kernel-src> <out-dir> <vendor-versions.txt> [variant ...]
"""
import os
import re
import subprocess
import sys

KERNEL = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
VENDOR = sys.argv[3]
WANT_VARIANTS = sys.argv[4:]

TARGETS = [
    "fs/file_table.o",
    "fs/file.o",
    "drivers/base/core.o",
    "net/core/skbuff.o",
    "kernel/sched/core.o",
    "kernel/fork.o",
    "mm/page_alloc.o",
    "mm/shmem.o",
    "lib/kobject_uevent.o",
    "crypto/api.o",
    "mm/slab_common.o",
    "kernel/module.o",
    "net/netlink/af_netlink.o",
]

AUTOCONF = os.path.join(OUT, "include/generated/autoconf.h")
AUTOCONF_OLD = os.path.join(OUT, "include/config/auto.conf")

CAPS = [
    "BTRFS_FS", "XFS_FS", "NFS_FS", "NFS_V4", "NFS_V4_1", "NFS_V4_2", "NFSD",
    "NFSD_V4", "CIFS", "SQUASHFS", "SQUASHFS_ZLIB", "SQUASHFS_XZ",
    "SQUASHFS_ZSTD", "SQUASHFS_LZ4", "SQUASHFS_LZO", "ISO9660_FS",
    "ISO9660_FS_JOLIET", "UDF_FS", "FANOTIFY", "CUSE", "OVERLAY_FS_INDEX",
    "FRONTSWAP", "ZSWAP", "CHECKPOINT_RESTORE", "KSM", "IP6_NF_NAT",
    "IP6_NF_TARGET_MASQUERADE", "MACVLAN", "VXLAN", "VLAN_8021Q",
    "BRIDGE_VLAN_FILTERING", "BRIDGE_NETFILTER", "NET_SCH_FQ_CODEL",
    "NET_SCH_CAKE", "NET_SCH_FQ", "TCP_CONG_ADVANCED", "TCP_CONG_BBR",
    "NETFILTER_XT_MATCH_TCPMSS", "IP_NF_TARGET_ECN", "IP_NF_TARGET_TTL",
    "NF_CONNTRACK_SIP", "NET_CLS_FLOWER", "VSOCKETS", "USB_CONFIGFS_RNDIS",
    "USB_CONFIGFS_ECM",
]
DROIDSPACES = [
    "SYSVIPC", "POSIX_MQUEUE", "PID_NS", "IPC_NS", "USER_NS", "TMPFS_XATTR",
    "TMPFS_POSIX_ACL", "DEVTMPFS", "NETFILTER_XT_MATCH_ADDRTYPE",
]

VARIANTS = {
    "ours": {},
    "minus_CHECKPOINT_RESTORE": {"off": ["CHECKPOINT_RESTORE"]},
    "minus_FANOTIFY": {"off": ["FANOTIFY"]},
    "minus_FRONTSWAP_ZSWAP": {"off": ["FRONTSWAP", "ZSWAP"]},
    "minus_BRIDGE_NETFILTER": {"off": ["BRIDGE_NETFILTER"]},
    "minus_VLAN_8021Q": {"off": ["VLAN_8021Q"]},
    "minus_SYSVIPC_POSIX_MQUEUE": {"off": ["SYSVIPC", "POSIX_MQUEUE"]},
    "minus_DEVTMPFS": {"off": ["DEVTMPFS"]},
    "minus_KSM_VSOCKETS": {"off": ["KSM", "VSOCKETS"]},
    "minus_all_caps": {"off": CAPS},
    "minus_caps_and_droidspaces": {"off": CAPS + DROIDSPACES},
}


def load_vendor(path):
    d = {}
    for line in open(path):
        line = line.strip()
        if not line:
            continue
        c, n = line.split()
        d[n] = int(c, 16)
    return d


def run(cmd, cwd=None, check=True):
    p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True)
    if check and p.returncode != 0:
        sys.stdout.write(p.stdout[-6000:])
        raise SystemExit(f"command failed ({p.returncode}): {' '.join(cmd)}")
    return p.stdout


def build_targets():
    for t in TARGETS:
        for p in (os.path.join(OUT, t), os.path.join(OUT, t + ".symversions")):
            if os.path.exists(p):
                os.unlink(p)
    env = dict(os.environ, TARGET_PRODUCT="haydn")
    run(["make", "-C", KERNEL, "O=" + OUT, "ARCH=arm64", "LLVM=1",
         "LLVM_IAS=1", "-j4"] + TARGETS, cwd=os.path.dirname(KERNEL))


def collect_crcs():
    res = {}
    for t in TARGETS:
        p = os.path.join(OUT, t + ".symversions")
        if not os.path.exists(p):
            continue
        for line in open(p):
            m = re.match(r"\s*(0x[0-9a-fA-F]+)\s+(\S+)", line)
            if m:
                res[m.group(2)] = int(m.group(1), 16)
    return res


def set_autoconf(off):
    txt = open(AUTOCONF).read()
    lines = txt.splitlines()
    out = []
    for l in lines:
        m = re.match(r"#define (CONFIG_[A-Z0-9_]+)(_MODULE)?\b", l)
        if m:
            name = m.group(1)[len("CONFIG_"):]
            if name in off:
                continue
        out.append(l)
    # make sure disabled symbols are not defined anywhere else
    with open(AUTOCONF, "w") as f:
        f.write("\n".join(out) + "\n")
    os.utime(AUTOCONF_OLD, None)


def main():
    vendor = load_vendor(VENDOR)
    orig = open(AUTOCONF).read()
    variants = [v for v in VARIANTS if not WANT_VARIANTS or v in WANT_VARIANTS]
    summary = []
    try:
        for name in variants:
            with open(AUTOCONF, "w") as f:
                f.write(orig)
            off = VARIANTS[name].get("off", [])
            if off:
                set_autoconf(set(off))
            build_targets()
            crcs = collect_crcs()
            present = [s for s in vendor if s in crcs]
            mism = sorted(s for s in present if crcs[s] != vendor[s])
            matched = len(present) - len(mism)
            print(f"### VARIANT {name}: built_symbols={len(crcs)} "
                  f"vendor_present={len(present)} match={matched} "
                  f"mismatch={len(mism)}")
            print("  mismatching:", " ".join(mism[:80]))
            summary.append((name, len(present), matched, len(mism)))
    finally:
        with open(AUTOCONF, "w") as f:
            f.write(orig)
        os.utime(AUTOCONF_OLD, None)
    print("\n### SUMMARY")
    for name, p, m, x in summary:
        print(f"{name}: present={p} match={m} mismatch={x}")


if __name__ == "__main__":
    main()
