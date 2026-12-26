#!/usr/bin/env python3
"""Diagnostic: recompute genksyms CRCs for selected kernel objects under
several CONFIG variants (by toggling include/generated/autoconf.h in place)
and compare them against the stock vendor-module __versions baseline.

Round 2: broad target list covering the objects that export the 321 vendor
symbols that mismatched in the full main build; variants isolate the
remaining culprits (BRIDGE_NETFILTER / FRONTSWAP / ZSWAP / CHECKPOINT_RESTORE).

Usage: diag-crc.py <kernel-src> <out-dir> <vendor-versions.txt> [variant ...]
"""
import os
import re
import subprocess
import sys
import time

KERNEL = os.path.abspath(sys.argv[1])
OUT = os.path.abspath(sys.argv[2])
VENDOR = sys.argv[3]
WANT_VARIANTS = sys.argv[4:]

TARGETS = [
    # core net / netlink / wireless (vendor wlan/cnss/rmnet consumers)
    "net/core/dev.o", "net/core/skbuff.o", "net/core/gro_cells.o",
    "net/core/rtnetlink.o", "net/ethernet/eth.o", "net/sched/sch_generic.o",
    "net/netlink/af_netlink.o", "net/netlink/genetlink.o", "lib/nlattr.o",
    "net/wireless/nl80211.o", "net/wireless/scan.o", "net/wireless/core.o",
    "net/wireless/sme.o", "net/wireless/mlme.o", "net/wireless/util.o",
    "net/ipv6/exthdrs_core.o",
    # cnss2 (module), cnss_utils, cnss_genl, icnss2 (module)
    "drivers/net/wireless/cnss2/main.o", "drivers/net/wireless/cnss2/pci.o",
    "drivers/net/wireless/cnss_utils/cnss_utils.o",
    "drivers/net/wireless/cnss_genl/cnss_nl.o",
    "drivers/soc/qcom/icnss2/main.o", "drivers/soc/qcom/icnss2/qmi.o",
    # base / driver core / power / firmware / pci / mhi
    "drivers/base/core.o", "drivers/base/dd.o", "drivers/base/power/wakeup.o",
    "drivers/base/power/domain.o", "drivers/base/firmware_loader/main.o",
    "drivers/pci/pci-driver.o", "drivers/bus/mhi/core/mhi_main.o",
    # drm / regulator / thermal / cpufreq / soc / ipa / sound
    "drivers/gpu/drm/drm_gem.o", "drivers/regulator/core.o",
    "drivers/regulator/devres.o", "drivers/thermal/thermal_core.o",
    "drivers/cpufreq/cpufreq.o", "drivers/soc/qcom/qmi_interface.o",
    "drivers/soc/qcom/msm_subsystem_restart.o",
    "drivers/platform/msm/ipa_fmwk/ipa_fmwk.o", "sound/soc/soc-jack.o",
    # rmnet_core (module, techpack/datarmnet/core)
    "techpack/datarmnet/core/rmnet_descriptor.o",
    "techpack/datarmnet/core/rmnet_config.o",
    "techpack/datarmnet/core/rmnet_handlers.o",
    "techpack/datarmnet/core/rmnet_map_command.o",
    # crypto / kernel / mm / fs / lib
    "crypto/api.o", "crypto/aead.o", "crypto/shash.o", "crypto/skcipher.o",
    "kernel/sched/core.o", "kernel/fork.o", "kernel/freezer.o",
    "kernel/events/core.o", "kernel/trace/bpf_trace.o",
    "mm/memory.o", "mm/page_alloc.o", "mm/slab.o", "mm/slub.o", "mm/slob.o",
    "mm/shmem.o", "mm/swap.o", "mm/truncate.o", "mm/mmap.o",
    "mm/slab_common.o", "mm/nommu.o", "arch/arm64/mm/init.o",
    "lib/kobject_uevent.o", "fs/file_table.o", "fs/file.o", "kernel/module.o",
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
    # round 1 conclusions on the 16-object sample:
    #   ours 96 mismatch; minus_BRIDGE_NETFILTER -> 10; minus_FRONTSWAP_ZSWAP -> 90;
    #   minus_all_caps / minus_caps_and_droidspaces -> 0 (KABI patches neutral)
    # round 2: isolate remaining culprits and verify the proposed fix set on a broad target list
    "fix_core": {"off": ["BRIDGE_NETFILTER", "FRONTSWAP", "ZSWAP", "CHECKPOINT_RESTORE"]},
    "fix_core_minus_FANOTIFY": {"off": ["BRIDGE_NETFILTER", "FRONTSWAP", "ZSWAP", "CHECKPOINT_RESTORE", "FANOTIFY"]},
    "fix_no_CS": {"off": ["BRIDGE_NETFILTER", "FRONTSWAP", "ZSWAP"]},
    "fix_no_FRONTSWAP": {"off": ["BRIDGE_NETFILTER", "ZSWAP", "CHECKPOINT_RESTORE"]},
    "fix_no_ZSWAP": {"off": ["BRIDGE_NETFILTER", "FRONTSWAP", "CHECKPOINT_RESTORE"]},
    "fix_no_BN": {"off": ["FRONTSWAP", "ZSWAP", "CHECKPOINT_RESTORE"]},
    "fix_core_minus_more": {"off": ["BRIDGE_NETFILTER", "FRONTSWAP", "ZSWAP", "CHECKPOINT_RESTORE",
                                    "FANOTIFY", "CUSE", "KSM", "VSOCKETS", "VLAN_8021Q",
                                    "BRIDGE_VLAN_FILTERING", "NET_CLS_FLOWER", "NET_SCH_FQ_CODEL",
                                    "NET_SCH_CAKE", "NET_SCH_FQ", "TCP_CONG_ADVANCED", "TCP_CONG_BBR",
                                    "MACVLAN", "VXLAN", "IP6_NF_NAT", "IP6_NF_TARGET_MASQUERADE",
                                    "NF_CONNTRACK_SIP", "OVERLAY_FS_INDEX"]},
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


def build_targets(verbose=False):
    targets = list(TARGETS)
    env = dict(os.environ, TARGET_PRODUCT="haydn")
    while True:
        for t in targets:
            for p in (os.path.join(OUT, t), os.path.join(OUT, t + ".symversions")):
                if os.path.exists(p):
                    os.unlink(p)
        t0 = time.time()
        cmd = ["make", "-C", KERNEL, "O=" + OUT, "ARCH=arm64", "LLVM=1",
               "LLVM_IAS=1", "-j4"] + targets
        p = subprocess.run(cmd, cwd=os.path.dirname(KERNEL), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
        dt = time.time() - t0
        if p.returncode != 0:
            bad = re.findall(r"No rule to make target '([^']+)'", p.stdout)
            drop = [b for b in bad if b in targets]
            if drop:
                sys.stdout.write(f"  dropping unknown targets: {drop}\n")
                targets = [t for t in targets if t not in drop]
                TARGETS[:] = [t for t in TARGETS if t not in drop]
                continue
            sys.stdout.write(p.stdout[-6000:])
            raise SystemExit(f"command failed ({p.returncode}): make targets")
        break
    missing = [t for t in targets if not os.path.exists(os.path.join(OUT, t))]
    sys.stdout.write(f"  make took {dt:.1f}s; targets={len(targets)} missing .o: {missing}\n")
    if verbose or missing:
        lines = [l for l in p.stdout.splitlines() if l.strip()]
        key = [l for l in lines
               if re.search(r"\b(CC|LD|AR|SYMVER|HOSTCC|HOSTLD|genksyms)\b|Nothing to be done|No rule|rror|Stop\.", l)]
        sys.stdout.write(f"  make output lines={len(lines)} key lines:\n")
        for l in key[:60]:
            sys.stdout.write("    | " + l[:220] + "\n")
        sys.stdout.write("  autoconf.h FANOTIFY/BRIDGE/FRONTSWAP/CHECKPOINT lines: " +
                         " / ".join(l for l in open(AUTOCONF).read().splitlines()
                                    if any(k in l for k in ("FANOTIFY", "BRIDGE_NETFILTER", "FRONTSWAP", "CHECKPOINT_RESTORE"))) + "\n")
    sys.stdout.flush()


def collect_crcs():
    res = {}
    files = 0
    for t in TARGETS:
        p = os.path.join(OUT, t + ".symversions")
        if not os.path.exists(p):
            continue
        files += 1
        for line in open(p):
            m = re.match(r"\s*__crc_(\w+)\s*=\s*(0x[0-9a-fA-F]+)\s*;", line)
            if m:
                res[m.group(1)] = int(m.group(2), 16)
    return res, files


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
    with open(AUTOCONF, "w") as f:
        f.write("\n".join(out) + "\n")
    os.utime(AUTOCONF_OLD, None)


def main():
    vendor = load_vendor(VENDOR)
    orig = open(AUTOCONF).read()
    variants = [v for v in VARIANTS if not WANT_VARIANTS or v in WANT_VARIANTS]
    summary = []
    try:
        for i, name in enumerate(variants):
            sys.stdout.write(f"### VARIANT {name}\n")
            sys.stdout.flush()
            with open(AUTOCONF, "w") as f:
                f.write(orig)
            off = VARIANTS[name].get("off", [])
            if off:
                set_autoconf(set(off))
            build_targets(verbose=(i == 0))
            crcs, files = collect_crcs()
            present = [s for s in vendor if s in crcs]
            mism = sorted(s for s in present if crcs[s] != vendor[s])
            matched = len(present) - len(mism)
            sys.stdout.write(f"  RESULT {name}: symversion_files={files} "
                             f"built_symbols={len(crcs)} "
                             f"vendor_present={len(present)} match={matched} "
                             f"mismatch={len(mism)}\n")
            sys.stdout.write("  mismatching: " + " ".join(mism[:200]) + "\n")
            sys.stdout.flush()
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
