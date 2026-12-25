#!/usr/bin/env python3
"""Apply GKI kABI-preserving patches to the haydn 5.4 kernel source.

Base patches (from qq481096767/haydn-droidspaces-kernel, GKI < 6.12 slots 1-3):
  - include/linux/sched.h : SYSVIPC sysvsem/sysvshm -> ANDROID_KABI_USE(1..3)
  - include/linux/sched/user.h : POSIX_MQUEUE mq_bytes -> ANDROID_KABI_USE(1)

Extra patches (same technique, only take effect when the feature is enabled):
  - include/linux/sched/user.h : FANOTIFY fanotify_listeners -> ANDROID_KABI_USE(2)
  - include/linux/sched.h : PREEMPT_NOTIFIERS preempt_notifiers -> ANDROID_KABI_USE(4)
  - include/linux/netdevice.h : VLAN_8021Q vlan_info -> ANDROID_KABI_USE(1) of struct net_device

Under __GENKSYMS__ ANDROID_KABI_USE expands to the original u64 reserve, so the
CRC of every symbol whose prototype references these structs stays identical
to the stock LineageOS 23.2 kernel.
"""
import os
import re
import sys


def must_replace(content, old, new, label, path):
    if old not in content:
        print(f"ERROR: {label}: pattern not found in {path}")
        sys.exit(1)
    if content.count(old) != 1:
        print(f"ERROR: {label}: pattern matched {content.count(old)} times in {path}")
        sys.exit(1)
    return content.replace(old, new)


def apply_sched_h(path):
    with open(path) as f:
        content = f.read()

    # 1. Comment out original sysvsem/sysvshm inside CONFIG_SYSVIPC block
    content = re.sub(
        r"(#ifdef CONFIG_SYSVIPC\n)(\s*)struct sysv_sem\s+sysvsem;\n(\s*)struct sysv_shm\s+sysvshm;\n",
        r"\1\2// struct sysv_sem sysvsem;\n\3// struct sysv_shm sysvshm;\n",
        content,
    )
    # 2. Comment out original preempt_notifiers field
    content = must_replace(
        content,
        "#ifdef CONFIG_PREEMPT_NOTIFIERS\n"
        "\t/* List of struct preempt_notifier: */\n"
        "\tstruct hlist_head\t\tpreempt_notifiers;\n"
        "#endif\n",
        "/* preempt_notifiers moved to ANDROID_KABI_USE(4) */\n",
        "preempt_notifiers field",
        path,
    )

    old_block = ("\tANDROID_KABI_RESERVE(1);\n"
                 "\tANDROID_KABI_RESERVE(2);\n"
                 "\tANDROID_KABI_RESERVE(3);\n"
                 "\tANDROID_KABI_RESERVE(4);\n"
                 "\tANDROID_KABI_RESERVE(5);\n"
                 "\tANDROID_KABI_RESERVE(6);\n"
                 "\tANDROID_KABI_RESERVE(7);\n"
                 "\tANDROID_KABI_RESERVE(8);\n")
    new_block = ("\t#ifdef CONFIG_SYSVIPC\n"
                 "\t\tANDROID_KABI_USE(1, struct sysv_sem sysvsem);\n"
                 "\t\t_ANDROID_KABI_REPLACE(ANDROID_KABI_RESERVE(2); ANDROID_KABI_RESERVE(3), struct sysv_shm sysvshm);\n"
                 "\t#else\n"
                 "\t\tANDROID_KABI_RESERVE(1);\n"
                 "\t\tANDROID_KABI_RESERVE(2);\n"
                 "\t\tANDROID_KABI_RESERVE(3);\n"
                 "\t#endif\n"
                 "\t#ifdef CONFIG_PREEMPT_NOTIFIERS\n"
                 "\t\tANDROID_KABI_USE(4, struct hlist_head preempt_notifiers);\n"
                 "\t#else\n"
                 "\t\tANDROID_KABI_RESERVE(4);\n"
                 "\t#endif\n"
                 "\tANDROID_KABI_RESERVE(5);\n"
                 "\tANDROID_KABI_RESERVE(6);\n"
                 "\tANDROID_KABI_RESERVE(7);\n"
                 "\tANDROID_KABI_RESERVE(8);\n")
    content = must_replace(content, old_block, new_block, "task_struct RESERVE(1-8)", path)
    with open(path, "w") as f:
        f.write(content)
    print("patched", path)


def apply_user_h(path):
    with open(path) as f:
        content = f.read()

    content = re.sub(
        r"^(\s*)unsigned long mq_bytes;.*$",
        r"\1// unsigned long mq_bytes;  // covered by ANDROID_KABI_USE(1)",
        content,
        flags=re.MULTILINE,
    )
    content = must_replace(
        content,
        "#ifdef CONFIG_FANOTIFY\n\tatomic_t fanotify_listeners;\n#endif\n",
        "/* fanotify_listeners moved to ANDROID_KABI_USE(2) */\n",
        "fanotify_listeners field",
        path,
    )
    old_block = "\tANDROID_KABI_RESERVE(1);\n\tANDROID_KABI_RESERVE(2);\n"
    new_block = ("\t#if defined(CONFIG_POSIX_MQUEUE)\n"
                 "\t\tANDROID_KABI_USE(1, unsigned long mq_bytes);\n"
                 "\t#else\n"
                 "\t\tANDROID_KABI_RESERVE(1);\n"
                 "\t#endif\n"
                 "\t#if defined(CONFIG_FANOTIFY)\n"
                 "\t\tANDROID_KABI_USE(2, atomic_t fanotify_listeners);\n"
                 "\t#else\n"
                 "\t\tANDROID_KABI_RESERVE(2);\n"
                 "\t#endif\n")
    content = must_replace(content, old_block, new_block, "user_struct RESERVE(1/2)", path)
    with open(path, "w") as f:
        f.write(content)
    print("patched", path)


def apply_netdevice_h(path):
    with open(path) as f:
        content = f.read()

    content = must_replace(
        content,
        "#if IS_ENABLED(CONFIG_VLAN_8021Q)\n\tstruct vlan_info __rcu\t*vlan_info;\n#endif\n",
        "/* vlan_info moved to ANDROID_KABI_USE(1) of struct net_device */\n",
        "net_device vlan_info field",
        path,
    )
    old_tail = ("\tstruct bpf_xdp_entity\txdp_state[__MAX_XDP_MODE];\n"
                "\n"
                "\tANDROID_KABI_RESERVE(1);\n"
                "\tANDROID_KABI_RESERVE(2);\n"
                "\tANDROID_KABI_RESERVE(3);\n"
                "\tANDROID_KABI_RESERVE(4);\n"
                "\tANDROID_KABI_RESERVE(5);\n"
                "\tANDROID_KABI_RESERVE(6);\n"
                "\tANDROID_KABI_RESERVE(7);\n"
                "\tANDROID_KABI_RESERVE(8);\n"
                "\n};\n")
    new_tail = ("\tstruct bpf_xdp_entity\txdp_state[__MAX_XDP_MODE];\n"
                "\n"
                "\t#if IS_ENABLED(CONFIG_VLAN_8021Q)\n"
                "\t\tANDROID_KABI_USE(1, struct vlan_info __rcu *vlan_info);\n"
                "\t#else\n"
                "\t\tANDROID_KABI_RESERVE(1);\n"
                "\t#endif\n"
                "\tANDROID_KABI_RESERVE(2);\n"
                "\tANDROID_KABI_RESERVE(3);\n"
                "\tANDROID_KABI_RESERVE(4);\n"
                "\tANDROID_KABI_RESERVE(5);\n"
                "\tANDROID_KABI_RESERVE(6);\n"
                "\tANDROID_KABI_RESERVE(7);\n"
                "\tANDROID_KABI_RESERVE(8);\n"
                "\n};\n")
    content = must_replace(content, old_tail, new_tail, "net_device tail RESERVE(1-8)", path)
    with open(path, "w") as f:
        f.write(content)
    print("patched", path)


def fix_trace_include_path():
    fixed_dirs = []
    for root, dirs, files in os.walk("."):
        if "/.git" in root or root.startswith("./.git") or "/KernelSU" in root:
            continue
        for fn in files:
            if not fn.endswith(".h"):
                continue
            p = os.path.join(root, fn)
            try:
                with open(p, "r", errors="ignore") as f:
                    txt = f.read()
            except OSError:
                continue
            if "#define TRACE_INCLUDE_PATH ." in txt:
                mkfile = os.path.join(root, "Makefile")
                mk = ""
                if os.path.exists(mkfile):
                    with open(mkfile, "r", errors="ignore") as f:
                        mk = f.read()
                if "ccflags-y" not in mk:
                    with open(mkfile, "a") as f:
                        f.write("ccflags-y += -I$(src)\n")
                    fixed_dirs.append(root)
                break
    for d in fixed_dirs:
        print("patched", d + "/Makefile", "(added ccflags-y += -I$(src))")
    if not fixed_dirs:
        print("INFO: no additional TRACE_INCLUDE_PATH directories needed fixing")


def fix_btrfs_probe_user_write():
    """LineageOS's btrfs backport calls probe_user_write() but never defines it
    (stock config has BTRFS_FS off, so nobody noticed). Provide a local
    static helper so CONFIG_BTRFS_FS=y compiles."""
    helper = (
        "\nstatic inline int probe_user_write(void __user *dst, const void *src, size_t n)\n"
        "{\n"
        "\tif (!access_ok(dst, n))\n"
        "\t\treturn -EFAULT;\n"
        "\treturn copy_to_user(dst, src, n) ? -EFAULT : 0;\n"
        "}\n"
    )
    p = "fs/btrfs/extent_io.c"
    with open(p) as f:
        c = f.read()
    if "probe_user_write(void __user" not in c:
        old = '#include "backref.h"\n#include "disk-io.h"\n'
        new = old + "#include <linux/uaccess.h>\n" + helper
        c = must_replace(c, old, new, "extent_io.c includes", p)
        with open(p, "w") as f:
            f.write(c)
        print("patched", p, "(probe_user_write helper)")
    p = "fs/btrfs/ioctl.c"
    with open(p) as f:
        c = f.read()
    if "probe_user_write(void __user" not in c:
        old = '#include "block-group.h"\n'
        c = must_replace(c, old, old + helper, "ioctl.c includes", p)
        with open(p, "w") as f:
            f.write(c)
        print("patched", p, "(probe_user_write helper)")


def fix_fdinfo_fanotify():
    """The SUSFS patch changes show_fdinfo()'s callback to take a struct file*
    when SUS_MOUNT/SUS_KSTAT are on, but only updates inotify_fdinfo; the
    fanotify path was never compiled because stock has CONFIG_FANOTIFY=n."""
    p = "fs/notify/fdinfo.c"
    with open(p) as f:
        c = f.read()
    old = "static void fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n{\n"
    new = ("static void fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark,\n"
           "\t\t\t   struct file *file)\n{\n\t(void)file;\n")
    if "struct file *file)\n{\n\t(void)file;" in c:
        return
    if "show(m, mark, f);" not in c:
        print("INFO: fdinfo.c show_fdinfo still 2-arg, skip fanotify fix")
        return
    c = must_replace(c, old, new, "fanotify_fdinfo signature", p)
    with open(p, "w") as f:
        f.write(c)
    print("patched", p, "(fanotify_fdinfo 3-arg callback)")


if __name__ == "__main__":
    apply_sched_h("include/linux/sched.h")
    apply_user_h("include/linux/sched/user.h")
    apply_netdevice_h("include/linux/netdevice.h")
    fix_trace_include_path()
    fix_btrfs_probe_user_write()
    fix_fdinfo_fanotify()
    print("GKI kABI patches applied successfully")
