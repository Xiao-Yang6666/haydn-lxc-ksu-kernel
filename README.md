# haydn-lxc-ksu-kernel

Redmi K40 Pro (haydn) 内核：LineageOS 23.2 基线 + BakaSU (KernelSU 系) + SUSFS + Droidspaces 命名空间支持。

## 组成

| 组件 | 来源 |
|---|---|
| 内核源码 | LineageOS/android_kernel_xiaomi_sm8350 @ `7ede20c8692e0e0fc044754429e33cfd1d75c40d`（5.4.302-qgki，与 LOS 23.2 20261208 一致） |
| BakaSU | Baka-SU/BakaSU @ `516d3e87fbc986ccefdde2c2765f1700612441a9` |
| KSU + SUSFS + hooks 补丁 | `patches/los23-susfs.patch`（取自 czw63/haydn-sukisu 分支 los23-susfs-candidate） |
| GKI kABI 补丁 | `scripts/apply_gki_kabi.py`（取自 qq481096767/haydn-droidspaces-kernel：SYSVIPC/POSIX_MQUEUE 放进 ANDROID_KABI 槽位） |
| 命名空间配置 | `config/haydn-droidspaces.fragment`（PID_NS/IPC_NS/USER_NS/SYSVIPC/POSIX_MQUEUE/DEVTMPFS/TMPFS_XATTR/TMPFS_POSIX_ACL/NETFILTER_XT_MATCH_ADDRTYPE；CFS_BANDWIDTH、CGROUP_PIDS、CGROUP_DEVICE 保持关闭） |
| KSU 配置 | `config/ksu-susfs.config.append`（KSU_SUSFS inline hook 模式，SUSFS 子项全开、日志关闭） |
| 基线配置 | `config/stock-haydn-23.2-20261201.config`（从 LOS 23.2 boot 镜像 IKCONFIG 提取的 stock 配置） |
| 编译器 | clang-r563880c（android-16.0.0_r4，与 stock 23.2 boot 内嵌编译器 ID 一致） |

## 产物

GitHub Actions 产物 `out/`：`Image`（raw ARM64）、`Module.symvers`、`modules.builtin`、`config.txt`、`build.log`、`SHA256SUMS`。

把 Image 注入 LineageOS 23.2 的 boot.img（保留原 ramdisk 字节）：

```sh
python scripts/build_boot_v3.py boot.img out/Image boot_ksu.img
python scripts/verify-boot-v3.py boot.img out/Image boot_ksu.img
fastboot -S 65536 boot boot_ksu.img     # 先临时启动验证
fastboot flash boot_b boot_ksu.img      # 确认后写入当前活动槽位
```
