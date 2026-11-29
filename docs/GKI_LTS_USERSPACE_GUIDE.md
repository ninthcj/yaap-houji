# YAAP (`houji`) 用户态与 SELinux 跨代 GKI LTS 适配手册

> **核心定位**：记录 Android 用户态（SEPolicy、`ueventd`、`init` 模块加载器、AVB 校验链）在升级新代际 GKI LTS 内核时必查的耦合点，与内核仓 `SM8650-houji/docs/GKI_LTS_MIGRATION_GUIDE.md` 配套使用。  
> **基本原则**：1) 永远以当前已跑通的 `6.18` 兼容态（`yaap-17` 补丁栈）为 `N-1` 基线向下一代演进，严禁退回出厂 `6.1` 基线重算；2) **每次大版本升级，除物理硬件/零售固件真实不支持外，所有新代旗舰与新版 Android/GKI 能开启的特性必须全链路打通并在 `verify-release.py` 落锁防回退**（特别严查闭源 `vendor/bin/init.*.post_boot*.sh` 对新内核特性的旧式覆写）。

---

## 一、每次升级新 GKI LTS 必查的 6 道用户态契约

### 1. 主线 SELinux 新增 Hook 与 `classmap.h` 权限词对账
新内核编译进机前，先在内核 `common` 仓跑：
```bash
git diff <prev_lts>..<new_lts> -- security/selinux/hooks.c security/selinux/include/classmap.h
```
- **历史实证 1（Linux `6.13+` `netlink_xperm`）**：
  - 主线对 `netlink_route_socket`、`netlink_xfrm_socket`、`netlink_tcpdiag_socket` 启用细粒度 `nlmsg` 扩展权限检查，且 Android 系统策略在 `>= 6.13` 上收紧了 `netdomain` 默认放行。
  - **本仓解法**（`patches/device_xiaomi_sm8650-common/0010`）：为 `hal_tetheroffload`（`ipacm`）、`vendor_nicmd`、`vendor_shsusrd`、`vendor_cnd`、`vendor_ims_service` 等守护进程显式授予所需 `nlmsg` 与 `allowxperm` 范围，**严禁用 `dontauditx` 掩耳盗铃**。
- **历史实证 2（Linux `6.15+` `system:firmware_load`）**：
  - 主线 `selinux_kernel_read_file(READING_FIRMWARE)` 对内核驱动通过 `request_firmware()` 直接读取固件文件新增 `system:firmware_load` 权限检查。
  - 小米 SM8650 的相机 ICP（`CAMERA_ICP.mbn`）、EVA（`evass.mbn`）、GPU zap shader、触控与音频功放固件分布在 `/vendor/firmware_mnt`、`/vendor/firmware` 与 **`/odm/firmware`**。若 `/odm/firmware` 仍沿用默认 `vendor_file` 标签或缺少 `firmware_load` 授权，在 `Enforcing` 下会被内核直接拒绝（`-EACCES`）。
  - **本仓解法**（`patches/device_xiaomi_sm8650-common/0010` + `verify-release.py` `kernel_firmware_load_and_odm_firmware_sepolicy` 门禁）：
    1. `file_contexts` 将 `/(odm|vendor/odm)/firmware(/.*)?` 标为 `vendor_firmware_file`；
    2. `ueventd.qcom.rc` 的 `firmware_directories` 纳入 `/vendor/firmware/` 与 `/odm/firmware/`；
    3. `kernel.te` 授予 `allow kernel { bt_firmware_file firmware_file vendor_configs_file vendor_firmware_file }:system firmware_load;`。

### 2. 第一阶段模块顺序加载与 `blocklist` 解析器铁律
- **串行 Stage-1 加载**：`BoardConfigCommon.mk`（`0009`）必须保持 `androidboot.load_modules_parallel=false` 与 `fw_devlink.strict=0`（配合 `console=ramoops panic=5`），确保高通 `crm.ko`、时钟、电源与总线模块按拓扑序确定性初始化。
- **`libmodprobe` 注释陷阱**：Android `libmodprobe` 解析 `modules.blocklist` 与 `system_dlkm.modules.blocklist` 时，**连 `#` 开头的注释行内都严禁出现 `blocklist` 子串**（`verify-release.py` 已内置静态拦截）。

### 3. Bionic 系统调用演进与闭源守护进程 Seccomp 沙箱
- Android 大版本升级 Bionic libc 时常将旧包装函数切到新 syscall（例如 `lseek` 触发旧版高通 `atfwd@2.0.policy` `SIGSYS` 无限崩溃，已在 `sm8650-common/0007` 修复）。
- **预检动作**：升级 Android 大版本或内核 UAPI 后，开机检查 `logcat -b crash` 是否存在 `seccomp` `SIGSYS` 信号，按最小权限在 `device/xiaomi/sm8650-common/configs/seccomp/` 覆写对应策略。

### 4. 解耦 BYOF 分区与 AVB 签名链一致性
- 本仓 OTA 仅交付 14 个纯 OS 分区，不捆绑任何基带/固件分区。
- `vbmeta.img` 对 `boot`、`dtbo`、`recovery`、`vbmeta_system`、`vendor_boot` 采用**链式公钥委托**（`--chain_partition`），而对 `init_boot`、`odm`、`vendor`、`vendor_dlkm` 采用**内嵌哈希描述符**（`--include_descriptors_from_image`）。
- 因此：任何时候修改 `sepolicy/vendor`、`file_contexts` 或 `ueventd.rc` 重编 `odm.img` / `vendor.img` 后，**必须同步重生成 `target-files` / OTA，并在配套内核仓 `SM8650-houji` 基于新 `target-files` 重新组装 `vbmeta.img`**，保证两边哈希描述符字节级对齐。

### 5. Android 17+ `Rust Binder` (`binder.impl=rust`) 早启加载契约
- **时序铁律**：在 GKI `6.18+`（`drivers/android/binder_pick.c`）中，`rust_binder.ko` **必须在 `on init` 挂载 `/dev/binderfs` 之前完成加载**；一旦 `binderfs` 先挂载，内核就会永久锁定回退至 C Binder 并打印 `Using C Binder even though binder.impl=rust is set.`。
- **双仓协同机制**：
  1. `sm8650-common` `BoardConfigCommon.mk`（`0011`）在 `BOARD_KERNEL_CMDLINE` 传入 `binder.impl=rust`（在 `6.12` 内核上被静默忽略，天然向后兼容）；
  2. AOSP `kcmdlinemodprobe.rc` 在 `on early-init`（早于 `on init`）阻塞执行 `/system/bin/kcmdlinemodprobe`，通过 `Modprobe({"/system/lib/modules"}, "modules.load").LoadWithAliases("rust_binder.ko")` 加载模块；
  3. **关键路径坑**：`libmodprobe` 不会自动拼接 `/<utsrelease>` 子目录，因此配套 `6.18` `system_dlkm.img` 必须在 `/system_dlkm/lib/modules/` 顶层同步提供带 `<release>/` 前缀的 `modules.dep` / `modules.alias` 索引，且内核 `sched-walt` 需注册 `android_vh_rust_binder_{set,restore}_priority` 钩子以保持 UI 线程低延迟优先级继承。

### 6. 多尺寸透明大页 `mTHP`（ARM64 64KB Contiguous-PTE）与旧版 `post_boot.sh` 覆写闭环
- **历史包袱根因**：小米出厂 `6.1` 时代的闭源脚本 `/vendor/bin/init.kernel.post_boot.sh` 与 `init.kernel.post_boot-pineapple_default_2_3_2_1.sh` 会在开机末期强写 `echo never > /sys/kernel/mm/transparent_hugepage/enabled` 与 `hugepages-64kB/enabled`，完成后再置位 `setprop vendor.post_boot.parsed 1`。若在 `on boot` 或 `on early-boot` 配置 `mTHP`，会被 `post_boot.sh` 随后静默覆盖回 `[never]`！
- **本仓解法**（`patches/device_xiaomi_sm8650-common/0011` + `verify-release.py` `vendor_mthp_64k_policy_and_sepolicy` 门禁）：
  1. 在 `init.xiaomi.rc` 的 `on property:vendor.post_boot.parsed=1` 触发器中（严格晚于 `post_boot.sh`）设置：`defrag = never`、`khugepaged/defrag = 0`、`enabled = madvise`、`hugepages-{16,32,2048}kB/enabled = madvise`、以及 **`hugepages-64kB/enabled = always`**（对应 ARM64 4K 页表下 16 页合并单条硬件 `PTE_CONT` TLB 项，且在 `defrag=never` 下无碎片阻塞、零 fallback 开销）；
  2. 在 `sepolicy/vendor/vendor_init.te` 显式授予 `allow vendor_init sysfs_transparent_hugepage:dir r_dir_perms;` 与 `allow vendor_init sysfs_transparent_hugepage:file rw_file_perms;`。
