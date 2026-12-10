# a7r3-boot-persistence

面向 **Sony Alpha 7R III (`ILCE-7RM3`, 固件 `3.10`)** 的机身模块持久化与冷启动自动拉起方案。

在索尼 BIONZ X + Linux 机身上，通过临时 USB 会话（`SENSER` / `libproNN.so` 或内存加载）验证单次功能并不难，软关机休眠快照（`WBI`）也可暂留内存状态；真正的难点是**完整的机身持久化**——拔电池彻底断电后仍能持久生效并随主进程自动拉起，不刷内核、不改原厂代码段（无 UART 串口的零售机风险极高），且严格对齐 `im.elf` 电源休眠协议与旧版动态链接器约束。

本仓库仅解决**机身持久化、启动故障自动回退与电源生命周期协调**，不含上层业务功能，对外仅暴露 C 模块接入头文件 [`include/a7r_payload_abi.h`](./include/a7r_payload_abi.h)。

> [!IMPORTANT]
> **源码说明**：仅含独立编写的 C、Shell、Python 源码、参考模块与离线单测，**不含任何原厂固件或二进制文件**。交叉编译仅通过 `A7R3_FW_ROOT` 只读引用用户本地解包目录。

---

## 免责声明

> 请仅以个人学习与系统可靠性研究为目的使用本仓库，详见 [`DISCLAIMER.md`](./DISCLAIMER.md)。所有内容仅供学习参考，严禁商用；因使用引发的法律责任、硬件损坏（变砖）、数据丢失或保修失效由使用者自担。

---

## 一、职责范围与边界

| 本方案负责的核心能力 | 明确排除在外的边界 |
|---|---|
| **`libIMDB.so` 零代码扩展**：仅追加纯数据 `PT_LOAD` 项（`184->185`, `id=0xfffe, group=6`），原厂 `.text`/`.plt` 零改动 | **不刷分区、不改内核**：不修改 `uImage`、RTOS 映像或原厂可执行代码 |
| **早期双槽守护（`a7r-boot-guard`）**：经 `/etc/profile -> /tmp/profile` 抢先启动，维护双槽 SHA-256 日志，60s `READY` 超时或故障即还原原厂 `libIMDB.so` 并绕过 `WBI` 冷重启 | **不耦合上层业务**：不含摄影、交互、音视频等业务逻辑；无任何上层模块也可独立启动并完成 `ACCEPTED` 验收 |
| **`im.elf` 生命周期协调**：处理 `Init/Inact/Sus/Res/Act/Exit`，兼容早期 `LO_INACT->LO_ACT`、跨核 UIPC 排空（`0x58003f`）及 `DT_FINI` 顺序析构 | **不提供 USB 底层连接工具**：假设使用者在自有设备上已具备常规文件暂存与命令执行环境 |
| **外部签名清单加载（`A7PBM001`）**：`READY` 后按 `48KiB/20ms` 分块校验加载 `liba7r_payload.so`，无需改动持久化主体即可迭代上层模块 | **可选模块故障隔离**：上层模块校验失败或拒绝启动均收敛于诊断报告，不触发回滚或阻塞主进程 |
| **只读 `/usr` 原子发布与回收**：`linkat()` 维持旧 inode `nlink>=1`，规避覆盖活跃 `.so` 后重挂 `MS_RDONLY` 报 `EBUSY` | |

---

## 二、系统架构与启动链路

```mermaid
flowchart TD
    subgraph Early["1. 早期守护 (/etc/profile -> /tmp/profile)"]
        BG["a7r-boot-guard.elf<br/>双槽 256B 日志 · 60s 超时回退 · 绕过 WBI4 重启"]
    end

    subgraph IM["2. 主进程 /usr/bin/im.elf"]
        IMDB["libIMDB.so (纯数据扩展 184->185)"]
        OWN["liba7r_boot_owner.so<br/>身份校验 · 0xbd18 注册 · UIPC 0x940122/0x940123 回执"]
        EB["liba7r_exit_bridge.so (DT_NEEDED 锁定 DT_FINI 顺序)"]
        BF["libproBF.so (8KiB 状态查询)"]
        FA["libproFA.so (部署前 dlopen 验证)"]
    end

    subgraph Ext["3. 扩展接入层 (可选)"]
        MAN["a7r_payload_manifest.bin (A7PBM001, 128B)"]
        PLD["liba7r_payload.so (A7R_Payload_Entry)"]
    end

    BG -. "超时/故障原子还原" .-> IMDB
    IMDB -- "冷启加载 & Group-6 回调" --> OWN
    OWN -- "dlopen + DT_NEEDED" --> EB
    EB -- "DT_FINI -> Finalize" --> OWN
    OWN -- "就绪写 ready.bin" --> BG
    OWN -- "48KiB/20ms 校验" --> MAN
    MAN -- "核验后加载" --> PLD
    PLD -. "可选注册电源/退出钩子" .-> OWN
    BF -. "只读读取缓存" .-> OWN
```

---

## 三、关键防砖与运行期安全设计

1. **`glibc ld-2.11.2.so` `DT_RELCOUNT` GOT 覆写防护**
   内置 `ld-2.11.2.so` 加载开启 `-Wl,-z,now` 且 `.rel.dyn` 与 `.rel.plt` 不连续的 `.so` 时，会在 `DT_JMPREL` 阶段误读 `DT_RELCOUNT` 破坏 GOT 表致 `SIGSEGV`。所有 `.so` 构建脚本均强制清零 `DT_RELCOUNT`（并校验无 `RWX` 段与可执行栈），`build_imdb.py` 保证扩展后 `DT_REL + DT_RELSZ == DT_JMPREL` 紧邻。
2. **活跃映射文件替换后的 `MS_RDONLY` 重挂保护（`nlink >= 1`）**
   进程持有 `st_nlink == 0` 的映射 inode 时，内核 `fs_may_remount_ro` 会以 `EBUSY` 拒绝 `/usr` 重挂只读。`transaction.c` 与 `install.c` 在 `renameat()` 前先 `linkat()` 建立 `*.retained.so` 保持 `st_nlink >= 1`，确保提交、更新或回滚后立即恢复 `MS_RDONLY`，后续由 `cleanup.elf` 确认零引用后回收。
3. **冷启动早期 `LO_INACT` 提前投递与单次断电重试**
   - 断电冷启时，`im.elf` 可能在工作线程就绪前先投递 `LO_INACT`。`bootstrap_gate.c` 与 `ingress.c` 以受控暂停态接管，待排空与 UIPC 核验后发唯一一次 `0x940122` 回执，收到 `LO_ACT` 完成 `0x940123` 回执后再发布 `READY`。
   - 为防正常开机中途意外断电引发误回滚，`boot-guard` 仅在日志序号相邻（`ACCEPTED -> STARTED`）、三次 `boot_id` 互异且无 `failure-*` 时允许**唯一一次**重试；再次中断呈 `STARTED / STARTED` 即回退原厂。
4. **`0xbd18` 引用分配映射刷新与 `/dev/mem` `pread64` 读取**
   调用 `im.elf` `0xbd18` 插入引用可能触发 `brk` 扩堆，协调器在持锁期立即刷新 `/proc/self/maps`；跨核 RTOS 单例校验弃用易致缓存不一致的 `O_SYNC mmap2`，统一用 ARM EABI `pread64("/dev/mem", ...)` 线性读取。
5. **回滚重启强制绕过 `WBI4` 休眠快照**
   原厂 `libIMDB.so` 回滚后，重启前校验 `/sys/power/image_dev`（`*wbi4`）并向 `/sys/power/image_mode` 写 `0`，强制下次完整冷启动加载原厂文件。

---

## 四、目录结构

```text
a7r3-boot-persistence/
├── include/a7r_payload_abi.h   # C 模块接入头文件（入口与电源/退出钩子）
├── imdb-registry/build_imdb.py # 零依赖 ELF32 解析与 libIMDB.so 纯数据扩展
├── boot-guard/                 # /tmp/profile 守护、双槽事务状态机与日志解码
├── boot-owner/                 # 常驻协调模块 (liba7r_boot_owner.so) 与查询模块 (libproBF.so)
│   ├── core/                   # Group-6 回调、0xbd18 注册、默认槽位、8KiB 无锁缓存
│   ├── platform/               # 原厂库校验、/proc/self/maps 解析与 UIPC fd 复制
│   ├── bootstrap/              # 早期信箱与 LO_INACT -> LO_ACT 启动门控
│   ├── lifecycle/              # 1..4 槽电源状态机与 0x940122 / 0x940123 通道
│   ├── barrier/                # 0x58003f 跨核排空探针与 /dev/mem pread64 校验
│   └── autoload/               # A7PBM001 128B 清单校验与 48KiB/20ms 加载器
├── exit-bridge/                # DT_NEEDED 锁定的 DT_FINI 析构顺序桥
├── loader-canary/              # commandFA00 (libproFA.so) 最小 dlopen 验证模块
├── publishers/                 # configure_release.py、seal_manifest.py 及机内发布/清理工具
├── examples/minimal-payload/   # 最小参考模块（自驻留、钩子注册与状态落盘）
└── tests/                      # 10 组离线 ASan/UBSan + Python 单测及 verify_firmware.py
```

---

## 五、快速验证与交叉构建

### 1. 宿主机离线单测（无需固件与交叉编译器）
需 `clang`（含 ASan/UBSan）与 `python3`，执行 **10 组、37,200+ 项断言**：

```bash
make test
```

### 2. 基于只读解包固件的交叉构建（可选）
需本人自有相机 `3.10` 解包目录（只读）与 `zig`：

```bash
A7R3_FW_ROOT=/path/to/verified-3.10/filesystems make verify-fw   # 校验固件摘要与全套编译封签
A7R3_FW_ROOT=/path/to/verified-3.10/filesystems make build-fw    # 按默认头文件构建至 dist/
A7R3_FW_ROOT=/path/to/verified-3.10/filesystems make release-fw  # 生成随机 16B Nonce 两阶段同步构建发布包
```

---

## 六、接入自定义扩展模块

部署后**开发或更新上层模块无需重编 `liba7r_boot_owner.so` 与 `libIMDB.so`**，参考 [`examples/minimal-payload/payload.c`](./examples/minimal-payload/payload.c) 实现 [`include/a7r_payload_abi.h`](./include/a7r_payload_abi.h)：

1. **导出 `A7R_Payload_Entry`**：
   ```c
   #include "a7r_payload_abi.h"
   __attribute__((visibility("default")))
   int A7R_Payload_Entry(void *borrowed_handle, uint32_t host_pid) {
       if (!borrowed_handle) return -1;
       if (host_pid == 0) return (int)A7R_PAYLOAD_CANCELLED;
       /* 常驻可通过 dlopen(A7R_PAYLOAD_DSO_PATH, RTLD_NOW | RTLD_NOLOAD) 自持引用；
        * 电源/退出协同可调用 A7R_Lifecycle_RegisterPayloadHooks(self_pin, &hooks) */
       return A7R_PAYLOAD_OK;
   }
   ```
2. **编译并清零 `DT_RELCOUNT`**：编译为 `/usr/lib/liba7r_payload.so`（无全局构造/析构、无 `RWX` 段、`DT_RELCOUNT=0`，可复用 [`examples/minimal-payload/build.py`](./examples/minimal-payload/build.py)）。
3. **封签 128B 清单**：
   ```bash
   python3 publishers/seal_manifest.py \
     --payload-so dist/liba7r_payload.so --owner-so dist/liba7r_boot_owner.so \
     --output dist/a7r_payload_manifest.bin
   ```
   将 `liba7r_payload.so`（`0555`）与 `a7r_payload_manifest.bin`（`0444`）置入 `/usr/lib/`（`root:root`）并重挂只读，冷启验收后即自动校验加载；移除清单则以 `PL_NO_MANIFEST` 静默运行。

---

## 七、实机安全部署顺序概要

> [!WARNING]
> 仅支持 **Sony ILCE-7RM3 固件 `3.10`**。写入前须完成整机 NAND 备份，并先用 `libproFA.so`（`commandFA00`）验证 `dlopen` 链路正常。

1. **备份与落盘**：在 `/usr/lib/` 准备原厂备份 `libIMDB.a7r-stock-<nonce>.so`（`31,468 B`）、候选表 `libIMDB.a7r-candidate-<nonce>.so`（`61,836 B`）、`liba7r_boot_owner.so`、`liba7r_exit_bridge.so`，写入 `/usr/bin/a7r-boot-guard.elf` 与 `/tmp/profile`，立即重挂 `/usr` 为 `MS_RDONLY`。
2. **两阶段提交**：`commit.elf --verify` 只读核验权限、链接数与 SHA-256 返回 `code=0 verified=1` 后，执行 `commit.elf --commit` 原子替换 `libIMDB.so` 并恢复只读。
3. **冷断电验收**：关机拔电池后重装开机，守护写 `STARTED`、主模块达 `phase=22` 写 `ready.bin` 后推进至 `ACCEPTED`（可用 `libproBF.so` 或 `journal_decode.py` 核验）。

---

## 八、许可证

采用 [MIT License](./LICENSE) 开源，使用前请阅读 [`DISCLAIMER.md`](./DISCLAIMER.md)。
