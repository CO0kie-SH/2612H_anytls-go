# 个人修改说明（custom）

> **当前版本：`26.12.29B`**（版本号规则：`YY.MM.DD` + 当日迭代字母 `A/B/C...`）

本目录用于集中存放我在 `anytls-go` 上的全部个人修改、实验代码与本地配置。
**主项目框架保持原样不动**，以便随时无冲突地同步上游仓库更新。

- 本地开发环境与工具链说明请见：[ENV.md](./ENV.md)

---

## 1. 修改目标与成果

- [x] **AnyTLS 纯 Rust 完整复刻（`custom/anytls-rs/`）**
  - 完整实现协议 v2（认证 + `padding0`、7 字节帧头与全部 11 种控制/数据命令、动态分包与 `cmdWaste` 填充、`padding-md5` 动态更新、`SYNACK` + 3 秒卡死检测、空闲会话复用池 `BTreeMap`）
  - 完整实现 `anytls-client`（CLI / `anytls://` URI、混合 SOCKS5 TCP+UDP / HTTP & HTTPS CONNECT 入站、`TLS_KEY_LOG`、`LOG_LEVEL`）与 `anytls-server`（纯 Rust P-256 自签证书、`-padding-scheme` 加载、TCP 出站与 sing-box UoT v2 UDP 出站转发）
  - **100% 纯 Rust 加密栈**（默认 `pure-rust`，可选 `ring-crypto` 硬件加速），无需 OpenSSL / C 编译器即可在 Windows 上直接交叉编译出 Windows `.exe` 与 Linux 静态 `musl` `.elf`
  - **双向互通实测全部通过**：`Rust Client ↔ Go Server`、`Go Client ↔ Rust Server`、`Rust Client ↔ Rust Server`（覆盖 SOCKS5 TCP、HTTP CONNECT、16KB 载荷、SOCKS5 UDP + UoT v2 与会话复用池）
- [x] **Hello 最小验证示例（`custom/hello/`）**：Go 与 Rust 双语言最小示例
- [x] **双平台发布产物（`custom/releases/`）**：包含原版 Go 与 Rust 版本的 Windows x86_64 `.exe` 及 Linux x86_64 `.elf`

---

## 2. 目录结构

```text
custom/
├── README.md        # 本说明（个人修改记录与目录规范）
├── ENV.md           # 本地开发环境配置（Go / MinGW / Rust）
├── .gitignore       # 仅作用于 custom/ 的忽略规则（不改动根目录 .gitignore）
├── anytls-rs/       # AnyTLS 纯 Rust 实现（单 Cargo 工程：lib + client + server + 互通测试）
├── hello/           # Go / Rust 最小 Hello 示例
├── releases/        # 编译产物（go/ 与 rust/ 下分别存放 Windows EXE 与 Linux ELF）
├── cmd/             # 自定义 Go 入口（预留）
├── pkg/             # 自定义 Go 扩展包（预留）
└── configs/         # 本地配置、自定义 padding-scheme（*.local* 默认不入库）
```

---

## 3. Rust 版常用命令

```powershell
# 运行全部单元测试与 Go ↔ Rust 双向互通测试
cargo test --manifest-path custom/anytls-rs/Cargo.toml -- --nocapture --test-threads=1

# 方案 A：默认纯 Rust 加密栈（零 C 依赖，Windows release）
cargo build --release --manifest-path custom/anytls-rs/Cargo.toml

# 方案 B：ring 硬件汇编加速（Windows 上需 MSVC，吞吐最高）
cargo build --release --no-default-features --features ring-crypto --manifest-path custom/anytls-rs/Cargo.toml

# 交叉编译 Linux x86_64 静态 musl ELF（Windows 原生直编，无需 WSL/Docker）
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "rust-lld"
cargo build --release --target x86_64-unknown-linux-musl --manifest-path custom/anytls-rs/Cargo.toml
```

### 性能对比实测（127.0.0.1，64 MiB，TLS 1.3 + SOCKS5 + AnyTLS）

| 版本 | 冷建连延迟 | 复用延迟 | 下载吞吐 | 上传吞吐 |
| :--- | :---: | :---: | :---: | :---: |
| 原版 Go ↔ Go | 8.48 ms | 2.02 ms | 198.2 MB/s | 184.8 MB/s |
| Rust 优化前（`opt-level="z"` + 8KB + `pure-rust`） | 11.03 ms | 1.65 ms | 75.5 MB/s | 75.8 MB/s |
| **Rust 方案 A**（`opt-level=3` + 32KB 零分配热路径 + `pure-rust`） | **6.03 ms** | 2.73 ms | **308.8 MB/s** | **280.1 MB/s** |
| **Rust 方案 B**（`opt-level=3` + 32KB 零分配热路径 + `ring`） | **4.92 ms** | **1.52 ms** | **357.4 MB/s** | **363.8 MB/s** |

---

## 4. 与主项目的隔离规范 & 上游同步

1. **只改 `custom/`**：不修改根目录的 `cmd/`、`proxy/`、`util/`、`docs/`、`go.mod`、`.gitignore` 等上游文件。
2. **同步上游仓库**：
   ```powershell
   git remote add upstream https://github.com/anytls/anytls-go.git
   git fetch upstream
   git merge upstream/main
   ```

---

## 5. 修改记录（Changelog）

| 版本号 | 日期 | 变更内容 | 相关文件 |
| :--- | :--- | :--- | :--- |
| `26.12.29B` | 2026-12-29 | 补齐 SOCKS5 `UDP ASSOCIATE (0x03)` 与 sing-box **UDP-over-TCP v2（UoT v2）** 双向代理，通过 Go ↔ Rust 全套 TCP + UDP 互通测试并更新发布产物 | `custom/anytls-rs/src/uot.rs`, `custom/anytls-rs/src/inbound.rs`, `custom/anytls-rs/src/bin/anytls-server.rs`, `custom/anytls-rs/tests/interop.rs` |
| `26.12.29A` | 2026-12-29 | 初始化 `custom/` 隔离目录与环境文档；完成 `anytls-rs` 纯 Rust 改造、Go ↔ Rust 双向互通测试、热路径优化（`opt-level=3` + 32KB 缓冲 + 无锁读写分离 + `ring-crypto` feature）及双平台 EXE/ELF 编译验证 | `custom/README.md`, `custom/ENV.md`, `custom/hello/`, `custom/anytls-rs/` |
