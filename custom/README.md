# 个人修改说明（custom）

> **当前版本：`26.12.29D`**（版本号规则：`YY.MM.DD` + 当日迭代字母 `A/B/C...`）

本目录用于集中存放我在 `anytls-go` 上的全部个人修改、Rust 重写工程、测试与本地配置。
**主项目上游框架保持零改动**，随时可无冲突地同步上游仓库更新。

- 完整本地开发环境与全平台编译指南（Windows + WSL2）请见：[ENV.md](./ENV.md)

---

## 1. 核心成果与功能对照（`anytls-rs` vs 原版 `anytls-go`）

`custom/anytls-rs/` 是 AnyTLS 协议的完整 Rust 实现，与原版 `anytls-go` **100% 线级双向互通**：

| 功能模块 | 原版 `anytls-go` | 复刻版 `custom/anytls-rs` | 说明 |
| :--- | :---: | :---: | :--- |
| **AnyTLS 协议 v1/v2 核心**（SHA-256 认证、`padding0`、11 种帧命令、首包合并、v2 `SYNACK` + 3s 僵死断开） | ✅ | ✅ | 完全对齐；Rust 额外支持单次写入 >64KB 自动分帧 |
| **动态 Padding 引擎**（默认策略 MD5、`c` CheckMark、`-padding-scheme`、`cmdUpdatePaddingScheme` 热更新） | ✅ | ✅ | 默认策略字节与 MD5 严格一致 |
| **空闲会话复用池**（优先复用最新/清理最老、`-m`、`-dr`、30s 定时清理、`CLIENT_DEBUG_SESSION_POOL`） | ✅ | ✅ | 标准库 `BTreeMap` 实现 |
| **混合入站：SOCKS5 TCP + `socks5h://` 远程 DNS + HTTP/HTTPS CONNECT** | ✅ | ✅ | 实测 `curl --proxy socks5h://` 全组合通过 |
| **UDP 代理：SOCKS5 `UDP ASSOCIATE (0x03)` + sing-box UoT v2** | ✅ | ✅ | `sp.v2.udp-over-tcp.arpa`，已通过 Go ↔ Rust 双向 UDP 实测 |
| **CLI 参数 & `anytls://` URI & `TLS_KEY_LOG` / `LOG_LEVEL`** | ✅ | ✅ | 兼容 Go 风格单横杠 `-sni` / `-dr` / `-padding-scheme` |
| **双加密后端切换（Cargo features）** | 仅 Go `crypto/tls` | ✅ `pure-rust`（默认） / `ring-crypto` | `pure-rust` 零 C 依赖可 Windows 直编 Linux ELF；`ring-crypto` 硬件汇编加速 |
| **SOCKS4 入站 / 服务端真实 `fallback` / 主动心跳** | SOCKS4 ✅；后两项占位 | 暂未实现 / 占位 | 与原版参考实现定位一致 |

---

## 2. 目录结构

```text
custom/
├── README.md        # 本说明（版本、架构对照、使用说明、压测与 Changelog）
├── ENV.md           # 本地开发环境与 Windows/WSL2 全平台编译手册
├── .gitignore       # 仅作用于 custom/（忽略 /bin/、target/、*.exe、*.elf 及敏感配置）
├── anytls-rs/       # AnyTLS Rust 工程（统一单可执行文件 anytls：client / server / version）
│   ├── Cargo.toml
│   ├── src/
│   │   ├── main.rs          # 统一子命令入口（client / server / version）
│   │   ├── lib.rs           # 模块导出与版本常量（anytls-rs/0.0.13）
│   │   ├── client_app.rs    # 客户端启动逻辑（CLI / anytls:// URI / TLS 拨号）
│   │   ├── server_app.rs    # 服务端启动逻辑（鉴权 / TCP + UoT v2 出站）
│   │   ├── util.rs          # StringMap、SHA-256、MD5
│   │   ├── padding.rs       # 动态分包与填充引擎
│   │   ├── socksaddr.rs     # RFC 1928 SocksAddr 编解码（IPv4/Domain/IPv6）
│   │   ├── uot.rs           # sing-box UDP-over-TCP v2 编解码
│   │   ├── tls.rs           # pure-rust / ring-crypto 双后端与 P-256 自签证书
│   │   ├── inbound.rs       # 混合 SOCKS5（TCP+UDP）/ HTTP & HTTPS CONNECT 入站与 32KB 零分配转发
│   │   └── session/         # frame / stream（无锁 split_io） / session / client 会话池
│   └── tests/interop.rs     # Rust↔Rust、Rust↔Go、Go↔Rust、Go↔Go 全套 TCP+UDP+socks5h 互通测试
├── cmd/anytls/      # 本地化 Go 单可执行文件入口（直接 import 上游 anytls/proxy，自动继承上游修复）
│   ├── main.go              # 统一子命令入口（client / server / version）
│   ├── client.go            # Go 客户端运行逻辑
│   └── server.go            # Go 服务端运行逻辑
├── hello/           # Go / Rust 最小 Hello 示例
├── releases/        # 本地单可执行文件产物（默认不入 Git 库：go/ 与 rust/）
├── pkg/             # 自定义 Go 扩展包（预留）
└── configs/         # 本地配置、自定义 padding-scheme（*.local* 不入库）
```

---

## 3. 单可执行文件产物选型与快速启动

Go 与 Rust 均已改造为 **Client + Server 二合一单可执行文件**（子命令 `client` / `server` / `version`），本地产物放在 `custom/releases/`（已被 `custom/.gitignore` 忽略，不膨胀 Git 仓库）：

| 产物 | 体积 | 加密后端 / 链接 | 推荐用途 |
| :--- | :---: | :--- | :--- |
| `releases/rust/anytls-rs-windows-amd64-ring.exe` | **4.22 MB** | `ring` 汇编 / Windows PE | **Windows 首选**（吞吐最高 ~360 MB/s，比双文件省 40%） |
| `releases/rust/anytls-rs-windows-amd64.exe` | 4.28 MB | 纯 Rust / Windows PE | Windows 纯 Rust 对照版（~300 MB/s） |
| `releases/rust/anytls-rs-linux-amd64-ring-musl.elf` | **3.98 MB** | `ring` 汇编 / **musl 全静态** | **Linux VPS 首选**（最高性能 + 零 glibc 依赖，任意发行版直跑） |
| `releases/rust/anytls-rs-linux-amd64-ring-glibc.elf` | 3.85 MB | `ring` 汇编 / glibc 动态 | Ubuntu 24.04 等同级 glibc 系统 |
| `releases/rust/anytls-rs-linux-amd64.elf` | 3.92 MB | 纯 Rust / musl 全静态 | Windows 无需 WSL 直编的通用 Linux 版（~300 MB/s） |
| `releases/go/anytls-go-windows-amd64.exe` | 7.20 MB | Go `crypto/tls` / Windows PE | 本地化 Go 单可执行文件（自动复用上游 `anytls/proxy`） |
| `releases/go/anytls-go-linux-amd64.elf` | 6.95 MB | Go `crypto/tls` / Linux 静态 | 本地化 Go 单可执行文件（Linux x86_64） |

### 统一启动示例（Go 与 Rust 命令参数完全一致）

```bash
# Linux 服务端（首次需赋予执行权限）
chmod +x anytls-rs-linux-amd64-ring-musl.elf
./anytls-rs-linux-amd64-ring-musl.elf server -l 0.0.0.0:8443 -p your_password

# Windows 客户端（支持常规参数或 anytls:// URI）
.\anytls-rs-windows-amd64-ring.exe client -l 127.0.0.1:1080 -s 服务器IP:8443 -p your_password
.\anytls-rs-windows-amd64-ring.exe client -l 127.0.0.1:1080 -s "anytls://your_password@服务器IP:8443?sni=example.com"

# 查看版本 / 子命令帮助
.\anytls-rs-windows-amd64-ring.exe version
.\anytls-rs-windows-amd64-ring.exe client -h

# 测试 SOCKS5 远程 DNS（socks5h://）
curl.exe --proxy socks5h://127.0.0.1:1080 https://ifconfig.me
```

支持环境变量：`LOG_LEVEL=debug`、`TLS_KEY_LOG=key.log`、`CLIENT_DEBUG_SESSION_POOL=1`、`CLIENT_DEBUG_PADDING_SCHEME=1`。

---

## 4. 性能与互通测试结果

### 4.1 64 MiB 本机同台实测（`127.0.0.1` SOCKS5 → AnyTLS TLS 1.3）

| 组合 | 冷建连延迟 | 复用延迟 | 下载吞吐 (S→C) | 上传吞吐 (C→S) | 相对原版 Go |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 原版 Go ↔ Go（基线） | 8.48 ms | 2.02 ms | 198.2 MB/s | 184.8 MB/s | 1.00× |
| Rust 优化前（`opt-level="z"` + 8KB + `pure-rust`） | 11.03 ms | 1.65 ms | 75.5 MB/s | 75.8 MB/s | 0.39× |
| **Rust 方案 A**（`opt-level=3` + 32KB 零分配 + `pure-rust`） | **6.03 ms** | 2.73 ms | **308.8 MB/s** | **280.1 MB/s** | **~1.54×** |
| **Rust 方案 B**（`opt-level=3` + 32KB 零分配 + `ring`） | **4.92 ms** | **1.52 ms** | **357.4 MB/s** | **363.8 MB/s** | **~1.88×** |
| Rust B Client ↔ Go Server | 8.69 ms | 1.75 ms | 217.8 MB/s | 317.4 MB/s | 互通正常 |
| Go Client ↔ Rust B Server | 6.05 ms | 3.63 ms | 323.3 MB/s | 223.7 MB/s | 互通正常 |

### 4.2 自动化测试命令

```powershell
# 运行全部单元测试（4 项）与 Go ↔ Rust 4 组全矩阵互通测试（TCP + 16KB + HTTP CONNECT + UDP UoT v2 + socks5h）
cargo test --manifest-path custom/anytls-rs/Cargo.toml -- --nocapture --test-threads=1
```

---

## 5. 上游隔离与同步规范

1. **只改 `custom/`**：不改动根目录的 `cmd/`、`proxy/`、`util/`、`docs/`、`go.mod`、`.gitignore` 等上游文件。
2. **同步上游仓库**：
   ```powershell
   git remote add upstream https://github.com/anytls/anytls-go.git
   git fetch upstream
   git merge upstream/main
   ```

---

## 6. 修改记录（Changelog）

| 版本号 | 日期 | 变更内容 | 相关文件 |
| :--- | :--- | :--- | :--- |
| `26.12.29D` | 2026-12-29 | 将 Go 本地化至 `custom/cmd/anytls/` 并与 `custom/anytls-rs/` 同步改造为**单可执行文件二合一架构**（统一 `client`/`server`/`version` 子命令），通过 4 组全矩阵 TCP+UDP+`socks5h` 互通测试并更新全部 7 个双平台发布包 | `custom/cmd/anytls/`, `custom/anytls-rs/src/main.rs`, `custom/anytls-rs/src/client_app.rs`, `custom/anytls-rs/src/server_app.rs`, `custom/anytls-rs/tests/interop.rs`, `custom/README.md`, `custom/ENV.md` |
| `26.12.29C` | 2026-12-29 | 完成 WSL2（Ubuntu-24.04）Linux Rust + `musl-tools` 编译环境搭建与 `ring` 双链接版（glibc 动态 / musl 全静态）验证；实测确认 `socks5h://` 全组合支持；全面完善环境文档与项目文档 | `custom/ENV.md`, `custom/README.md` |
| `26.12.29B` | 2026-12-29 | 补齐 SOCKS5 `UDP ASSOCIATE (0x03)` 与 sing-box **UDP-over-TCP v2（UoT v2）** 双向代理，通过 Go ↔ Rust 全套 TCP + UDP 互通测试并更新发布产物 | `custom/anytls-rs/src/uot.rs`, `custom/anytls-rs/src/inbound.rs`, `custom/anytls-rs/src/bin/anytls-server.rs`, `custom/anytls-rs/tests/interop.rs` |
| `26.12.29A` | 2026-12-29 | 初始化 `custom/` 隔离目录与环境文档；完成 `anytls-rs` 纯 Rust 改造、Go ↔ Rust 双向互通测试、热路径优化（`opt-level=3` + 32KB 缓冲 + 无锁读写分离 + `ring-crypto` feature）及双平台 EXE/ELF 编译验证 | `custom/README.md`, `custom/ENV.md`, `custom/hello/`, `custom/anytls-rs/` |
