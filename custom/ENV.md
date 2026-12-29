# 开发环境说明（本机 D:\0Code2）

本文件记录当前项目在本地 Windows 环境下的工具链路径、版本信息、初始化状态与启用方式（工具链集中放在 `D:\0Code2`）。

---

## 1. 当前工具链清单与状态

| 工具 | 初始化状态 | 本地路径 | 实测版本 / 规格 |
| :--- | :--- | :--- | :--- |
| **Rust** | **已完成**（已写入用户环境变量与 `PATH`，重启终端/IDE 生效） | `D:\0Code2\rust`（`.rustup` / `.cargo`） | `rustup 1.29.4` / `rustc 1.101.0` / `cargo 1.101.0`（`stable-x86_64-pc-windows-msvc`，复用 `D:\RJ\VS2022\Enterprise` MSVC 链接器） |
| **Go** | **已完成**（国内代理与 D 盘缓存已通过 `go env -w` 持久化；未加全局 `PATH`，按需启用） | `D:\0Code2\go1.27.5.windows-amd64` | `go1.27.5 windows/amd64`（兼容主项目 `go 1.24.0`） |
| **MinGW-w64 (GCC)** | **压缩包就绪**（绿色免安装；**尚未加入全局 `PATH`**） | `D:\0Code2\x86_64-16.2.0-release-win32-seh-ucrt-rt_v14-rev1` | `GCC 16.2.0` / `Binutils 2.47` / `GDB 17.2` / `MinGW-w64 v14` / `x86_64` / `UCRT` / `SEH` / `win32` 线程模型 |

---

## 2. Rust 环境（已部署完成）

### 已配置的用户环境变量
- `RUSTUP_HOME` = `D:\0Code2\rust\.rustup`
- `CARGO_HOME` = `D:\0Code2\rust\.cargo`
- `RUSTUP_DIST_SERVER` = `https://rsproxy.cn`
- `RUSTUP_UPDATE_ROOT` = `https://rsproxy.cn/rustup`
- 用户 `PATH` 已加入：`D:\0Code2\rust\.cargo\bin`（位于旧条目 `C:\Users\mhw7\.cargo\bin` 之前）

### 已安装的组件与交叉编译目标
- **工具链组件**：`rustc`、`cargo`、`clippy`、`rustfmt`、`rust-docs`、`rust-src`、`rust-analyzer`
- **已装 Target**：`x86_64-pc-windows-msvc`（Windows 64 位）、`x86_64-unknown-linux-musl`（Linux 64 位静态 ELF，配合内置 `rust-lld` 链接）

### 已配置的 crates.io 国内镜像
配置文件位置：`D:\0Code2\rust\.cargo\config.toml`（使用字节 `rsproxy-sparse` 源加速第三方 crate 下载）。

### 验证命令（重新打开一个新终端后执行）

```powershell
rustup --version
rustc --version
cargo --version
```

> 说明：Rust 当前采用 `x86_64-pc-windows-msvc` 工具链，直接复用本机已安装的 **Visual Studio 2022 Enterprise（`D:\RJ\VS2022\Enterprise`）** MSVC 链接器，与 `MinGW` 互不干扰。

---

## 3. Go 环境（绿色免安装）

### 启用方式

- **方式 A：仅当前 PowerShell 终端临时生效（不改系统变量）**
  ```powershell
  $env:PATH = "D:\0Code2\go1.27.5.windows-amd64\bin;$env:PATH"
  go version
  ```
- **方式 B：永久生效**
  将 `D:\0Code2\go1.27.5.windows-amd64\bin` 加入「用户环境变量 `Path`」即可。现代 Go 会自动推导 `GOROOT=D:\0Code2\go1.27.5.windows-amd64`，无需手动设置 `GOROOT`。

### 已完成的持久化配置（保存在 `C:\Users\mhw7\AppData\Roaming\go\env`）

- `GOPROXY` = `https://goproxy.cn,direct`（国内模块代理）
- `GOPATH` = `D:\0Code2\gopath`（`GOMODCACHE` 自动指向 `D:\0Code2\gopath\pkg\mod`）
- `GOCACHE` = `D:\0Code2\gocache`（编译中间产物缓存）
- `GOROOT` = `D:\0Code2\go1.27.5.windows-amd64`（自动识别）
- `CGO_ENABLED` = `0`（纯 Go 编译，无需 GCC）
- 主项目依赖（`go.mod`）已全部下载至 `D:\0Code2\gopath\pkg\mod`，`cmd/client` 与 `cmd/server` 试编通过

---

## 4. MinGW-w64 环境（绿色免安装，按需启用）

- **用途**：
  - 纯 Go 项目（如当前 `anytls-go`）和当前 `msvc` 版 Rust **均不需要** MinGW；
  - 仅在 **Go 开启 CGO（`CGO_ENABLED=1`）** 或使用 GCC 轻量编译 C/C++ 时才需要。
- **临时启用**：
  ```powershell
  $env:PATH = "D:\0Code2\x86_64-16.2.0-release-win32-seh-ucrt-rt_v14-rev1\bin;$env:PATH"
  gcc --version
  ```
- 备注：当前包为 `win32` 线程版（已启用 `--enable-libstdcxx-threads=yes`）；若后续遇到强依赖 `posix` 线程模型的 C/C++ 库，再替换为 `posix` 版本即可。

---

## 5. 本项目常用编译命令

在仓库根目录 `D:\PycharmProjects\0github\2612H_anytls-go`（启用 Go 后）执行：

```powershell
# 检查/补全依赖
go mod tidy

# 编译主项目示例客户端与服务端到 custom/bin/（不污染主项目目录）
go build -o custom/bin/anytls-client.exe ./cmd/client
go build -o custom/bin/anytls-server.exe ./cmd/server

# 编译 custom 下的自定义入口（后续新增后使用）
go build -o custom/bin/myclient.exe ./custom/cmd/myclient
```
