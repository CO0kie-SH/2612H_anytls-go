# 开发环境说明（Windows D:\0Code2 + WSL2 Ubuntu-24.04）

本文件记录当前项目在本地 **Windows** 与 **WSL2（Ubuntu-24.04）** 下的完整工具链路径、版本规格、镜像配置、Git 局部身份与多平台编译命令。

---

## 1. 工具链总览

| 环境 / 工具 | 状态 | 本地路径 | 实测版本 / 规格 |
| :--- | :--- | :--- | :--- |
| **Windows Rust** | **已完成**（已写入用户环境变量与 `PATH`） | `D:\0Code2\rust`（`.rustup` / `.cargo`） | `rustup 1.29.4` / `rustc 1.101.0` / `cargo 1.101.0`（`stable-x86_64-pc-windows-msvc`，复用 `D:\RJ\VS2022\Enterprise` MSVC 链接器） |
| **WSL2 Rust + C 工具链** | **已完成**（Ubuntu-24.04 内） | WSL `~/.cargo` / `/usr/bin/gcc` / `/usr/bin/musl-gcc` | Linux `rustc 1.101.0`（`gnu` + `musl` 目标）+ `build-essential` + `musl-tools`，专用于编译 Linux `ring` 汇编版（glibc 动态 & musl 全静态） |
| **Windows Go** | **已完成**（绿色免安装，`go env -w` 已持久化；未加全局 `PATH`） | `D:\0Code2\go1.27.5.windows-amd64` | `go1.27.5 windows/amd64`（兼容主项目 `go 1.24.0`） |
| **Windows MinGW-w64** | **绿色备用**（未加全局 `PATH`，按需启用） | `D:\0Code2\x86_64-16.2.0-release-win32-seh-ucrt-rt_v14-rev1` | `GCC 16.2.0` / `Binutils 2.47` / `GDB 17.2` / `MinGW-w64 v14` / `x86_64` / `UCRT` / `SEH` / `win32` 线程 |
| **GitHub CLI (`gh`)** | **已完成**（免安装版，已授权 `CO0kie-SH`） | `D:\0Code2\gh_2.108.0_windows_amd64\bin\gh.exe` | `gh 2.108.0`（用于一键创建 GitHub Releases 并上传二进制产物） |
| **仓库局部 Git 身份** | **已完成**（仅当前仓库，未设 `--global`） | `.git/config` | `user.name = mhw77` / `user.email = maohongwei001@163.com` |

---

## 2. Windows Rust 环境

### 用户环境变量
- `RUSTUP_HOME` = `D:\0Code2\rust\.rustup`
- `CARGO_HOME` = `D:\0Code2\rust\.cargo`
- `RUSTUP_DIST_SERVER` = `https://rsproxy.cn`
- `RUSTUP_UPDATE_ROOT` = `https://rsproxy.cn/rustup`
- 用户 `PATH`：`D:\0Code2\rust\.cargo\bin`（排在旧 `C:\Users\mhw7\.cargo\bin` 之前）

### 已装组件、Target 与镜像
- **组件**：`rustc`、`cargo`、`clippy`、`rustfmt`、`rust-docs`、`rust-src`、`rust-analyzer`
- **Target**：`x86_64-pc-windows-msvc`、`x86_64-unknown-linux-musl`（纯 Rust 方案可直接用内置 `rust-lld` 交叉链接）
- **镜像配置**：`D:\0Code2\rust\.cargo\config.toml`（`rsproxy-sparse`）

> Windows `msvc` 链接器直接复用本机已装的 **Visual Studio 2022 Enterprise（`D:\RJ\VS2022\Enterprise`）**，与 MinGW 互不冲突。

---

## 3. WSL2（Ubuntu-24.04）Linux 编译环境

用于编译含 C/汇编源码的 **`ring-crypto` Linux ELF**（纯 Rust 方案 A 可在 Windows 直接编译，不需要进 WSL）。

### 已安装组件
- APT 依赖：`build-essential`（提供 `/usr/bin/gcc`）与 `musl-tools`（提供 `/usr/bin/musl-gcc` 及 musl 静态头文件/库）
- Linux Rust：`1.101.0`（`minimal` profile，已安装 `x86_64-unknown-linux-gnu` 与 `x86_64-unknown-linux-musl`）
- 镜像配置：WSL 内 `~/.cargo/config.toml` 已配置 `rsproxy-sparse`，`~/.bashrc` 已写入 `RUSTUP_DIST_SERVER` / `RUSTUP_UPDATE_ROOT`

### `glibc` 动态链接 vs `musl` 静态链接
- **`glibc`（默认 `x86_64-unknown-linux-gnu`）**：动态依赖目标机器的 `libc.so.6` / `libm.so.6`，适合与当前编译系统同版本或更高版本的 Linux；
- **`musl`（`x86_64-unknown-linux-musl` + `musl-tools`）**：全静态单文件（`ldd` 显示 `statically linked`），**无任何系统动态库依赖**，拷到任意 x86_64 Linux 发行版（Ubuntu / Debian / CentOS / Alpine）均可直接运行。

> **WSL 编译重要技巧**：务必传入 `--target-dir /tmp/anytls-rs-wsl-target`，让编译中间产物落在 Linux 原生 ext4 文件系统上，不仅比 NTFS 挂载盘 `/mnt/d` 快数倍，还能彻底避免与 Windows 下的 `custom/anytls-rs/target/` 缓存冲突。

---

## 4. Windows Go 与 MinGW-w64 环境（绿色免安装）

### Go 持久化配置（`C:\Users\mhw7\AppData\Roaming\go\env`）
- `GOPROXY` = `https://goproxy.cn,direct`
- `GOPATH` = `D:\0Code2\gopath`（`GOMODCACHE` 自动指向 `D:\0Code2\gopath\pkg\mod`）
- `GOCACHE` = `D:\0Code2\gocache`
- `GOROOT` = `D:\0Code2\go1.27.5.windows-amd64`（自动识别）
- `CGO_ENABLED` = `0`（纯 Go 编译无需 GCC）

### 临时启用 `PATH`（PowerShell）

```powershell
# 启用 Go（纯 Go 编译仅需此项）
$env:PATH = "D:\0Code2\go1.27.5.windows-amd64\bin;$env:PATH"

# 如需 Go CGO 或轻量 GCC 编译 C/C++，再追加 MinGW
$env:PATH = "D:\0Code2\x86_64-16.2.0-release-win32-seh-ucrt-rt_v14-rev1\bin;$env:PATH"
```

---

## 5. 全平台编译命令速查

### 5.1 本地化 Go 单可执行文件（PowerShell，仓库根目录，按 `.goreleaser.yaml` 参数）

```powershell
$env:PATH = "D:\0Code2\go1.27.5.windows-amd64\bin;$env:PATH"
$env:CGO_ENABLED = "0"; $env:GOARCH = "amd64"

# Windows x86_64 二合一单可执行文件（anytls client / server / version）
$env:GOOS = "windows"
go build -trimpath -buildvcs=false -ldflags="-s -w" -o custom/releases/go/anytls-go-windows-amd64.exe ./custom/cmd/anytls

# Linux x86_64 二合一单可执行文件
$env:GOOS = "linux"
go build -trimpath -buildvcs=false -ldflags="-s -w" -o custom/releases/go/anytls-go-linux-amd64.elf ./custom/cmd/anytls
```

### 5.2 Rust 单可执行文件 —— Windows 本机编译（PowerShell，仓库根目录）

产物统一输出为 `anytls` / `anytls.exe`（通过子命令 `client` / `server` / `version` 切换）：

```powershell
# 方案 A：纯 Rust 优化版（Windows .exe）
cargo build --release --manifest-path custom/anytls-rs/Cargo.toml

# 方案 B：ring 硬件汇编加速版（Windows .exe，吞吐最高）
cargo build --release --no-default-features --features ring-crypto --manifest-path custom/anytls-rs/Cargo.toml

# 方案 A：纯 Rust 静态 Linux ELF（Windows 原生直编，无需 WSL）
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "rust-lld"
cargo build --release --target x86_64-unknown-linux-musl --manifest-path custom/anytls-rs/Cargo.toml
```

### 5.3 Rust 单可执行文件 —— WSL2 编译 Linux `ring` 硬件汇编版（WSL Bash）

```bash
export PATH="$HOME/.cargo/bin:$PATH"
MANIFEST="/mnt/d/PycharmProjects/0github/2612H_anytls-go/custom/anytls-rs/Cargo.toml"
TARGET_DIR="/tmp/anytls-rs-wsl-target"

# 1. glibc 动态链接版（Ubuntu 24.04 等同级系统）
cargo build --release \
  --no-default-features --features ring-crypto \
  --target-dir "$TARGET_DIR" --manifest-path "$MANIFEST"

# 2. musl 全静态链接版（万能单文件，任意 x86_64 Linux 通用）
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
cargo build --release \
  --target x86_64-unknown-linux-musl \
  --no-default-features --features ring-crypto \
  --target-dir "$TARGET_DIR" --manifest-path "$MANIFEST"
```
