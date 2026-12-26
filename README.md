<div align="center">
  <img src="docs/images/app-icon.png" alt="AutoSignMac" width="96" height="96" />
  <h1>AutoSignMac</h1>
  <p><strong>macOS 原生 iOS 自动签名与跨 7 天无人值守无线续签桌面工具</strong></p>
  <p>基于 <strong>Tauri v2 + Rust + Vue 3</strong> · 复用本机 Xcode 官方会话 · 零 Anisette · 零密码存储</p>
</div>

---

## 核心特性

- **零 Anisette / 零密码存储**：直接复用你在 Xcode（`Settings → Accounts`）中已登录的官方 Apple ID 会话与钥匙串 `Apple Development` 身份，通过苹果官方 `xcodebuild -allowProvisioningUpdates` 刷新 7 天 `.mobileprovision`，避免远程 Anisette 风控。
- **锁屏 / 离线智能等待**：当设备离线或锁屏（或重启后尚未解锁）时自动进入零失败计数的等待状态（锁屏 60 秒快速复查，不重复请求描述文件），一旦设备解锁并在线即刻自动恢复续签。
- **保数据覆盖安装与严格核验**：使用 macOS 原生 `/usr/bin/codesign` 与 `/usr/bin/xcrun devicectl` 覆盖安装，**绝不卸载应用**（完整保留 `UserDefaults` / `Documents` / Keychain），安装后自动回读设备描述文件确认到期时间确实推进。
- **Xcode 源码直连闭环**：
  - 自动发现最近在 Xcode 中打开的 `.xcodeproj` / `.xcworkspace`，一键直选或直接拖入弹窗识别，自动解析 Scheme 与构建配置。
  - 支持直接从源码工程编译并首次部署，也支持为已托管应用绑定源码工程后一键「编译更新」，增量复用 `DerivedData`。
  - 应用启动时及运行期间每 24 小时清理一次 `xcode-dd` 下超过 30 天未使用的构建缓存。每次开始编译都会刷新使用时间，编译失败也计入。清理不会影响 Xcode 全局缓存、源码或 IPA 版本库。
- **精简加密 IPA 版本库**：导入或编译生成的 IPA 自动执行单架构 `arm64` / 未加密（`cryptid == 0`）预检，使用 `AES-256-GCM` 加密保存；同一 Bundle ID **仅保留最新版本**（同时保护仍被托管应用引用的版本），并展示更新时间与真实应用图标。
- **抢占式任务调度**：同一应用多次触发续签、升级或编译更新时，自动先取消之前未结束的旧任务再执行新任务，防止重复排队与状态回写冲突。
- **常驻菜单栏 & 安全备份**：关闭主窗口自动隐藏到顶部菜单栏托盘继续后台调度，支持 `LaunchAgent` 开机自启、macOS 系统通知与口令加密 `.asb` 备份恢复（`scrypt + AES-256-GCM`）。

---

## 界面预览

### 仪表盘（浅色模式）
![仪表盘](docs/images/dashboard.png)

### 应用管理与加密 IPA 版本库
![应用管理](docs/images/apps.png)

### 从 Xcode 工程编译并部署
![从 Xcode 工程编译并部署](docs/images/xcode-deploy.png)

### 设备管理（深色模式）
![设备管理深色模式](docs/images/devices-dark.png)

---

## 工作流程

```mermaid
flowchart LR
    A["Xcode 工程 / IPA"] --> B["预检 & AES-256-GCM 加密入库"]
    B --> C["xcodebuild 刷新 7 天描述文件"]
    C --> D["codesign 原生重签 (含 .appex 扩展)"]
    D --> E["devicectl 无线保数据覆盖安装"]
    E --> F["回读描述文件核验到期推进"]
    F -->|"进入续签窗口 (默认 72h)"| C
```

---

## 环境要求

- **macOS 13.0+**（推荐 Apple Silicon）
- **Xcode**（命令行工具已就绪，且在 `Xcode → Settings → Accounts` 登录过 Apple ID，本机钥匙串存在有效 `Apple Development` 证书）
- **iOS / iPadOS 设备**：开启开发者模式（Developer Mode），已与当前 Mac 完成信任配对并处于同一局域网（或 USB 连接）
- 构建环境（本地开发时）：`Rust`（`cargo`）、`Node.js 20+`（`npm`）

---

## 本地开发与打包

```sh
git clone git@github.com:HubbleCN/AutoSignMac.git
cd AutoSignMac

# 安装前端依赖
npm install

# 1. 运行核心单元测试（21 项：21 天仿真、Mach-O 预检、IPA 清理、任务抢占、.asb 备份恢复等）
cargo test --workspace

# 2. 启动桌面端开发模式
npm run tauri dev

# 3. 前端类型检查与生产构建
npm run build

# 4. 打包 macOS 原生 .app 与 .dmg
npm run tauri build
```

打包产物位于：
- `target/release/bundle/macos/AutoSignMac.app`
- `target/release/bundle/dmg/AutoSignMac_0.1.0_aarch64.dmg`

---

## 项目结构

```text
AutoSignMac/
├── crates/
│   ├── autosign-core/src/     # 核心 Rust 引擎
│   │   ├── xcode.rs           # 钥匙串身份、描述文件、Xcode 最近工程发现与增量编译打包
│   │   ├── devices.rs         # CoreDevice 设备发现、锁屏探测、覆盖安装与核验
│   │   ├── ipa.rs             # Mach-O 预检、图标提取、AES-256-GCM 加密存储与 codesign 重签
│   │   ├── store.rs           # SQLite (WAL) 持久化、IPA 版本清理与任务队列
│   │   ├── scheduler.rs       # 7 天无人值守续签状态机与并发防覆盖
│   │   ├── crypto.rs          # 本地密钥与 AES-256-GCM 加解密
│   │   └── backup.rs          # 口令加密 .asb 备份与恢复
│   └── autosign-cli/          # 命令行验活与调试工具
├── src-tauri/src/             # Tauri v2 桌面宿主
│   ├── lib.rs                 # 应用启动、单实例锁、关闭隐藏托盘与启动清理
│   ├── scheduler.rs           # 后台定时扫描与睡眠唤醒检测
│   ├── tray.rs                # 菜单栏模板图标与系统通知
│   └── commands/              # 按模块拆分的 IPC 命令（system / devices / apps / xcode）
└── ui/                        # Vue 3 + TypeScript + Element Plus 前端
    ├── pages/                 # 仪表盘 / 设备管理 / 签名身份 / 应用管理 / 任务中心 / 系统设置
    ├── components/            # 托管应用卡片、XcodeProjectPicker、各类部署/绑定/备份弹窗
    ├── composables/           # 全局桌面状态与事件同步
    └── utils/                 # 格式化与路径缩略工具
```

---

## CLI 验活命令

```sh
cargo run -p autosign-cli -- identities
cargo run -p autosign-cli -- profiles
cargo run -p autosign-cli -- devices --probe
cargo run -p autosign-cli -- preflight /path/to/app.ipa
```

---

## 安全与隐私护栏

- **不采集、不存储** Apple ID 密码，不使用任何第三方 Anisette 服务器。
- **绝不自动撤销**用户钥匙串或开发者账号中已有的签名证书。
- **绝不卸载** iOS 设备上已安装的应用，避免应用数据丢失。
- 仅在设备重启后尚未解锁（BFU）或离线时等待重试，不计入失败次数。
- 本地 SQLite 数据库、加密密钥与 `{hash}.enc` 文件均存储在 `~/Library/Application Support/` 下，仓库 `.gitignore` 已默认忽略所有敏感文件与构建产物。
