<div align="center">

# ⚡ NITRO-BOOST // APEX N₂O COCKPIT

**零 Xcode · 零 Android Studio · 纯 Python 手写编译器打造的跨平台车载全息氮气加速座舱**

[![Live Showcase](https://img.shields.io/badge/🌐_项目介绍页-GitHub_Pages-00e5ff?style=for-the-badge)](https://tony-wang1992.github.io/nitro-boost-control/)
[![Release](https://img.shields.io/badge/📦_成品下载-v2.0.4-ff5526?style=for-the-badge)](https://github.com/tony-wang1992/nitro-boost-control/releases/latest)
[![iOS CarPlay](https://img.shields.io/badge/iOS_14--18+-CarPlay_%7C_TrollStore_%7C_JB-00ffb2?style=for-the-badge&logo=apple&logoColor=white)](#ios-安装指南)
[![Android APK](https://img.shields.io/badge/Android_7--15-GS8_车机_%7C_v1+v2_签名-3DDC84?style=for-the-badge&logo=android&logoColor=white)](#android-安装指南)
[![License: MIT](https://img.shields.io/badge/License-MIT-ffc233?style=for-the-badge)](LICENSE)

[**🌐 在线介绍页**](https://tony-wang1992.github.io/nitro-boost-control/) ·
[**🚀 在线体验 v1.4**](https://tony-wang1992.github.io/nitro-boost-control/demo-v1.html) ·
[**🔥 在线体验 v2.0 APEX**](https://tony-wang1992.github.io/nitro-boost-control/demo-v2.html) ·
[**⬇️ 下载 IPA / APK**](https://github.com/tony-wang1992/nitro-boost-control/releases/latest)

</div>

---

## ✨ 项目简介

**Nitro Boost Control** 是一套面向智能车机与移动端的赛博超跑风格 **N₂O 氮气加速全息座舱系统**，包含两个完整世代的 UI 座舱以及一套 **完全不依赖 Xcode / Android SDK / Gradle** 的纯 Python 原生二进制构建工具链：

- **纯 Python ARM64 汇编器 + iOS Mach-O 64 位链接器**（[`build_carplay_ipas.py`](build_carplay_ipas.py)）：从零生成原生 ARM64 iOS 可执行文件与 CarPlay `.ipa`，支持自签、巨魔商店（TrollStore）与 rootful / rootless 越狱（`.deb`）。
- **纯 Python Dalvik DEX v035 编译器 + AXML/ARSC 打包器 + APK v1/v2 签名器**（[`build_android_apks.py`](build_android_apks.py)）：从零编译 `classes.dex`、二进制 `AndroidManifest.xml` 与 `resources.arsc`，并完成 JAR v1 + RSA-2048 v2 双重签名，专为 **广汽传祺二代 GS8（14.6" 1920×1080 ADiGO 车机）** 与 Android 7.0–15.0 设备深度优化。

---

## 🎛️ 双版本座舱对比

| 特性 | **NITRO-BOOST CTRL v1.4** (`index.html`) | **APEX N₂O PROPULSION OS v2.0** (`nitro-apex-cockpit.html`) |
| :--- | :--- | :--- |
| **定位** | 经典赛博氮气加速控制台 | 次世代超跑全息氮气座舱 OS |
| **视觉主题** | 深空暗场 HUD、多霓虹配色主题 | 深空黑钛全息座舱、超增压烈焰动效 |
| **显示适配** | 横屏锁定、安全区自适应 | 14.6" 车机大屏 / CarPlay / 手机横屏深度调优 |
| **原生交互** | 全屏沉浸式 WebView + WebAudio 引擎音效 + GPS 车速 | 全屏沉浸式 WebView + 常亮唤醒 + GPS 定位自动授权 |
| **在线预览** | [点击体验 v1.4](https://tony-wang1992.github.io/nitro-boost-control/demo-v1.html) | [点击体验 v2.0](https://tony-wang1992.github.io/nitro-boost-control/demo-v2.html) |

---

## 📦 成品包下载（IPA / TIPA / DEB / APK）

所有成品包均位于 [`dist/`](dist/) 目录，并同步发布在 [GitHub Releases](https://github.com/tony-wang1992/nitro-boost-control/releases/latest)：

### 🤖 Android 车机 / 手机（已完整 v1 + v2 签名，直接安装）

| 文件名 | 版本 | 包名 | 适用设备 |
| :--- | :--- | :--- | :--- |
| [`NitroApex-OS-v2.0-GS8.apk`](dist/android/NitroApex-OS-v2.0-GS8.apk) | v2.0.4 | `com.antigravity.nitroapex.gs8` | 传祺二代 GS8 ADiGO 车机 / Android 7.0–15.0 |
| [`NitroBoost-CTRL-v1.4-GS8.apk`](dist/android/NitroBoost-CTRL-v1.4-GS8.apk) | v1.4.4 | `com.antigravity.nitroboost.gs8` | 传祺二代 GS8 ADiGO 车机 / Android 7.0–15.0 |

### 🍎 iOS CarPlay 未签名版（适合 ESign / Feather / Sideloadly / AltStore / 爱思助手自签）

| 文件名 | 版本 | Bundle ID | 说明 |
| :--- | :--- | :--- | :--- |
| [`NitroApex-OS-v2.0-CarPlay-Unsigned.ipa`](dist/NitroApex-OS-v2.0-CarPlay-Unsigned.ipa) | v2.0.0 | `com.antigravity.nitroapex.os` | 预留 `0x8000` `__LINKEDIT` 防止自签闪退 |
| [`NitroBoost-CTRL-v1.4-CarPlay-Unsigned.ipa`](dist/NitroBoost-CTRL-v1.4-CarPlay-Unsigned.ipa) | v1.4.0 | `com.antigravity.nitroboost.ctrl` | 兼容 iOS 14–18+ 自签工具 |

### 🔓 iOS 巨魔商店（TrollStore）与越狱版（内置 XML + DER 双格式 CarPlay 权限签名）

| 文件名 | 适用环境 |
| :--- | :--- |
| [`NitroApex-OS-v2.0-iPhoneX-TrollStore.tipa`](dist/jailbreak/NitroApex-OS-v2.0-iPhoneX-TrollStore.tipa) / [`NitroBoost-CTRL-v1.4-iPhoneX-TrollStore.tipa`](dist/jailbreak/NitroBoost-CTRL-v1.4-iPhoneX-TrollStore.tipa) | **TrollStore 巨魔商店** 直接安装（永久有效） |
| [`NitroApex-OS-v2.0-iPhoneX-JB.ipa`](dist/jailbreak/NitroApex-OS-v2.0-iPhoneX-JB.ipa) / [`NitroBoost-CTRL-v1.4-iPhoneX-JB.ipa`](dist/jailbreak/NitroBoost-CTRL-v1.4-iPhoneX-JB.ipa) | 越狱设备（AppSync Unified / Filza 安装） |
| [`NitroApex-OS-v2.0-iPhoneX-JB-rootless.deb`](dist/jailbreak/NitroApex-OS-v2.0-iPhoneX-JB-rootless.deb) / [`NitroBoost-CTRL-v1.4-iPhoneX-JB-rootless.deb`](dist/jailbreak/NitroBoost-CTRL-v1.4-iPhoneX-JB-rootless.deb) | **Rootless 无根越狱**（Dopamine / palera1n rootless） |
| [`NitroApex-OS-v2.0-iPhoneX-JB-rootful.deb`](dist/jailbreak/NitroApex-OS-v2.0-iPhoneX-JB-rootful.deb) / [`NitroBoost-CTRL-v1.4-iPhoneX-JB-rootful.deb`](dist/jailbreak/NitroBoost-CTRL-v1.4-iPhoneX-JB-rootful.deb) | **Rootful 有根越狱**（checkra1n / unc0ver / Taurine） |

---

## 🏗️ 纯 Python 零依赖编译架构

```mermaid
flowchart LR
    HTML["index.html / nitro-apex-cockpit.html\n(HTML5 + CSS3 + WebAudio + GPS)"]

    subgraph IOS["iOS & CarPlay 工具链 (无需 macOS / Xcode)"]
        ARM["Arm64Asm\n纯 Python ARM64 汇编器"]
        MACHO["Mach-O 64 Linker\nObjC 运行时 + WKWebView + CarPlay"]
        SIGN["Ad-Hoc CodeSign\nCodeDirectory v2.4 + XML/DER Entitlements"]
        IPA_OUT["Unsigned .ipa\nTrollStore .tipa\nRootful / Rootless .deb"]
        ARM --> MACHO --> SIGN --> IPA_OUT
    end

    subgraph AND["Android 工具链 (无需 JDK / Android SDK)"]
        DEX["DEX v035 Compiler\nMainActivity + GeoChromeClient"]
        AXML["Binary AXML & ARSC\n4字节对齐 + 沉浸横屏 + 常亮"]
        APKSIGN["APK v1 + v2 Signer\nJAR SHA-256 + RSA-2048"]
        APK_OUT["Signed GS8 .apk"]
        DEX --> AXML --> APKSIGN --> APK_OUT
    end

    HTML --> MACHO
    HTML --> AXML
```

---

## 📂 仓库源码结构

```text
nitro-boost-control/
├── index.html                      # NITRO-BOOST CTRL v1.4 座舱前端源码
├── nitro-apex-cockpit.html         # APEX N₂O OS v2.0 全息座舱前端源码
├── build_carplay_ipas.py           # 纯 Python ARM64 汇编器 + iOS Mach-O / CarPlay IPA 编译器
├── build_jailbreak_packages.py     # iOS Ad-Hoc 签名器 + TrollStore(.tipa) / 越狱(.deb) 打包器
├── build_android_apks.py           # 纯 Python Dalvik DEX + AXML/ARSC + APK v1/v2 签名编译器
├── verify_ipas.py                  # iOS Mach-O / IPA 结构完整性校验脚本
├── verify_apks.py                  # Android DEX / ZIP 对齐 / v1+v2 签名校验脚本
├── patch_v2_landscape.py           # v2 座舱横屏布局补丁脚本
├── dist/
│   ├── CarPlay-Entitlements.plist  # CarPlay 权限描述文件
│   ├── *.ipa                       # iOS 未签名 CarPlay IPA
│   ├── android/*.apk               # Android 已签名车机 APK
│   └── jailbreak/*                 # 巨魔商店 .tipa & 越狱 .ipa / .deb
└── docs/                           # GitHub Pages 介绍页与在线互动演示
```

---

## 🛠️ 从源码自行构建

仅需 **Python 3.10+**，无需安装 Xcode、macOS、Android Studio 或 JDK：

```bash
# 1. 克隆仓库
git clone https://github.com/tony-wang1992/nitro-boost-control.git
cd nitro-boost-control

# 2. 安装 Python 依赖（仅 Android APK 签名需要 cryptography）
pip install -r requirements.txt

# 3. 构建 iOS CarPlay 未签名 IPA
python build_carplay_ipas.py
python verify_ipas.py

# 4. 构建 iOS 巨魔商店 (.tipa) 与越狱版 (.ipa / .deb)
python build_jailbreak_packages.py

# 5. 构建并自动生成本地密钥签名 Android APK（v1 + v2）
python build_android_apks.py
python verify_apks.py
```

> **安全说明**：`build_android_apks.py` 在本地构建时会自动生成签名密钥对（`*.key.pem` / `*.cert.pem`）。本仓库已通过 `.gitignore` 严格忽略所有私钥文件，请勿将个人签名私钥提交至公开仓库。

---

## 📲 安装指南

### Android 安装指南

1. **车机 U 盘安装（传祺二代 GS8 ADiGO 等）**：将 `NitroApex-OS-v2.0-GS8.apk` 拷贝至 FAT32 格式 U 盘，插入车机 USB 接口，通过车机文件管理器点击安装。
2. **ADB 命令行安装**：
   ```bash
   adb install -r dist/android/NitroApex-OS-v2.0-GS8.apk
   ```
3. 首次启动请允许定位权限以启用实时 GPS 车速联动。

### iOS 安装指南

- **非越狱设备（自签）**：下载 `dist/*-CarPlay-Unsigned.ipa`，使用 **ESign / Feather / Sideloadly / AltStore / 爱思助手** 导入个人或企业证书签名安装。
- **TrollStore 巨魔商店**：直接下载 `dist/jailbreak/*-TrollStore.tipa`，分享至 TrollStore 即可永久安装并自动激活 `com.apple.developer.carplay-maps` 权限。
- **越狱设备**：根据越狱类型（Rootless 或 Rootful）下载对应 `.deb`，使用 **Sileo / Zebra / Filza** 安装并注销桌面（Respring）。

---

## 📄 License

本项目基于 [MIT License](LICENSE) 开源。
