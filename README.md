<div align="center">

# ⚡ NITRO-BOOST // APEX N₂O COCKPIT

**零 Xcode · 零 Android Studio · 纯 Python 手写编译器打造的跨平台车载全息氮气加速座舱**

[![Live Showcase](https://img.shields.io/badge/🌐_项目介绍页-GitHub_Pages-00e5ff?style=for-the-badge)](https://tony-wang1992.github.io/nitro-boost-control/)
[![Release](https://img.shields.io/badge/📦_成品下载-v2.0.8-ff5526?style=for-the-badge)](https://github.com/tony-wang1992/nitro-boost-control/releases/latest)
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
| [`NitroApex-OS-v2.0.8-GS8.apk`](dist/android/NitroApex-OS-v2.0.8-GS8.apk) | v2.0.8 | `com.antigravity.nitroapex.gs8` | 传祺二代 GS8 ADiGO 车机 / Android 7.0–15.0 |
| [`NitroBoost-CTRL-v1.4.7-GS8.apk`](dist/android/NitroBoost-CTRL-v1.4.7-GS8.apk) | v1.4.7 | `com.antigravity.nitroboost.gs8` | 传祺二代 GS8 ADiGO 车机 / Android 7.0–15.0 |

### 📱 iOS 非越狱设备无 CarPlay 标准自签版（推荐免费 Apple ID / 普通证书自签）

| 文件名 | 版本 | Bundle ID | 说明 |
| :--- | :--- | :--- | :--- |
| [`NitroApex-OS-v2.0.8-NoCarPlay-Unsigned.ipa`](dist/NitroApex-OS-v2.0.8-NoCarPlay-Unsigned.ipa) | v2.0.8 | `com.antigravity.nitroapex.os.nocp` | 纯净无 CarPlay 场景与框架依赖，专为非越狱 iPhone/iPad 自签优化 |
| [`NitroBoost-CTRL-v1.4.7-NoCarPlay-Unsigned.ipa`](dist/NitroBoost-CTRL-v1.4.7-NoCarPlay-Unsigned.ipa) | v1.4.7 | `com.antigravity.nitroboost.ctrl.nocp` | 移除 CarPlay 场景声明与后台定位要求，支持 AltStore / Sideloadly / 爱思助手 / ESign |

### 🍎 iOS CarPlay 未签名版（适合具备 CarPlay 权限证书自签）

| 文件名 | 版本 | Bundle ID | 说明 |
| :--- | :--- | :--- | :--- |
| [`NitroApex-OS-v2.0.8-CarPlay-Unsigned.ipa`](dist/NitroApex-OS-v2.0.8-CarPlay-Unsigned.ipa) | v2.0.8 | `com.antigravity.nitroapex.os` | 预留 `0x8000` `__LINKEDIT` 防止自签闪退，含完整 CarPlay 场景 |
| [`NitroBoost-CTRL-v1.4.7-CarPlay-Unsigned.ipa`](dist/NitroBoost-CTRL-v1.4.7-CarPlay-Unsigned.ipa) | v1.4.7 | `com.antigravity.nitroboost.ctrl` | 兼容 iOS 14–18+，已修复 `UISceneDelegate` 协议校验 |

### 🔓 iOS 巨魔商店（TrollStore）与越狱版（内置 XML + DER 双格式 CarPlay 权限签名）

| 文件名 | 适用环境 |
| :--- | :--- |
| [`NitroApex-OS-v2.0.8-iPhoneX-TrollStore.tipa`](dist/jailbreak/NitroApex-OS-v2.0.8-iPhoneX-TrollStore.tipa) / [`NitroBoost-CTRL-v1.4.7-iPhoneX-TrollStore.tipa`](dist/jailbreak/NitroBoost-CTRL-v1.4.7-iPhoneX-TrollStore.tipa) | **TrollStore 巨魔商店** 直接安装（永久有效） |
| [`NitroApex-OS-v2.0.8-iPhoneX-JB.ipa`](dist/jailbreak/NitroApex-OS-v2.0.8-iPhoneX-JB.ipa) / [`NitroBoost-CTRL-v1.4.7-iPhoneX-JB.ipa`](dist/jailbreak/NitroBoost-CTRL-v1.4.7-iPhoneX-JB.ipa) | 越狱设备（AppSync Unified / Filza 安装） |
| [`NitroApex-OS-v2.0.8-iPhoneX-JB-rootless.deb`](dist/jailbreak/NitroApex-OS-v2.0.8-iPhoneX-JB-rootless.deb) / [`NitroBoost-CTRL-v1.4.7-iPhoneX-JB-rootless.deb`](dist/jailbreak/NitroBoost-CTRL-v1.4.7-iPhoneX-JB-rootless.deb) | **Rootless 无根越狱**（Dopamine / palera1n rootless） |
| [`NitroApex-OS-v2.0.8-iPhoneX-JB-rootful.deb`](dist/jailbreak/NitroApex-OS-v2.0.8-iPhoneX-JB-rootful.deb) / [`NitroBoost-CTRL-v1.4.7-iPhoneX-JB-rootful.deb`](dist/jailbreak/NitroBoost-CTRL-v1.4.7-iPhoneX-JB-rootful.deb) | **Rootful 有根越狱**（checkra1n / unc0ver / Taurine） |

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

1. **车机 U 盘安装（传祺二代 GS8 ADiGO 等）**：将 `NitroApex-OS-v2.0.8-GS8.apk` 拷贝至 FAT32 格式 U 盘，插入车机 USB 接口，通过车机文件管理器点击安装。
2. **ADB 命令行安装**：
   ```bash
   adb install -r dist/android/NitroApex-OS-v2.0.8-GS8.apk
   ```
3. 首次启动请允许定位权限以启用实时 GPS 车速联动。

### iOS 安装指南

- **非越狱设备（无 CarPlay，推荐）**：下载 `dist/*-NoCarPlay-Unsigned.ipa`，使用 **AltStore / Sideloadly / 爱思助手 / ESign / Feather** 导入免费个人 Apple ID 或普通证书直接签名安装，无 CarPlay 权限与场景干扰。
- **非越狱设备（含 CarPlay 证书自签）**：如拥有含 CarPlay 权限的开发者证书，可下载 `dist/*-CarPlay-Unsigned.ipa` 签名安装。
- **TrollStore 巨魔商店**：直接下载 `dist/jailbreak/*-TrollStore.tipa`，分享至 TrollStore 即可永久安装并自动激活 `com.apple.developer.carplay-maps` 权限。
- **越狱设备**：根据越狱类型（Rootless 或 Rootful）下载对应 `.deb`，使用 **Sileo / Zebra / Filza** 安装并注销桌面（Respring）。

---

## 📝 更新日志

### v2.0.8 / v1.4.7（2026-12-12）

**更新原因：**
在 **广汽传祺二代 GS8（ADiGO 14.6" 1920×1080）** 实车大屏测试中发现：
1. 车机内置旧版 Android WebView（Chromium < 88）不支持 CSS `aspect-ratio`、`inset` 与 Flex `gap`，导致中置全息双环仪表高度塌缩（圆环缩成一团与车速比例严重失调）、加速残影偏移错位、`KM/H` 与 `RPM` 粘连。
2. 原版右侧氮气加速主按钮高度偏小，行车过程中触控点击不够顺手。
3. 需支持自动识别各类车机屏幕分辨率与宽高比（16:9 / 16:10 / 4:3 / 21:9+ 带鱼屏等），实现整套座舱 UI 自动铺满与等比例自适应。

**更新内容：**
- **中置全息双环仪表 & 车速比例重构**：彻底移除 `aspect-ratio`、`inset`、`100dvh` 及 Flex `gap` 兼容隐患，改为实时测算中置区净尺寸并显式锁定表盘正圆宽高，按直径黄金比例联动缩放中心车速字号、挡位徽章与 `KM/H | RPM` 读数（1920×1080 车机下实测正圆表盘达 `619×619 px`，零错位、零裁切）。
- **氮气加速主控按钮大幅加大**：右侧主点火扳机升级为车机触控大按钮（1920×1080 下实测 `568×220 px`，高度提升超 2.2 倍），字号、发光与按压回弹同步强化。
- **全分辨率车机自动识别自适应引擎**：自动读取车机逻辑/物理分辨率与 DPR，动态重构三联屏列宽、缩放倍率与安全区边距，全面适配 16:9、16:10、4:3 与 21:9+ 超宽车机屏，并在底部状态栏（`AUTO` 徽章）与 ECU 启动日志中实时显示识别到的分辨率。

### v2.0.7 / v1.4.7（2026-12-09）

**更新原因：**
在 **iPhone X（A11 + 3x 屏幕 + WKWebView）** 长时间运行测试中，机身发热量偏高。经定位主要源于 60fps 每帧重建 SVG 弧线路径 + `drop-shadow` 离屏模糊、`2.5x` 高分辨率全屏背景 Canvas 逐粒子独立 `stroke()`、气瓶 `background-position` 动画持续触发主线程 Repaint、以及每帧无差别 DOM/Layout 写入与 AudioContext 常驻。

**更新内容：**
- **无损降温渲染管线重构**：SVG 双环改用预建弧线 + `stroke-dashoffset` 与零滤镜光晕弧；全屏背景 Canvas 降采样至 `1.25x` 并合批绘制（单帧 Draw Call 从 110+ 降至 ~10）；示波器按需重绘；气泡与进度条全面迁移至纯 GPU `translate3d` / `scaleX`；加入全量 DOM 脏检查、60/30fps 智能自适应帧率、后台暂停与 WebAudio 空闲自动休眠。
- **全平台成品包完整版本号命名与升版**：APEX 座舱统一升级至 **v2.0.7（build 207）**，CTRL 控制台统一升级至 **v1.4.7（build 147）**，全部 14 个安装包文件名同步采用完整版本号（`v2.0.7` / `v1.4.7`）命名并通过校验。

### v2.0.6 / v1.4.6（2026-12-09）

**更新原因：**
1. 在 **iPhone X（iOS 16.7.15）** 连接 CarPlay 实机测试中，未连接 CarPlay 时 App 打开正常，一旦连接 CarPlay 立即闪退。通过实机崩溃日志与运行时探针定位到 `-[CPTemplateApplicationScene initWithSession:connectionOptions:]` → `-[UIScene initWithSession:connectionOptions:]`（`UIScene.m:386`）触发 `SIGABRT` 断言：
   `representation's delegateClass must conform to UISceneDelegate protocol`。
   根因在于 `CarPlay.framework` 自身未实现 `CPTemplateApplicationSceneDelegate`，运行时 `objc_getProtocol("CPTemplateApplicationSceneDelegate")` 返回 `NULL`，导致 `NitroCarPlaySceneDelegate` 跳过协议注册而缺失 `UISceneDelegate` 遵循声明。
2. 普通**非越狱设备**使用免费 Apple ID 或常规证书自签时无法签发 CarPlay 权限，需要一套剔除 CarPlay 场景声明与框架依赖的纯净标准版本，避免自签工具校验受阻或连接车机时产生无权限场景冲突。

**更新内容：**
- **彻底修复 CarPlay 连接闪退**：在 `build_carplay_ipas.py` 中为 `NitroCarPlaySceneDelegate`（以及 `NitroPhoneSceneDelegate`、`NitroExternalSceneDelegate`）显式绑定运行时常驻的 `UISceneDelegate` 协议，经 iPhone X + CarPlay 实机验证完美启动运行。
- **新增非越狱设备无 CarPlay 标准自签版**：新增 `NitroApex-OS-v2.0-NoCarPlay-Unsigned.ipa` 与 `NitroBoost-CTRL-v1.4-NoCarPlay-Unsigned.ipa`，移除 `CarPlay.framework` 弱链接、`CPTemplateApplicationSceneSessionRoleApplication` 场景配置与 `MKDirectionsApplicationSupportedModes`，专为非越狱 iPhone/iPad 自签优化。
- **全平台版本号同步与 App 内标注**：APEX 座舱统一升级至 **v2.0.6（build 206）**，CTRL 控制台统一升级至 **v1.4.6（build 146）**，同步更新 HTML 界面顶部标题、ECU 启动日志、iOS `Info.plist`、越狱 `.deb`/`.tipa`、Android `.apk` 及在线演示页（`dist/` 共 14 个成品包全部通过校验）。

### v2.0.5 / v1.4.5（2026-12-08）

**更新原因：**
在 **iPhone X（iOS 16.7.15 + Dopamine 无根越狱 + CarPlay）** 实机连接调试中发现三个影响使用的关键问题：
1. 系统服务未识别手写 Ad-Hoc 签名中的 `com.apple.developer.carplay-maps` 权限，导致 App 只能经由 CarBridge 桥接并在 SpringBoard（`SBSceneView _updateReferenceSize:andOrientation:`）触发 `SIGABRT` 崩溃；
2. 越狱包安装到 `/var/jb/Applications/` 后缺少 `com.apple.private.security.container-required` 容器权限，内核拦截写入 `Library/WebKit` 导致 `WKWebView` 渲染进程无法拉起、进入黑屏；
3. 前端缩放舞台在 CarPlay 车机视口比例下误触发 `rotate(90deg)`，导致中控屏画面倒转 90° 而非正常横屏显示。

**更新内容：**
- **修复 CarPlay 中控画面旋转 90°**：`nitro-apex-cockpit.html` 与 `index.html` 的 `fitStage()` 检测到 CarPlay 屏幕或原生 iOS WebView 环境时禁用 `rotate(90deg)`，中控始终保持正常水平横屏自适应。
- **修复越狱版进入黑屏 & 原生 CarPlay 权限生效**：`build_jailbreak_packages.py` 补充 `com.apple.private.security.container-required = true` 容器权限，并在 `.deb` 的 `postinst` 中自动调用设备原生 `ldid` 重签与 `uicache` 刷新，使 iOS LaunchServices 完整识别 `com.apple.developer.carplay-maps` 与 WebKit 沙盒容器（越狱设备安装 `.deb` 后建议在 CarBridge 中关闭本应用桥接，直接走原生 CarPlay 通道）。
- **版本号同步与 App 内标注**：APEX 座舱更新至 **v2.0.5（build 205）**，CTRL 控制台更新至 **v1.4.5（build 145）**，并在两款 App 顶部栏与 ECU 启动日志内直接显示完整版本号；同步重新编译并校验 `dist/` 下全部 12 个安装包及在线演示页。

---

## 📄 License

本项目基于 [MIT License](LICENSE) 开源。
