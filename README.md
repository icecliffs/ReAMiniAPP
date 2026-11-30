# NextWQ

QQ / 微信小程序攻击面分析工具（Windows 桌面应用）。

NextWQ 读取本机 QQNT（新版 QQ）缓存下来的小程序安装包，对每个小程序做**纯本地静态分析**：提取 API 调用、网络请求 URL、敏感信息、申请的权限，并给出风险评分。全程不联网上传任何数据。

## 工作原理

QQ 客户端运行小程序时，会把小程序包解压缓存在本地目录（通常为 `%APPDATA%\QQEX\miniapp`），其中包含：

| 缓存内容 | 说明 |
|---|---|
| `temps/miniapp_src/<appId>_<版本>_<hash>/` | 解包后的小程序源码（`app-config.json` + `app-service.js`） |
| `temps/miniapp_icons/` | 小程序图标缓存 |
| `fetchData/<appId>/` | 小程序网络请求的落盘数据 |
| `auth/`、`ls/`、`fs/` | 鉴权数据、本地存储、私有文件系统 |

NextWQ 会自动定位这些目录并逐个小程序分析 `app-config.json` 与 `app-service.js`，不需要手机、不需要 root、不需要登录。

## 环境要求

- Windows 10 / 11
- 本机安装过 QQNT（新版 QQ）并使用过若干小程序（这样才有缓存可扫）
- 源码运行需要 Python ≥ 3.10

## 快速开始

### 方式一：直接下载 exe（推荐普通用户）

1. 到 [Releases](https://github.com/icecliffs/ReAMiniAPP/releases) 下载 `NextWQ-Portable.zip`；
2. 解压到任意目录；
3. 双击 `NextWQ.exe` 运行（首次启动需要初始化界面引擎，**等 3~10 秒**窗口才会出现，属正常现象）；
4. 启动后会自动扫描，右上角状态显示「完成 · 发现 N 个小程序」即扫描结束。

### 方式二：源码运行

```bash
pip install -r requirements.txt
python main.py
```

## 详细使用说明

### 1. 界面布局

- **右侧栏「缓存小程序」**：扫描发现的所有小程序列表，点击任意一个即可查看分析结果；顶部数字为发现总数。
- **左栏「基本信息」**：选中小程序的图标、AppID、版本、包体积、页面数、API/URL/敏感信息/权限统计，以及特性标记（Skyline、LazyLoad、Debug 等）。
- **左栏「扫描路径」**：显示自动识别到的 QQNT 安装目录与数据目录，也可以手动添加路径。
- **中间详情区**：六个标签页，见下。

### 2. 六个分析标签页

| 标签页 | 内容 |
|---|---|
| **API 调用** | 小程序代码里调用的 wx./qq. API 清单，按次数排序，附调用上下文代码片段 |
| **URL** | 从代码中提取的全部网络请求地址，按 API / CDN / 文档 / 腾讯系 / 其他 分类 |
| **敏感数据** | 硬编码的 Access Token、API Key、密钥、手机号、邮箱、IP、JWT、数据库连接串等（原始值 + 脱敏值） |
| **权限** | 小程序声明的 scope 权限与 requiredPrivateInfos，附风险说明 |
| **本地存储** | fetchData / auth / LocalStorage / FileSystem 四个数据区的文件与内容预览 |
| **原始配置** | `app-config.json` 原文，可直接复制 |

### 3. 扫描不到小程序？

如果自动扫描结果为空：

1. 确认本机登录过新版 QQ 并**实际打开过小程序**（老版 QQ 没有小程序缓存）；
2. 在左栏「扫描路径」粘贴你的 QQ 小程序数据目录后回车，常见位置：
   - `%APPDATA%\QQEX\miniapp`（默认）
   - 自定义安装位置下的 `QQEX\miniapp`
3. 也可以直接选择 QQ 的安装目录（含 `QQ.exe` 的那个），工具会自动关联其数据目录。

> 小技巧：在文件资源管理器地址栏输入 `%APPDATA%` 可快速打开 Roaming 目录。

### 4. 复制结果

- 点击任意表格单元格即可复制该单元格内容；
- 点击右上角「复制全部」可复制当前标签页整表（TSV 格式，可直接粘贴进 Excel）；
- 「原始配置」页的 JSON 支持选中复制与一键复制。

## 常见问题（FAQ）

**Q：双击 exe 没反应？**
A：窗口出现前需要初始化界面引擎，通常等待 3~10 秒；请耐心等窗口出现。旧版本启动时窗口是隐藏的、更没有反馈，现已改为启动即显示窗口——请更新到最新 Release。

**Q：启动报 "Failed to execute script 'main'" / SSL 证书错误？**
A：旧版本在部分机器上（代理 / 安全软件改写证书链）会因缺 CA 根证书闪退。最新版本已内置 certifi 根证书修复该问题；若仍闪退，请把 exe 旁边生成的 `NextWQ-crash.log` 内容附在 issue 里反馈。

**Q：扫描很慢？**
A：QQ 安装在非常规位置且 QQ 未运行时，工具会退化为全盘搜索，耗时较长。把 QQ 加入常用安装位置，或在「扫描路径」手动指定目录可显著加快。

**Q：数据会上传吗？**
A：不会。所有分析均在本机完成，程序不包含任何联网上传逻辑（仅打包环境内的依赖自身可能检查更新）。

## 打包（开发者）

### 便携版（推荐，一个 zip 发给别人）

```powershell
.\pack.ps1
```

产物：
- `dist\NextWQ\` — 解压即用文件夹
- `dist\NextWQ-Portable.zip` — 单个压缩包，发给他人解压后运行 `NextWQ.exe`

### 安装包（单个 Setup.exe）

需先安装 [Inno Setup](https://jrsoftware.org/isinfo.php)，再执行：

```powershell
flet build windows
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\NextWQ.iss
```

产物：`dist\NextWQ-Setup.exe`

### 图标

将应用图标放在 `assets\` 目录（已配置 `icon.ico` / `icon.png`），重新打包后 exe 会带上图标。

若出现 `No target "miniqq_detect"` 等 CMake 错误，先清理缓存再打包：

```powershell
flet build windows --clear-cache
```

## 目录结构

```
├── main.py          # Flet 桌面 GUI（界面构建、扫描调度、结果展示）
├── scanner.py       # QQNT 路径定位 + 小程序缓存扫描
├── parser.py        # 小程序包静态分析（API/URL/敏感信息/权限/风险评分）
├── icons/           # 应用图标与 UI 图标常量
├── assets/          # 应用图标资源
├── installer/       # Inno Setup 安装包脚本
├── pack.ps1         # Windows 便携版打包脚本
├── pyproject.toml   # 项目元数据与 Flet 打包配置
└── requirements.txt # Python 依赖
```

## 免责声明

本项目仅用于**安全研究与授权测试**，请勿用于任何非法用途。分析对象仅限本机缓存数据，使用者需自行承担滥用风险。

## 版权

© Gh0xE9（纵观深信）
