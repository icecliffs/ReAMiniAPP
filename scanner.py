"""QQNT 路径定位与小程序缓存扫描模块。

包含三个部分：
    - :func:`resolve_custom_path`      : 把用户选择的目录解析为安装路径/数据路径
    - :class:`QQPathScanner`           : 自动定位 QQNT 安装目录与用户数据目录
    - :class:`MiniAppScanner`          : 在数据目录中枚举已缓存的小程序包

小程序缓存目录约定（QQNT）：
    temps/miniapp_src/<appId>_<version>_<hash>/   解包后的小程序源码
    temps/miniapp_pkgs/                           未解包的小程序包
    temps/miniapp_icons/                          小程序图标缓存
    fetchData/<appId>/                            网络请求落盘数据
    msf/log/*.qqxlog                              运行日志
"""

import os
import sys
import json
import subprocess
import winreg
from pathlib import Path
from typing import Optional


def _is_qqnt_install(path: str) -> bool:
    """判断目录是否为 QQNT 安装目录（含 QQ.exe 与 versions/）。"""
    return (
        os.path.isfile(os.path.join(path, "QQ.exe"))
        and os.path.isdir(os.path.join(path, "versions"))
    )


def _is_miniapp_data_root(path: str) -> bool:
    """判断目录是否为小程序数据根目录（依据特征子目录判断）。"""
    markers = (
        os.path.join("temps", "miniapp_src"),
        os.path.join("temps", "miniapp_pkgs"),
        "fetchData",
        os.path.join("msf", "log"),
    )
    return any(os.path.isdir(os.path.join(path, marker)) for marker in markers)


def resolve_custom_path(path: str) -> dict:
    """将用户选择的目录解析为 QQ 安装路径和小程序数据路径。

    返回 ``{"install_path": str|None, "data_paths": [str]}``。
    支持直接选安装目录、数据根目录，或其任意上层目录（自动向下探测）。
    """
    path = os.path.normpath(path.strip().strip('"'))
    result: dict = {"install_path": None, "data_paths": []}
    if not os.path.isdir(path):
        return result

    # 选中的目录本身就是 QQNT 安装目录
    if _is_qqnt_install(path):
        result["install_path"] = path

    # 选中的目录本身就是数据根目录
    if _is_miniapp_data_root(path):
        result["data_paths"].append(path)

    # 常见的一层嵌套结构：xxx/miniapp、xxx/QQEX/miniapp 等
    nested_candidates = [
        os.path.join(path, "miniapp"),
        os.path.join(path, "QQEX", "miniapp"),
        os.path.join(path, "Data", "QQEX", "miniapp"),
    ]
    for candidate in nested_candidates:
        if os.path.isdir(candidate) and _is_miniapp_data_root(candidate):
            result["data_paths"].append(candidate)

    # 若是安装目录，再按安装目录的惯例结构探测数据目录
    if result["install_path"]:
        for rel in ("QQEX/miniapp", "Data/QQEX/miniapp", "UserData/QQEX/miniapp"):
            candidate = os.path.join(path, *rel.split("/"))
            if _is_miniapp_data_root(candidate):
                result["data_paths"].append(candidate)

    # 兜底：遍历一级子目录，识别 QQEX/QQ/Tencent 等命名
    try:
        for name in os.listdir(path):
            full = os.path.join(path, name)
            if not os.path.isdir(full):
                continue
            if _is_miniapp_data_root(full):
                result["data_paths"].append(full)
                continue
            if name.lower() in ("qqex", "qq", "tencent"):
                miniapp = os.path.join(full, "miniapp")
                if _is_miniapp_data_root(miniapp):
                    result["data_paths"].append(miniapp)
    except OSError:
        pass

    # 去重并保持顺序
    result["data_paths"] = list(dict.fromkeys(result["data_paths"]))
    return result


class QQPathScanner:
    """自动定位 QQNT 安装目录、版本目录与用户数据目录。"""

    # 依次探测的常见安装路径
    COMMON_INSTALL_PATHS = [
        r"E:\QQNT",
        r"D:\QQNT",
        r"C:\Program Files\QQNT",
        r"C:\Program Files (x86)\QQNT",
        r"C:\QQNT",
    ]

    # 版本目录内小程序运行时资源的相对路径
    VERSION_RESOURCE_PATH = "resources/app/miniapp"

    def __init__(self):
        self.qqnt_install_path: Optional[str] = None      # QQNT 安装根目录
        self.qqnt_versions_path: Optional[str] = None     # versions 目录
        self.miniapp_runtime_path: Optional[str] = None   # 小程序运行时目录
        self.user_data_paths: list[str] = []              # 小程序数据目录
        self.qq_roaming_paths: list[str] = []             # QQ 相关漫游目录
        self.tencent_qqnt_path: Optional[str] = None      # AppData/Tencent/QQNT

    def scan_all(self, extra_install_paths: list[str] | None = None) -> dict:
        """执行完整扫描，返回包含全部定位结果的报告字典。"""
        self._find_qqnt_install(extra_install_paths or [])
        self._find_user_data()
        self._find_tencent_dirs()
        return self.get_report()

    def _set_install_path(self, install_path: str):
        """记录安装路径，并在 versions 里找最新版的小程序运行时。"""
        self.qqnt_install_path = install_path
        versions_path = os.path.join(install_path, "versions")
        if not os.path.isdir(versions_path):
            return
        self.qqnt_versions_path = versions_path
        # 版本号字符串倒序排序，取第一个包含 miniapp 运行时的版本
        versions = sorted(os.listdir(versions_path), reverse=True)
        for ver in versions:
            miniapp_runtime = os.path.join(versions_path, ver, self.VERSION_RESOURCE_PATH)
            if os.path.isdir(miniapp_runtime):
                self.miniapp_runtime_path = miniapp_runtime
                break

    def _find_qqnt_install(self, extra_install_paths: list[str] | None = None):
        """按优先级定位 QQNT 安装目录：手动路径 → 注册表 → 进程 → 常见路径 → 全盘。"""
        # 1) 用户手动指定的安装路径优先
        for raw_path in extra_install_paths or []:
            path = os.path.normpath(raw_path)
            if _is_qqnt_install(path):
                self._set_install_path(path)
                return

        # 2) 读注册表（HKLM / HKCU，含 32 位视图）
        try:
            for root in [winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER]:
                for subkey in [
                    r"SOFTWARE\Tencent\QQNT",
                    r"SOFTWARE\WOW6432Node\Tencent\QQNT",
                    r"SOFTWARE\Tencent\QQ",
                ]:
                    try:
                        key = winreg.OpenKey(root, subkey)
                        install_path, _ = winreg.QueryValueEx(key, "Install")
                        if install_path and os.path.isdir(install_path):
                            self.qqnt_install_path = install_path
                            break
                    except (FileNotFoundError, OSError):
                        continue
                if self.qqnt_install_path:
                    break
        except Exception:
            pass

        # 3) 从运行中的 QQ.exe 进程反查
        if not self.qqnt_install_path:
            self._find_from_process()

        # 4) 常见固定安装路径
        if not self.qqnt_install_path:
            for path in self.COMMON_INSTALL_PATHS:
                if os.path.isdir(path) and os.path.exists(os.path.join(path, "QQ.exe")):
                    self.qqnt_install_path = path
                    break

        # 5) 最后才做全盘搜索（较慢）
        if not self.qqnt_install_path:
            self.qqnt_install_path = self._search_drives()

        if self.qqnt_install_path:
            self._set_install_path(self.qqnt_install_path)

    def _find_from_process(self):
        """从正在运行的 QQ.exe 进程反查安装路径。

        新版 Windows 11 已移除 wmic，因此先尝试 wmic，失败后改用
        PowerShell CIM 查询兜底，避免白白落进缓慢的全盘搜索
        （对应 issue #2 中"启动很慢"的反馈）。
        """
        commands = [
            # 旧版 Windows 自带的 wmic
            ['wmic', 'process', 'where', 'name="QQ.exe"', 'get', 'ExecutablePath'],
            # 新版 Win11 的替代方案
            [
                'powershell', '-NoProfile', '-NonInteractive', '-Command',
                "Get-CimInstance Win32_Process -Filter \"Name='QQ.exe'\" "
                "| Select-Object -ExpandProperty ExecutablePath",
            ],
        ]
        for cmd in commands:
            try:
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=5,
                )
                for line in result.stdout.splitlines():
                    line = line.strip()
                    if line and os.path.isfile(line):
                        parent = os.path.dirname(line)
                        if os.path.exists(os.path.join(parent, "versions")):
                            self.qqnt_install_path = parent
                            return
            except Exception:
                # wmic 不存在 / PowerShell 超时等，继续尝试下一种方式
                continue

    def _search_drives(self) -> Optional[str]:
        """全盘搜索 QQNT 安装目录（限制目录深度为 3 层以内）。"""
        drives = ["E:\\", "D:\\", "C:\\", "F:\\", "G:\\", "H:\\", "I:\\", "J:\\", "K:\\", "L:\\", "M:\\", "N:\\", "O:\\", "P:\\", "Q:\\", "R:\\", "S:\\", "T:\\", "U:\\", "V:\\", "W:\\", "X:\\", "Y:\\", "Z:\\"]
        for drive in drives:
            if not os.path.exists(drive):
                continue
            for root, dirs, _ in os.walk(drive):
                depth = root[len(drive):].count(os.sep)
                # 超过 3 层深就不再下探，控制扫描耗时
                if depth > 3:
                    dirs.clear()
                    continue
                if _is_qqnt_install(root):
                    return root
                if "QQNT" in dirs:
                    candidate = os.path.join(root, "QQNT")
                    if _is_qqnt_install(candidate):
                        return candidate
        return None

    def _find_user_data(self):
        """从环境变量定位的用户目录中收集小程序数据路径。"""
        appdata = os.environ.get("APPDATA", "")
        local_appdata = os.environ.get("LOCALAPPDATA", "")

        # 小程序核心数据目录：AppData/Roaming/QQEX/miniapp
        qqex_miniapp = os.path.join(appdata, "QQEX", "miniapp")
        if os.path.isdir(qqex_miniapp):
            self.user_data_paths.append(qqex_miniapp)

        # QQ 漫游数据
        qq_roaming = os.path.join(appdata, "QQ")
        if os.path.isdir(qq_roaming):
            self.qq_roaming_paths.append(qq_roaming)

        # Tencent/QQNT 目录
        tencent_qqnt = os.path.join(appdata, "Tencent", "QQNT")
        if os.path.isdir(tencent_qqnt):
            self.tencent_qqnt_path = tencent_qqnt

        # Wmpvp 相关缓存目录
        wmpvp = os.path.join(appdata, "Wmpvp")
        if os.path.isdir(wmpvp):
            self.user_data_paths.append(wmpvp)

        # 临时目录中的小程序运行时文件/图片缓存
        wmpf_files = os.path.join(local_appdata, "Temp", "wmpf_files")
        if os.path.isdir(wmpf_files):
            self.user_data_paths.append(wmpf_files)
        wmpf_images = os.path.join(local_appdata, "Temp", "wmpf_images")
        if os.path.isdir(wmpf_images):
            self.user_data_paths.append(wmpf_images)

    def _find_tencent_dirs(self):
        """收集 AppData/Tencent 与 文档/Tencent Files 下的 QQ 目录。"""
        appdata = os.environ.get("APPDATA", "")
        tencent = os.path.join(appdata, "Tencent")
        if os.path.isdir(tencent):
            for subdir in os.listdir(tencent):
                full = os.path.join(tencent, subdir)
                if os.path.isdir(full) and "QQ" in subdir:
                    if full not in self.qq_roaming_paths:
                        self.qq_roaming_paths.append(full)

        documents = os.path.join(os.environ.get("USERPROFILE", ""), "Documents")
        tencent_files = os.path.join(documents, "Tencent Files")
        if os.path.isdir(tencent_files):
            self.qq_roaming_paths.append(tencent_files)

    def get_report(self) -> dict:
        """返回全部扫描定位结果。"""
        return {
            "qqnt_install_path": self.qqnt_install_path,
            "qqnt_versions_path": self.qqnt_versions_path,
            "miniapp_runtime_path": self.miniapp_runtime_path,
            "user_data_paths": self.user_data_paths,
            "qq_roaming_paths": self.qq_roaming_paths,
            "tencent_qqnt_path": self.tencent_qqnt_path,
        }


class MiniAppScanner:
    """在数据目录中枚举已缓存的小程序包并解析基础信息。"""

    def __init__(self, user_data_paths: list[str]):
        self.user_data_paths = user_data_paths
        self.found_apps: list[dict] = []

    def scan(self) -> list[dict]:
        """扫描所有数据目录，返回小程序信息列表。"""
        self.found_apps = []

        for data_path in self.user_data_paths:

            # ── 解包后的源码目录：temps/miniapp_src 与 temps/miniapp_pkgs ──
            src_dirs = [
                os.path.join(data_path, "temps", "miniapp_src"),
                os.path.join(data_path, "temps", "miniapp_pkgs"),
            ]
            for src_dir in src_dirs:
                if os.path.isdir(src_dir):
                    for entry in os.listdir(src_dir):
                        full_path = os.path.join(src_dir, entry)
                        if os.path.isdir(full_path):
                            app_info = self._parse_app_dir(full_path, entry)
                            if app_info:
                                self.found_apps.append(app_info)

            # ── fetchData 目录：按 appId 关联到已发现的小程序 ──
            fetch_path = os.path.join(data_path, "fetchData")
            if os.path.isdir(fetch_path):
                for app_id in os.listdir(fetch_path):
                    full = os.path.join(fetch_path, app_id)
                    if os.path.isdir(full):

                        existing = [a for a in self.found_apps if a.get("appId") == app_id]
                        if existing:
                            existing[0]["has_fetch_data"] = True
                            existing[0]["fetch_data_path"] = full

            # ── 图标缓存：文件名形如 <appId>_xxx，回填到对应小程序 ──
            icons_path = os.path.join(data_path, "temps", "miniapp_icons")
            if os.path.isdir(icons_path):
                for icon_file in os.listdir(icons_path):
                    app_id = icon_file.split("_")[0] if "_" in icon_file else None
                    if app_id:
                        existing = [a for a in self.found_apps if a.get("appId") == app_id]
                        if existing:
                            existing[0]["icon_path"] = os.path.join(icons_path, icon_file)

        return self.found_apps

    def _parse_app_dir(self, dir_path: str, dir_name: str) -> Optional[dict]:
        """解析单个小程序目录：目录名约定为 <appId>_<version>_<hash>。"""
        parts = dir_name.split("_", 2)
        app_id = parts[0] if len(parts) > 0 else "unknown"
        version = parts[1] if len(parts) > 1 else "unknown"
        hash_part = parts[2] if len(parts) > 2 else "unknown"

        config_path = os.path.join(dir_path, "app-config.json")
        service_path = os.path.join(dir_path, "app-service.js")

        # 基础信息（无论有没有 config 都返回）
        info = {
            "dir_name": dir_name,
            "dir_path": dir_path,
            "appId": app_id,
            "version": version,
            "hash": hash_part,
            "name": "未知小程序",
            "pages": [],
            "subPackages": [],
            "permissions": {},
            "plugins": {},
            "config_exists": False,
            "service_exists": os.path.exists(service_path),
            "service_size": 0,
            "has_fetch_data": False,
            "fetch_data_path": "",
            "icon_path": "",
        }

        # service.js 体积
        if service_path and os.path.exists(service_path):
            info["service_size"] = os.path.getsize(service_path)

        # 解析 app-config.json，提取名称/页面/权限/分包等关键字段
        if os.path.exists(config_path):
            info["config_exists"] = True
            try:
                with open(config_path, "r", encoding="utf-8") as f:
                    config = json.load(f)

                # 小程序名称：优先 window.navigationBarTitleText
                info["name"] = config.get("window", {}).get(
                    "navigationBarTitleText",
                    config.get("global", {}).get("window", {}).get(
                        "navigationBarTitleText", "未知小程序"
                    ),
                )
                info["pages"] = config.get("pages", [])
                info["permissions"] = config.get("permission", {})
                info["plugins"] = config.get("plugins", {})
                info["subPackages"] = [
                    sp.get("root", "") for sp in config.get("subPackages", [])
                ]
                info["entry_page"] = config.get("entryPagePath", "")
                info["navigate_to_apps"] = config.get("navigateToMiniProgramAppIdList", [])
                info["embedded_apps"] = config.get("embeddedAppIdList", [])
                info["network_timeout"] = config.get("networkTimeout", {})
                info["required_private_infos"] = config.get("requiredPrivateInfos", [])
                info["supported_materials"] = len(config.get("supportedMaterials", []))
                info["lazy_code_loading"] = config.get("lazyCodeLoading", "")
                info["renderer_options"] = config.get("rendererOptions", {})
                info["chat_tools"] = len(config.get("chatTools", []))
                info["debug"] = config.get("debug", False)
                info["resizable"] = config.get("resizable", False)
                info["compile_type"] = config.get("compileType", "")
                info["raw_config"] = config   # 保留原始配置供"原始配置"Tab 展示

            except (json.JSONDecodeError, IOError) as e:
                info["config_parse_error"] = str(e)

        return info


def scan_miniapp_logs(miniapp_data_path: str) -> list[dict]:
    """枚举 msf/log 目录下的 .qqxlog 运行日志文件。"""
    logs = []
    log_dir = os.path.join(miniapp_data_path, "msf", "log")
    if os.path.isdir(log_dir):
        for log_file in sorted(os.listdir(log_dir)):
            if log_file.endswith(".qqxlog"):
                full = os.path.join(log_dir, log_file)
                logs.append({
                    "name": log_file,
                    "path": full,
                    "size": os.path.getsize(full),
                    "modified": os.path.getmtime(full),
                })
    return logs
