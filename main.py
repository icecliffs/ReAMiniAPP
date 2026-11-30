"""NextWQ — QQ/微信小程序攻击面分析工具（GUI 入口）。

整体结构：
    - scanner.py : 扫描 QQNT 安装路径与小程序缓存数据目录
    - parser.py  : 解析小程序包配置、JS 并做 API / URL / 敏感信息分析
    - main.py    : 本文件，Flet 桌面界面，把上述结果可视化呈现

界面布局为三栏可拖拽调整宽度：
    左栏：小程序基本信息 + 扫描路径管理
    中栏：六个 Tab（API 调用 / URL / 敏感数据 / 权限 / 本地存储 / 原始配置）
    右栏：缓存小程序列表
"""

import os
import sys
import json
import subprocess
import threading
import traceback
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _fix_ssl_certificates():
    """修复打包环境下 SSL 证书校验失败的问题（对应 issue #4）。

    PyInstaller 等打包方式产物内不含完整 CA 根证书包，用户机器上的
    代理 / 安全软件证书链又不被信任时，应用启动阶段的 HTTPS 请求会直接
    抛出 ``CERTIFICATE_VERIFY_FAILED`` 并闪退（报 "Failed to execute
    script 'main'"）。这里在 import 任何会发起网络请求的模块之前，把
    certifi 提供的根证书文件显式写入标准库 ssl 的搜索路径。
    """
    try:
        import certifi
    except ImportError:
        # 源码运行且未安装 certifi 时跳过，交给系统证书链处理
        return
    os.environ.setdefault("SSL_CERT_FILE", certifi.where())


# 必须在 import flet 之前执行，保证后续所有 HTTPS 调用都能找到根证书
_fix_ssl_certificates()

import flet as ft

from icons import APP_ICON, I
from scanner import QQPathScanner, MiniAppScanner, resolve_custom_path
from parser import (
    MiniAppAnalyzer,
    analyze_fetch_data,
    analyze_auth_data,
    analyze_local_storage,
    analyze_file_system,
)

# ── 布局常量（像素） ──────────────────────────────────────────────
LEFT_PANEL_MIN = 160          # 左栏最小宽度
LEFT_PANEL_MAX = 520          # 左栏最大宽度
LEFT_PANEL_DEFAULT = 200      # 左栏默认宽度
RIGHT_PANEL_MIN = 160         # 右栏最小宽度
RIGHT_PANEL_MAX = 520         # 右栏最大宽度
RIGHT_PANEL_DEFAULT = 200     # 右栏默认宽度
CENTER_PANEL_MIN = 320        # 中栏（详情区）保底宽度
RESIZE_HANDLE_WIDTH = 8       # 拖拽手柄宽度

# API 名称 → 界面展示分类（用于 API 调用 Tab 的归类列）
API_CATEGORIES = {
    "网络": ["request", "uploadFile", "downloadFile", "connectSocket"],
    "存储": ["setStorage", "getStorage", "removeStorage", "clearStorage"],
    "用户": ["getUserInfo", "getUserProfile", "login", "authorize"],
    "位置": ["getLocation", "chooseLocation", "openLocation"],
    "媒体": ["chooseImage", "previewImage", "chooseVideo", "startRecord"],
    "导航": ["navigateTo", "redirectTo", "reLaunch", "switchTab"],
    "支付": ["requestPayment"],
    "分享": ["shareAppMessage", "showShareMenu"],
    "剪贴板": ["setClipboardData", "getClipboardData"],
    "系统": ["getSystemInfo", "getNetworkType", "scanCode"],
    "文件": ["getFileSystemManager", "saveFile", "openDocument"],
    "云开发": ["cloud"],
    "广告": ["createRewardedVideoAd", "createInterstitialAd"],
    "设备": ["getDeviceInfo", "getDeviceBenchmarkInfo"],
}

# 敏感数据类型 key → 界面展示名（对应 parser.SENSITIVE_PATTERNS）
SENSITIVE_LABELS = {
    "access_token": "Access Token",
    "api_key": "API Key",
    "secret": "Secret Key",
    "app_id_embedded": "Embedded App ID",
    "url_with_token": "URL with Token",
    "phone_number": "Phone Number",
    "email": "Email",
    "ip_address": "IP Address",
    "private_key_header": "Private Key",
    "jwt_token": "JWT Token",
    "database_url": "Database Connection String",
    "authorization_header": "Authorization Header",
}


class MiniQQDetectApp:
    """主应用：持有全部控件引用与扫描状态，负责界面构建与刷新。"""

    def __init__(self, page: ft.Page):
        self.page = page
        self.page.title = "NextWQ"
        self.page.theme_mode = ft.ThemeMode.LIGHT
        self.page.window.width = 1280
        self.page.window.height = 800
        self.page.window.min_width = 1024
        self.page.window.min_height = 600
        self.page.padding = 16
        self.page.bgcolor = ft.Colors.SURFACE_CONTAINER_LOWEST
        self.page.theme = ft.Theme(
            color_scheme_seed=ft.Colors.BLUE,
            visual_density=ft.VisualDensity.COMPACT,
        )
        if os.path.isfile(APP_ICON):
            self.page.window.icon = APP_ICON

        # ── 运行时状态 ──
        self.scan_report = {}            # QQPathScanner 的路径报告
        self.found_apps = []             # 扫描发现的小程序列表
        self.selected_app_index = -1     # 当前选中的小程序下标
        self.custom_paths = []           # 用户手动添加的扫描路径
        self._app_tiles: list[ft.ListTile] = []     # 右栏列表项缓存
        self._copy_buffers: dict[str, str] = {}     # 各 Tab "复制全部" 的文本缓冲
        self._detail_tables: list[ft.DataTable] = []  # 需要跟随窗口宽度同步的表格
        self.left_panel_width = LEFT_PANEL_DEFAULT
        self.right_panel_width = RIGHT_PANEL_DEFAULT
        self.left_panel: ft.Container | None = None
        self.right_panel: ft.Container | None = None

        # ── 左栏：扫描路径输入与提示 ──
        self.custom_path_input = ft.TextField(
            hint_text="粘贴路径，或点右侧按钮选择文件夹",
            expand=True,
            dense=True,
            text_style=ft.TextStyle(size=12),
            prefix_icon=I.FOLDER_OPEN,
            on_submit=self._add_custom_path,
        )
        self._chips_row = ft.Row(wrap=True, spacing=6, run_spacing=4)   # 已添加路径的 Chip 列表
        self.path_info = ft.Column(spacing=4, tight=True)               # 路径识别结果明细

        # ── 右栏：小程序列表 ──
        self.app_list = ft.ListView(spacing=2, padding=0, expand=True)
        self.app_count_badge = ft.Text("0", size=12, color=ft.Colors.ON_PRIMARY)

        # ── 顶部状态栏 ──
        self.status_icon = ft.Icon(I.READY, size=16, color=ft.Colors.GREEN)
        self.status_text = ft.Text("就绪", size=13, color=ft.Colors.GREEN)
        self.scan_btn = ft.Button(
            content="重新扫描",
            icon=I.SCAN,
            on_click=self._start_scan,
        )

        # ── 左栏：基本信息卡 ──
        self.app_icon_host = ft.Container(width=52, height=52, content=self._app_icon_widget(None, 52))
        self.app_name_text = ft.Text(
            "选择一个小程序", size=16, weight=ft.FontWeight.BOLD,
            max_lines=1, overflow=ft.TextOverflow.ELLIPSIS,
        )
        self.app_id_text = ft.Text(
            "", size=10, color=ft.Colors.ON_SURFACE_VARIANT,
            max_lines=2, overflow=ft.TextOverflow.ELLIPSIS, selectable=True,
        )
        self.info_table = self._make_table(["属性", "值"], track_width=False)
        self.stat_row = ft.Row(wrap=True, spacing=6, run_spacing=4)    # 统计 Chip 行
        self.detail_chips = ft.Row(wrap=True, spacing=6, run_spacing=4)  # 特性开关 Chip 行

        # ── 中栏：六个分析 Tab 的表格 ──
        self.api_table = self._make_table(["分类", "API", "次数", "上下文"])
        self.url_table = self._make_table(["分类", "URL"])
        self.sens_table = self._make_table(["类型", "原始值", "脱敏值"])
        self.perm_table = self._make_table(["权限", "说明", "备注"])
        self.data_table = self._make_table(["存储区", "文件", "大小", "预览"])
        self.raw_text = ft.TextField(
            value="",
            multiline=True,
            read_only=True,
            text_style=ft.TextStyle(size=11),
            border=ft.InputBorder.NONE,
            filled=True,
            fill_color=ft.Colors.SURFACE,
            expand=True,
            min_lines=20,
        )

        # 组装 Tab 容器：TabBar + TabBarView 一一对应
        self.tabs = ft.Tabs(
            length=6,
            selected_index=0,
            expand=True,
            content=ft.Column(
                expand=True,
                spacing=0,
                controls=[
                    ft.TabBar(
                        tab_alignment=ft.TabAlignment.START,
                        tabs=[
                            ft.Tab(label="API 调用", icon=I.API),
                            ft.Tab(label="URL", icon=I.URL),
                            ft.Tab(label="敏感数据", icon=I.SENSITIVE),
                            ft.Tab(label="权限", icon=I.PERM),
                            ft.Tab(label="本地存储", icon=I.STORAGE),
                            ft.Tab(label="原始配置", icon=I.CONFIG),
                        ],
                    ),
                    ft.TabBarView(
                        expand=True,
                        controls=[
                            self._table_tab(self.api_table, "api"),
                            self._table_tab(self.url_table, "url"),
                            self._table_tab(self.sens_table, "sensitive"),
                            self._table_tab(self.perm_table, "perm"),
                            self._table_tab(self.data_table, "data"),
                            self._raw_tab(),
                        ],
                    ),
                ],
            ),
        )

        self._build_ui()
        self._sync_table_widths()
        # 窗口尺寸变化时同步所有表格宽度
        self.page.on_resize = lambda e: self._sync_table_widths()
        self.page.run_task(self._center_window)
        # 启动即自动扫描一次
        self._auto_scan()

    async def _center_window(self):
        """窗口就绪后居中显示。"""
        self.page.update()
        await self.page.window.center()
        self.page.window.visible = True
        self.page.update()

    # ── UI helpers ──────────────────────────────────────────────

    def _make_table(self, columns: list[str], *, track_width: bool = True) -> ft.DataTable:
        """创建统一风格的紧凑表格；track_width 为真时纳入宽度同步列表。"""
        table = ft.DataTable(
            columns=[
                ft.DataColumn(
                    ft.Text(c, weight=ft.FontWeight.W_600, size=11, color=ft.Colors.ON_SURFACE),
                )
                for c in columns
            ],
            rows=[],
            border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
            border_radius=8,
            heading_row_color=ft.Colors.SURFACE_CONTAINER_HIGHEST,
            heading_row_height=28,
            heading_text_style=ft.TextStyle(size=11, weight=ft.FontWeight.W_600),
            data_text_style=ft.TextStyle(size=10),
            data_row_min_height=24,
            data_row_max_height=28,
            horizontal_lines=ft.BorderSide(1, ft.Colors.OUTLINE_VARIANT),
            column_spacing=12,
            horizontal_margin=6,
            divider_thickness=0,
            bgcolor=ft.Colors.SURFACE,
            show_bottom_border=True,
        )
        if track_width:
            self._detail_tables.append(table)
        return table

    def _cell(self, text, *, max_lines: int = 1) -> ft.DataCell:
        """构造可点击复制的单元格；空值/占位符不可复制。"""
        value = str(text) if text is not None else ""
        return ft.DataCell(
            ft.Container(
                content=ft.Text(
                    value,
                    size=10,
                    max_lines=max_lines,
                    overflow=ft.TextOverflow.ELLIPSIS,
                ),
                tooltip="点击复制" if value.strip() and value != "—" else None,
                ink=True,
                padding=ft.Padding.symmetric(vertical=2),
                on_click=lambda e, v=value: self._copy_cell(v),
            )
        )

    def _copy_cell(self, text: str):
        """单元格点击回调：把内容写入剪贴板。"""
        value = str(text) if text is not None else ""
        if not value.strip() or value == "—":
            return
        self.page.run_task(self._do_copy, value)

    def _empty_table_rows(self, table: ft.DataTable, message: str) -> list[ft.DataRow]:
        """生成占位空行（首列显示提示文字，其余列显示 —）。"""
        col_count = len(table.columns)
        return [
            ft.DataRow(
                cells=[
                    self._cell(message if i == 0 else "—", max_lines=2)
                    for i in range(col_count)
                ],
            )
        ]

    def _page_content_width(self) -> float:
        """取当前页面内容宽度，兜底为窗口初始宽度。"""
        return self.page.width or self.page.window.width or 1280

    def _center_min_width(self) -> int:
        return CENTER_PANEL_MIN

    def _max_left_width(self) -> float:
        """左栏可拖到的最大宽度 = 总宽 - 右栏当前宽 - 中栏保底宽。"""
        page_w = self._page_content_width()
        return min(
            LEFT_PANEL_MAX,
            page_w - self.right_panel_width - self._center_min_width() - RESIZE_HANDLE_WIDTH * 2 - 48,
        )

    def _max_right_width(self) -> float:
        """右栏可拖到的最大宽度 = 总宽 - 左栏当前宽 - 中栏保底宽。"""
        page_w = self._page_content_width()
        return min(
            RIGHT_PANEL_MAX,
            page_w - self.left_panel_width - self._center_min_width() - RESIZE_HANDLE_WIDTH * 2 - 48,
        )

    @staticmethod
    def _drag_delta_x(e: ft.DragUpdateEvent) -> float:
        """从拖拽事件中提取水平位移（兼容不同的 delta 字段）。"""
        if e.primary_delta is not None:
            return e.primary_delta
        if e.local_delta:
            return e.local_delta.x
        if e.global_delta:
            return e.global_delta.x
        return 0.0

    def _resize_handle(self, on_drag, *, tip: str) -> ft.GestureDetector:
        """构造栏间拖拽手柄：细竖线 + 宽命中区域。"""
        return ft.GestureDetector(
            mouse_cursor=ft.MouseCursor.RESIZE_COLUMN,
            drag_interval=8,
            on_horizontal_drag_update=on_drag,
            content=ft.Container(
                width=RESIZE_HANDLE_WIDTH,
                alignment=ft.Alignment.CENTER,
                tooltip=tip,
                content=ft.Container(
                    width=2,
                    expand=True,
                    margin=ft.Margin.symmetric(vertical=12),
                    bgcolor=ft.Colors.OUTLINE_VARIANT,
                    border_radius=2,
                ),
            ),
        )

    def _on_left_panel_resize(self, e: ft.DragUpdateEvent):
        """拖拽更新左栏宽度，并联动刷新表格宽度。"""
        dx = self._drag_delta_x(e)
        if not dx:
            return
        new_w = max(LEFT_PANEL_MIN, min(self._max_left_width(), self.left_panel_width + dx))
        if new_w == self.left_panel_width or not self.left_panel:
            return
        self.left_panel_width = new_w
        self.left_panel.width = new_w
        self._sync_table_widths()
        self.page.update()

    def _on_right_panel_resize(self, e: ft.DragUpdateEvent):
        """拖拽更新右栏宽度，并联动刷新表格宽度。"""
        dx = self._drag_delta_x(e)
        if not dx:
            return
        new_w = max(RIGHT_PANEL_MIN, min(self._max_right_width(), self.right_panel_width + dx))
        if new_w == self.right_panel_width or not self.right_panel:
            return
        self.right_panel_width = new_w
        self.right_panel.width = new_w
        self._sync_table_widths()
        self.page.update()

    def _sync_table_widths(self):
        """让详情表格宽度跟随窗口 / 栏宽变化。"""
        page_w = self._page_content_width()
        table_w = max(
            320,
            page_w - self.left_panel_width - self.right_panel_width - RESIZE_HANDLE_WIDTH * 2 - 96,
        )
        for table in self._detail_tables:
            table.width = table_w
        self.info_table.width = max(120, self.left_panel_width - 28)

    def _table_tab(self, table: ft.DataTable, buffer_key: str) -> ft.Container:
        """构造一个带"复制全部"按钮的表格 Tab 页。"""
        return ft.Container(
            expand=True,
            padding=ft.Padding.symmetric(horizontal=12, vertical=10),
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
            border_radius=ft.BorderRadius.only(bottom_left=8, bottom_right=8),
            content=ft.Column(
                expand=True,
                spacing=8,
                controls=[
                    ft.Row(
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        controls=[
                            ft.Text(
                                "点击单元格即可复制",
                                size=11,
                                color=ft.Colors.ON_SURFACE_VARIANT,
                            ),
                            ft.Button(
                                content="复制全部",
                                icon=I.COPY,
                                style=ft.ButtonStyle(
                                    padding=ft.Padding.symmetric(horizontal=12, vertical=6),
                                ),
                                on_click=lambda e, k=buffer_key: self._copy_buffer(k),
                            ),
                        ],
                    ),
                    ft.Container(
                        expand=True,
                        clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
                        border_radius=8,
                        content=ft.ListView(
                            spacing=0,
                            padding=0,
                            expand=True,
                            controls=[table],
                        ),
                    ),
                ],
            ),
        )

    def _raw_tab(self) -> ft.Container:
        """构造"原始配置" Tab：只读 JSON 文本框 + 复制按钮。"""
        return ft.Container(
            expand=True,
            padding=ft.Padding.symmetric(horizontal=12, vertical=10),
            bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
            border_radius=ft.BorderRadius.only(bottom_left=8, bottom_right=8),
            content=ft.Column(
                expand=True,
                spacing=10,
                controls=[
                    ft.Row(
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        controls=[
                            ft.Text("可选中复制 JSON", size=11, color=ft.Colors.ON_SURFACE_VARIANT),
                            ft.Button(
                                content="复制全部",
                                icon=I.COPY,
                                style=ft.ButtonStyle(
                                    padding=ft.Padding.symmetric(horizontal=12, vertical=6),
                                ),
                                on_click=lambda e: self._copy_buffer("raw"),
                            ),
                        ],
                    ),
                    ft.Container(
                        content=self.raw_text,
                        expand=True,
                        bgcolor=ft.Colors.SURFACE,
                        border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
                        border_radius=8,
                        padding=8,
                    ),
                ],
            ),
        )

    def _copy_buffer(self, key: str):
        """按 Tab key 复制整表文本（TSV 格式）。"""
        text = self._copy_buffers.get(key, "")
        if not text:
            self._set_status("暂无内容可复制", ft.Colors.ORANGE, I.INFO)
            return
        self.page.run_task(self._do_copy, text)

    async def _do_copy(self, text: str):
        """异步写剪贴板并给出状态提示。"""
        await ft.Clipboard().set(text)
        self._set_status("已复制到剪贴板", ft.Colors.GREEN, I.READY)

    @staticmethod
    def _tsv(headers: list[str], rows: list[list[str]]) -> str:
        """把表头 + 数据行拼成 TSV 文本，供"复制全部"使用。"""
        lines = ["\t".join(headers)]
        lines.extend("\t".join(row) for row in rows)
        return "\n".join(lines)

    @staticmethod
    def _info_chip(label: str, value: str, *, color=None) -> ft.Container:
        """构造"标签: 值"形式的统计 Chip。"""
        return ft.Container(
            content=ft.Row(
                spacing=4,
                tight=True,
                controls=[
                    ft.Text(label, size=10, color=ft.Colors.ON_SURFACE_VARIANT),
                    ft.Text(value, size=10, weight=ft.FontWeight.W_600, color=color),
                ],
            ),
            padding=ft.Padding.symmetric(horizontal=8, vertical=4),
            bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST,
            border_radius=8,
        )

    @staticmethod
    def _feature_chip(label: str, active: bool) -> ft.Container:
        """构造特性开关 Chip（存在=主色高亮，不存在=灰色）。"""
        return ft.Container(
            content=ft.Text(
                label,
                size=10,
                weight=ft.FontWeight.W_500,
                color=ft.Colors.ON_PRIMARY if active else ft.Colors.ON_SURFACE_VARIANT,
            ),
            padding=ft.Padding.symmetric(horizontal=8, vertical=3),
            bgcolor=ft.Colors.PRIMARY if active else ft.Colors.SURFACE_CONTAINER_HIGH,
            border_radius=6,
        )

    def _app_icon_widget(self, app: dict | None, size: int = 52) -> ft.Control:
        """小程序图标控件：有缓存图标就显示图片，否则显示占位图标。"""
        if app:
            icon_path = app.get("icon_path", "")
            if icon_path and os.path.isfile(icon_path):
                return ft.Container(
                    content=ft.Image(
                        src=icon_path,
                        width=size,
                        height=size,
                        fit=ft.BoxFit.COVER,
                    ),
                    width=size,
                    height=size,
                    border_radius=12,
                    clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
                    border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
                )
        return ft.Container(
            content=ft.Icon(I.APP_ITEM, size=size // 2, color=ft.Colors.PRIMARY),
            width=size,
            height=size,
            bgcolor=ft.Colors.PRIMARY_CONTAINER,
            border_radius=12,
            alignment=ft.Alignment.CENTER,
            border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
        )

    @staticmethod
    def _section_card(title: str, icon, content: ft.Control, *, expand=False) -> ft.Card:
        """构造带图标标题的通用卡片。"""
        return ft.Card(
            variant=ft.CardVariant.FILLED,
            elevation=0,
            expand=expand,
            content=ft.Container(
                padding=14,
                expand=expand if expand else None,
                content=ft.Column(
                    spacing=10,
                    expand=expand if expand else None,
                    controls=[
                        ft.Row(
                            spacing=8,
                            controls=[
                                ft.Icon(icon, size=18, color=ft.Colors.PRIMARY),
                                ft.Text(title, size=14, weight=ft.FontWeight.W_600),
                            ],
                        ),
                        content,
                    ],
                ),
            ),
        )

    def _api_category(self, name: str) -> str:
        """按关键词把 API 名称归入展示分类，未命中归入"其他"。"""
        lower = name.lower()
        for cat, keywords in API_CATEGORIES.items():
            if any(k in lower for k in keywords):
                return cat
        return "其他"

    def _path_row(self, icon: str, label: str, value: str) -> ft.Row:
        """构造路径明细行：找到=绿色，未找到=灰色。"""
        found = value and value != "Not found"
        return ft.Row(
            spacing=8,
            controls=[
                ft.Icon(icon, size=14, color=ft.Colors.GREEN if found else ft.Colors.OUTLINE),
                ft.Column(
                    spacing=0,
                    tight=True,
                    expand=True,
                    controls=[
                        ft.Text(label, size=10, color=ft.Colors.ON_SURFACE_VARIANT),
                        ft.Text(
                            value or "未找到",
                            size=11,
                            color=ft.Colors.ON_SURFACE if found else ft.Colors.OUTLINE,
                            max_lines=2,
                            overflow=ft.TextOverflow.ELLIPSIS,
                            selectable=True,
                        ),
                    ],
                ),
            ],
        )

    def _build_ui(self):
        """组装整页布局：顶栏 + 三栏主体 + 页脚。"""
        logo = (
            ft.Image(src=APP_ICON, width=36, height=36, fit=ft.BoxFit.CONTAIN)
            if os.path.isfile(APP_ICON)
            else ft.Icon(I.APP, color=ft.Colors.PRIMARY, size=28)
        )
        header = ft.Container(
            padding=ft.Padding.only(bottom=4),
            content=ft.Row(
                alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                controls=[
                    # 左侧：logo + 标题副标题
                    ft.Row(
                        spacing=12,
                        controls=[
                            ft.Container(
                                content=logo,
                                bgcolor=ft.Colors.PRIMARY_CONTAINER,
                                border_radius=10,
                                padding=8,
                            ),
                            ft.Column(
                                spacing=0,
                                tight=True,
                                controls=[
                                    ft.Text("NextWQ", size=20, weight=ft.FontWeight.BOLD),
                                    ft.Text("QQ/微信小程序攻击面分析工具", size=12, color=ft.Colors.ON_SURFACE_VARIANT),
                                ],
                            ),
                        ],
                    ),
                    # 右侧：状态胶囊 + 重新扫描按钮
                    ft.Row(
                        spacing=12,
                        controls=[
                            ft.Container(
                                content=ft.Row(spacing=6, controls=[self.status_icon, self.status_text]),
                                padding=ft.Padding.symmetric(horizontal=12, vertical=6),
                                bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST,
                                border_radius=20,
                            ),
                            self.scan_btn,
                        ],
                    ),
                ],
            ),
        )

        # 左栏上半：扫描路径卡
        path_card = self._section_card(
            "扫描路径",
            I.FOLDER,
            ft.Column(
                spacing=8,
                expand=True,
                controls=[
                    ft.Row(controls=[
                        self.custom_path_input,
                        ft.IconButton(
                            I.FOLDER_OPEN,
                            tooltip="浏览选择文件夹",
                            icon_color=ft.Colors.PRIMARY,
                            on_click=self._browse_custom_path,
                        ),
                        ft.IconButton(
                            I.ADD,
                            tooltip="添加路径",
                            icon_color=ft.Colors.PRIMARY,
                            on_click=self._add_custom_path,
                        ),
                    ]),
                    ft.Text(
                        "支持 QQ 安装目录（含 QQ.exe）或 miniapp 数据目录",
                        size=10,
                        color=ft.Colors.ON_SURFACE_VARIANT,
                    ),
                    self._chips_row,
                    ft.Column(
                        scroll=ft.ScrollMode.AUTO,
                        expand=True,
                        controls=[self.path_info],
                    ),
                ],
            ),
            expand=True,
        )

        # 右栏：缓存小程序列表卡
        list_card = ft.Card(
            variant=ft.CardVariant.FILLED,
            elevation=0,
            expand=True,
            content=ft.Container(
                padding=14,
                expand=True,
                content=ft.Column(
                    spacing=10,
                    expand=True,
                    controls=[
                        ft.Row(
                            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                            controls=[
                                ft.Row(
                                    spacing=8,
                                    controls=[
                                        ft.Icon(I.APPS, size=18, color=ft.Colors.PRIMARY),
                                        ft.Text("缓存小程序", size=14, weight=ft.FontWeight.W_600),
                                    ],
                                ),
                                ft.Container(
                                    content=self.app_count_badge,
                                    padding=ft.Padding.symmetric(horizontal=8, vertical=2),
                                    bgcolor=ft.Colors.PRIMARY,
                                    border_radius=10,
                                ),
                            ],
                        ),
                        ft.Container(
                            content=self.app_list,
                            expand=True,
                            border=ft.Border.all(1, ft.Colors.OUTLINE_VARIANT),
                            border_radius=8,
                            padding=4,
                            bgcolor=ft.Colors.SURFACE,
                        ),
                    ],
                ),
            ),
        )

        # 左栏下半：基本信息卡
        info_card = self._section_card(
            "基本信息",
            I.INFO,
            ft.Column(
                spacing=10,
                expand=True,
                controls=[
                    ft.Row(
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.START,
                        controls=[
                            self.app_icon_host,
                            ft.Column(
                                spacing=6,
                                expand=True,
                                controls=[self.app_name_text, self.app_id_text],
                            ),
                        ],
                    ),
                    self.stat_row,
                    self.detail_chips,
                    ft.Container(
                        expand=True,
                        clip_behavior=ft.ClipBehavior.ANTI_ALIAS,
                        border_radius=8,
                        content=ft.ListView(
                            spacing=0,
                            padding=0,
                            controls=[self.info_table],
                        ),
                    ),
                ],
            ),
            expand=True,
        )

        # 中栏：详情 Tabs 卡
        detail_card = ft.Card(
            variant=ft.CardVariant.FILLED,
            elevation=0,
            expand=True,
            content=ft.Container(
                padding=ft.Padding.only(left=4, right=4, bottom=4, top=8),
                expand=True,
                content=self.tabs,
            ),
        )

        self.left_panel = ft.Container(
            width=self.left_panel_width,
            content=ft.Column(
                spacing=12,
                expand=True,
                controls=[info_card, path_card],
            ),
        )

        center_panel = ft.Container(content=detail_card, expand=True)

        self.right_panel = ft.Container(
            width=self.right_panel_width,
            content=list_card,
        )

        footer = ft.Container(
            padding=ft.Padding.only(top=6),
            content=ft.Row(
                alignment=ft.MainAxisAlignment.END,
                controls=[
                    ft.Text(
                        "© Gh0xE9（纵观深信）",
                        size=10,
                        color=ft.Colors.ON_SURFACE_VARIANT,
                    ),
                ],
            ),
        )

        self.page.add(
            ft.Column(
                expand=True,
                spacing=0,
                controls=[
                    header,
                    ft.Row(
                        spacing=0,
                        expand=True,
                        vertical_alignment=ft.CrossAxisAlignment.STRETCH,
                        controls=[
                            self.left_panel,
                            self._resize_handle(self._on_left_panel_resize, tip="拖动调整左侧宽度"),
                            center_panel,
                            self._resize_handle(self._on_right_panel_resize, tip="拖动调整右侧宽度"),
                            self.right_panel,
                        ],
                    ),
                    footer,
                ],
            ),
        )

    # ── Scan & paths ────────────────────────────────────────────

    def _auto_scan(self):
        """应用启动时自动执行一次扫描。"""
        self._start_scan(None)

    def _browse_custom_path(self, e):
        """弹出系统文件夹选择框。"""
        self.page.run_task(self._pick_custom_path)

    async def _pick_custom_path(self):
        """等待用户选择目录后自动登记并重扫。"""
        path = await ft.FilePicker().get_directory_path(
            dialog_title="选择 QQ 安装目录或 miniapp 数据目录",
        )
        if path:
            self.custom_path_input.value = path
            self.custom_path_input.update()
            self._register_custom_path(path)

    def _add_custom_path(self, e):
        """从输入框读取路径并登记。"""
        path = (self.custom_path_input.value or "").strip()
        if path:
            self._register_custom_path(path)

    def _register_custom_path(self, path: str):
        """校验并登记自定义路径：识别为安装目录 / 数据目录后触发重扫。"""
        path = path.strip().strip('"')
        if not path:
            return
        if path in self.custom_paths:
            self._set_status("该路径已添加", ft.Colors.ORANGE, I.INFO)
            return
        if not os.path.isdir(path):
            self._set_status(f"路径不存在: {path}", ft.Colors.RED, I.ERROR)
            return

        resolved = resolve_custom_path(path)
        if not resolved["install_path"] and not resolved["data_paths"]:
            self._set_status(
                "无法识别：请选择含 QQ.exe 的安装目录，或含 miniapp 缓存的数据目录",
                ft.Colors.RED,
                I.ERROR,
            )
            return

        self.custom_paths.append(path)
        self.custom_path_input.value = ""
        self._build_custom_path_chips()

        hints = []
        if resolved["install_path"]:
            hints.append("安装目录")
        if resolved["data_paths"]:
            hints.append(f"{len(resolved['data_paths'])} 个数据目录")
        self._set_status(f"已添加（{', '.join(hints)}），正在重新扫描...", ft.Colors.GREEN, I.READY)
        self.page.update()
        self._start_scan(None)

    def _remove_custom_path(self, path):
        """移除自定义路径并重扫。"""
        if path in self.custom_paths:
            self.custom_paths.remove(path)
            self._build_custom_path_chips()
            self._set_status("已移除自定义路径，正在重新扫描...", ft.Colors.ORANGE, I.SCANNING)
            self._start_scan(None)

    def _build_custom_path_chips(self):
        """刷新自定义路径的 Chip 列表（可点 x 删除）。"""
        self._chips_row.controls = [
            ft.Chip(
                label=ft.Text(p, size=10),
                on_delete=lambda e, path=p: self._remove_custom_path(path),
                delete_icon=I.CLOSE,
            )
            for p in self.custom_paths
        ]
        if self._chips_row.page:
            self._chips_row.update()

    def _set_status(self, text: str, color, icon):
        """线程安全的status更新（内部切回 UI 事件循环执行）。"""
        self.page.run_task(self._ui_set_status, text, color, icon)

    async def _ui_set_status(self, text: str, color, icon):
        """在 UI 线程上真正更新状态胶囊。"""
        self.status_text.value = text
        self.status_text.color = color
        self.status_icon.name = icon
        self.status_icon.color = color
        self.page.update()

    def _start_scan(self, e):
        """扫描入口：禁用按钮，后台线程执行，避免卡死界面。"""
        self.scan_btn.disabled = True
        self._set_status("扫描中...", ft.Colors.ORANGE, I.SCANNING)
        threading.Thread(target=self._do_scan, daemon=True).start()

    def _do_scan(self):
        """后台扫描主体：定位 QQNT 路径 → 枚举小程序 → 逐个分析。"""
        try:
            self._set_status("搜索 QQNT 路径...", ft.Colors.ORANGE, I.SEARCH)
            extra_install: list[str] = []
            extra_data: list[str] = []
            # 先把用户手动添加的路径解析成安装路径 / 数据路径
            for custom_path in self.custom_paths:
                resolved = resolve_custom_path(custom_path)
                if resolved["install_path"] and resolved["install_path"] not in extra_install:
                    extra_install.append(resolved["install_path"])
                for data_path in resolved["data_paths"]:
                    if data_path not in extra_data:
                        extra_data.append(data_path)

            path_scanner = QQPathScanner()
            self.scan_report = path_scanner.scan_all(extra_install_paths=extra_install)

            self._set_status("扫描小程序...", ft.Colors.ORANGE, I.SCANNING)
            data_paths = list(self.scan_report.get("user_data_paths", []))
            for data_path in extra_data:
                if data_path not in data_paths:
                    data_paths.append(data_path)
            miniapp_scanner = MiniAppScanner(data_paths)
            self.found_apps = miniapp_scanner.scan()

            # 逐个小程序跑静态分析（API / URL / 敏感信息 / 风险评分）
            for app in self.found_apps:
                self._set_status(f"分析: {app.get('name', 'Unknown')}...", ft.Colors.ORANGE, I.ANALYZE)
                app["analysis"] = MiniAppAnalyzer(app).analyze()
                app["analyzed"] = True

            count = len(self.found_apps)
            self.page.run_task(self._on_scan_done, count, None)
        except Exception as ex:
            self.page.run_task(self._on_scan_done, 0, str(ex))

    async def _on_scan_done(self, count: int, error: str | None):
        """扫描结束回调：恢复按钮并刷新整个界面。"""
        self.scan_btn.disabled = False
        if error:
            self.status_text.value = f"错误: {error}"
            self.status_text.color = ft.Colors.RED
            self.status_icon.name = I.ERROR
            self.status_icon.color = ft.Colors.RED
            self.page.update()
        else:
            self.status_text.value = f"完成 · 发现 {count} 个小程序"
            self.status_text.color = ft.Colors.GREEN
            self.status_icon.name = I.READY
            self.status_icon.color = ft.Colors.GREEN
            self._update_display()

    def _update_path_panel(self):
        """刷新左栏路径明细（自定义路径 + 系统识别结果）。"""
        rows = []
        if self.custom_paths:
            rows.append(ft.Text("自定义路径", size=10, weight=ft.FontWeight.W_600, color=ft.Colors.PRIMARY))
            for p in self.custom_paths:
                rows.append(ft.Row(spacing=6, controls=[
                    ft.Icon(I.LINK, size=12, color=ft.Colors.PRIMARY),
                    ft.Text(p, size=10, expand=True, max_lines=1, overflow=ft.TextOverflow.ELLIPSIS, selectable=True),
                ]))
            rows.append(ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT))

        rows.extend([
            self._path_row(I.INSTALL, "QQNT 安装", self.scan_report.get("qqnt_install_path", "Not found")),
            self._path_row(I.VERSION, "版本目录", self.scan_report.get("qqnt_versions_path", "Not found")),
            self._path_row(I.RUNTIME, "运行时", self.scan_report.get("miniapp_runtime_path", "Not found")),
        ])

        user_paths = self.scan_report.get("user_data_paths", [])
        if user_paths:
            rows.append(ft.Divider(height=1, color=ft.Colors.OUTLINE_VARIANT))
            rows.append(ft.Text("用户数据", size=10, weight=ft.FontWeight.W_600, color=ft.Colors.ON_SURFACE_VARIANT))
            for p in user_paths:
                rows.append(ft.Row(spacing=6, controls=[
                    ft.Icon(I.USER, size=12, color=ft.Colors.ON_SURFACE_VARIANT),
                    ft.Text(p, size=10, expand=True, max_lines=1, overflow=ft.TextOverflow.ELLIPSIS, selectable=True),
                ]))

        rows.append(ft.Text(f"扫描时间 {datetime.now().strftime('%H:%M:%S')}", size=10, color=ft.Colors.OUTLINE, italic=True))
        self.path_info.controls = rows

    def _build_app_tile(self, app: dict, index: int) -> ft.ListTile:
        """构造右栏单个小程序列表项。"""
        name = app.get("name", "Unknown")
        size_str = self._format_size(app.get("service_size", 0))

        return ft.ListTile(
            leading=self._app_icon_widget(app, 36),
            title=ft.Text(name, size=13, weight=ft.FontWeight.W_500, max_lines=1, overflow=ft.TextOverflow.ELLIPSIS),
            subtitle=ft.Text(f"{app.get('appId', '-')} · {size_str}", size=10),
            selected=index == self.selected_app_index,
            selected_tile_color=ft.Colors.PRIMARY_CONTAINER,
            on_click=lambda e, i=index: self._select_app(i),
            dense=True,
        )

    def _update_display(self):
        """扫描完成后整体刷新：路径面板 + 小程序列表 + 默认选中第一个。"""
        self._update_path_panel()
        self.app_count_badge.value = str(len(self.found_apps))
        self._app_tiles = [self._build_app_tile(app, i) for i, app in enumerate(self.found_apps)]
        self.app_list.controls = self._app_tiles

        if self.found_apps:
            self._select_app(0)
        else:
            self.selected_app_index = -1
            self._clear_app_info()
            self._clear_detail_tables()

        self.page.update()

    def _clear_app_info(self):
        """未发现小程序时清空基本信息卡。"""
        self.app_icon_host.content = self._app_icon_widget(None, 52)
        self.app_name_text.value = "未发现小程序"
        self.app_id_text.value = "点击「重新扫描」或检查扫描路径"
        self.stat_row.controls = []
        self.detail_chips.controls = []
        self.info_table.rows = [
            ft.DataRow(cells=[self._cell("状态"), self._cell("未发现小程序")]),
        ]

    def _clear_detail_tables(self):
        """清空所有 Tab 表格并重置复制缓冲。"""
        for table, key in [
            (self.api_table, "api"), (self.url_table, "url"),
            (self.sens_table, "sensitive"), (self.perm_table, "perm"),
            (self.data_table, "data"),
        ]:
            table.rows = self._empty_table_rows(table, "暂无数据")
            self._copy_buffers[key] = ""
        self.raw_text.value = ""
        self._copy_buffers["raw"] = ""
        self._sync_table_widths()

    def _select_app(self, index):
        """选中某个小程序，刷新左栏信息与中栏全部 Tab。"""
        if index < 0 or index >= len(self.found_apps):
            return
        self.selected_app_index = index
        for i, tile in enumerate(self._app_tiles):
            tile.selected = i == index

        app = self.found_apps[index]
        analysis = app.get("analysis", {})
        self._update_app_info(app, analysis)
        self._update_api_tab(analysis)
        self._update_url_tab(analysis)
        self._update_sensitive_tab(analysis)
        self._update_permission_tab(analysis)
        self._update_data_tab(app)
        self._update_raw_config_tab(app)
        self._sync_table_widths()
        self.page.update()

    def _update_app_info(self, app, analysis):
        """刷新左栏基本信息卡：图标、名称、统计 Chip、属性表。"""
        size = app.get("service_size", 0)
        raw = app.get("raw_config", {})

        self.app_icon_host.content = self._app_icon_widget(app, 52)
        self.app_name_text.value = app.get("name", "Unknown")
        self.app_id_text.value = (
            f"{app.get('appId', '-')}  ·  v{app.get('version', '-')}  ·  "
            f"{app.get('compile_type', '-')}"
        )

        # 汇总各维度统计
        api_count = len(analysis.get("api_calls", {}))
        url_total = analysis.get("url_total", 0)
        sens_count = len(analysis.get("sensitive_findings", []))
        perm_count = len(analysis.get("permissions_analysis", {}).get("permissions_requested", []))
        sub_pages = sum(len(sp.get("pages", [])) for sp in raw.get("subPackages", []))

        self.stat_row.controls = [
            self._info_chip("包体积", self._format_size(size)),
            self._info_chip("页面", str(len(app.get("pages", [])))),
            self._info_chip("分包页", str(sub_pages)),
            self._info_chip("API", str(api_count)),
            self._info_chip("URL", str(url_total)),
            self._info_chip("敏感", str(sens_count)),
            self._info_chip("权限", str(perm_count)),
        ]

        # 特性开关 Chip（存在与否一目了然）
        self.detail_chips.controls = [
            self._feature_chip("service.js", app.get("service_exists", False)),
            self._feature_chip("config", app.get("config_exists", False)),
            self._feature_chip("FetchData", app.get("has_fetch_data", False)),
            self._feature_chip("Skyline", app.get("renderer_options", {}).get("skyline", False)),
            self._feature_chip("LazyLoad", bool(app.get("lazy_code_loading"))),
            self._feature_chip("Resizable", bool(app.get("resizable"))),
            self._feature_chip("Debug", bool(app.get("debug"))),
        ]

        rows_data = [
            ["Hash", app.get("hash", "-")],
            ["目录", app.get("dir_name", "-")],
            ["入口页", app.get("entry_page", "-")],
            ["插件", str(len(app.get("plugins", {})))],
            ["跳转小程序", str(len(app.get("navigate_to_apps", [])))],
            ["内嵌小程序", str(len(app.get("embedded_apps", [])))],
            ["聊天工具", str(app.get("chat_tools", 0))],
            ["素材类型", str(app.get("supported_materials", 0))],
            ["隐私信息", ", ".join(app.get("required_private_infos", [])) or "无"],
            ["网络超时", json.dumps(app.get("network_timeout", {}), ensure_ascii=False) if app.get("network_timeout") else "默认"],
        ]
        self.info_table.rows = [
            ft.DataRow(cells=[self._cell(k), self._cell(v)])
            for k, v in rows_data
        ]

    # ── Tab table updaters ──────────────────────────────────────

    def _update_api_tab(self, analysis):
        """刷新"API 调用" Tab：按调用次数降序排列。"""
        api_calls = analysis.get("api_calls", {})
        if not api_calls:
            self.api_table.rows = self._empty_table_rows(self.api_table, "未检测到 API 调用")
            self._copy_buffers["api"] = "未检测到 API 调用"
            return

        sorted_apis = sorted(api_calls.items(), key=lambda x: x[1]["count"], reverse=True)
        rows_data = []
        for name, info in sorted_apis:
            ctx = (info.get("contexts") or [""])[0][:120]
            rows_data.append([self._api_category(name), name, str(info["count"]), ctx])

        self.api_table.rows = [
            ft.DataRow(cells=[
                self._cell(row[0]),
                self._cell(row[1]),
                self._cell(row[2]),
                self._cell(row[3], max_lines=2),
            ])
            for row in rows_data
        ]
        self._copy_buffers["api"] = self._tsv(["分类", "API", "次数", "上下文"], rows_data)

    def _update_url_tab(self, analysis):
        """刷新"URL" Tab：按分类分组展示所有提取到的 URL。"""
        urls = analysis.get("urls", {})
        if not urls:
            self.url_table.rows = self._empty_table_rows(self.url_table, "未检测到 URL")
            self._copy_buffers["url"] = "未检测到 URL"
            return

        rows_data = []
        for cat, url_list in urls.items():
            for url in url_list:
                rows_data.append([cat.upper(), url])

        self.url_table.rows = [
            ft.DataRow(cells=[self._cell(r[0]), self._cell(r[1])]) for r in rows_data
        ]
        self._copy_buffers["url"] = self._tsv(["分类", "URL"], rows_data)

    def _update_sensitive_tab(self, analysis):
        """刷新"敏感数据" Tab：原始值 + 脱敏值并列展示。"""
        findings = analysis.get("sensitive_findings", [])
        if not findings:
            self.sens_table.rows = self._empty_table_rows(self.sens_table, "未检测到敏感数据")
            self._copy_buffers["sensitive"] = "未检测到敏感数据"
            return

        rows_data = []
        for f in findings:
            ftype = SENSITIVE_LABELS.get(f.get("type", "unknown"), f.get("type", "unknown"))
            for m in f.get("matches", []):
                rows_data.append([ftype, m.get("raw", "")[:200], m.get("masked", "")])

        self.sens_table.rows = [
            ft.DataRow(cells=[self._cell(r[0]), self._cell(r[1]), self._cell(r[2])])
            for r in rows_data
        ]
        self._copy_buffers["sensitive"] = self._tsv(["类型", "原始值", "脱敏值"], rows_data)

    def _update_permission_tab(self, analysis):
        """刷新"权限" Tab：声明的 scope + requiredPrivateInfos。"""
        pa = analysis.get("permissions_analysis", {})
        perms = pa.get("permissions_requested", [])
        detail = pa.get("permissions_detail", {})
        concerns = {c.get("scope"): c.get("description", "") for c in pa.get("concerns", [])}
        priv = pa.get("private_infos", [])

        rows_data = []
        for scope in perms:
            desc = detail.get(scope, {}).get("desc", "")
            note = concerns.get(scope, "")
            rows_data.append([scope, desc, note or ""])

        for p in priv:
            rows_data.append([f"隐私: {p}", "需要隐私信息", ""])

        if not rows_data:
            rows_data.append(["—", "未申请特殊权限", ""])

        self.perm_table.rows = [
            ft.DataRow(cells=[self._cell(r[0]), self._cell(r[1]), self._cell(r[2])])
            for r in rows_data
        ]
        self._copy_buffers["perm"] = self._tsv(["权限", "说明", "备注"], rows_data)

    def _update_data_tab(self, app):
        """刷新"本地存储" Tab：FetchData / Auth / LocalStorage / FileSystem 四区。"""
        base = os.path.join(os.environ.get("APPDATA", ""), "QQEX", "miniapp")
        rows_data = []

        if not os.path.isdir(base):
            self.data_table.rows = self._empty_table_rows(self.data_table, "未找到 QQEX/miniapp 目录")
            self._copy_buffers["data"] = "未找到 QQEX/miniapp 目录"
            return

        app_id = app.get("appId", "")

        # FetchData：小程序网络请求落盘数据
        fp = os.path.join(base, "fetchData", app_id)
        if os.path.isdir(fp):
            for f in analyze_fetch_data(fp):
                rows_data.append(["Fetch Data", f.get("file", ""), self._format_size(f.get("size", 0)), (f.get("preview") or "")[:200]])
        else:
            rows_data.append(["Fetch Data", "—", "—", "无"])

        # Auth：鉴权相关数据
        ap = os.path.join(base, "auth", app_id)
        if os.path.isdir(ap):
            for f in analyze_auth_data(ap):
                name = f"{f.get('file')}/" if f.get("type") == "directory" else f.get("file", "")
                rows_data.append(["Auth", name, self._format_size(f.get("size", 0)), (f.get("content_preview") or "")[:200]])
        else:
            rows_data.append(["Auth", "—", "—", "无"])

        # LocalStorage：按用户维度存放的本地存储
        lb = os.path.join(base, "ls")
        ls_found = False
        if os.path.isdir(lb):
            for u in os.listdir(lb):
                lp = os.path.join(lb, u)
                if os.path.isdir(lp):
                    ls_found = True
                    for f in analyze_local_storage(lp):
                        rows_data.append([f"LocalStorage ({u})", f.get("file", ""), self._format_size(f.get("size", 0)), (f.get("preview") or "")[:200]])
                    break
        if not ls_found:
            rows_data.append(["LocalStorage", "—", "—", "无"])

        # FileSystem：小程序私有文件系统
        fb = os.path.join(base, "fs")
        fs_found = False
        if os.path.isdir(fb):
            for u in os.listdir(fb):
                fsp = os.path.join(fb, u, app_id)
                if os.path.isdir(fsp):
                    fs_found = True
                    for f in analyze_file_system(fsp):
                        rows_data.append([f"FileSystem ({u})", f.get("relative_path", ""), self._format_size(f.get("size", 0)), ""])
                    break
        if not fs_found:
            rows_data.append(["FileSystem", "—", "—", "无"])

        self.data_table.rows = [
            ft.DataRow(cells=[self._cell(r[0]), self._cell(r[1]), self._cell(r[2]), self._cell(r[3])])
            for r in rows_data
        ]
        self._copy_buffers["data"] = self._tsv(["存储区", "文件", "大小", "预览"], rows_data)

    def _update_raw_config_tab(self, app):
        """刷新"原始配置" Tab：展示 app-config.json 原文（去掉 page 字段）。"""
        raw = app.get("raw_config", {})
        if raw:
            config_copy = {k: v for k, v in raw.items() if k != "page"}
            try:
                text = json.dumps(config_copy, ensure_ascii=False, indent=2)
            except Exception:
                text = str(config_copy)
        else:
            text = "无配置文件"
        self.raw_text.value = text
        self._copy_buffers["raw"] = text

    @staticmethod
    def _format_size(sz):
        """字节数转人类可读大小字符串。"""
        if sz == 0:
            return "0 B"
        if sz < 1024:
            return f"{sz} B"
        if sz < 1024 * 1024:
            return f"{sz / 1024:.1f} KB"
        if sz < 1024 * 1024 * 1024:
            return f"{sz / (1024 * 1024):.1f} MB"
        return f"{sz / (1024 * 1024 * 1024):.2f} GB"


def _log_crash(exc: BaseException):
    """把未捕获的启动异常写入 exe 同目录日志，便于用户反馈问题（issue #4）。

    打包后的 exe 双击运行时如果直接崩溃，用户只能看到 PyInstaller 的
    弹窗而拿不到堆栈；落一份 NextWQ-crash.log 方便排查与回报。
    """
    try:
        if getattr(sys, "frozen", False):
            # PyInstaller / flet 打包：exe 所在目录
            base = os.path.dirname(sys.executable)
        else:
            base = os.path.dirname(os.path.abspath(__file__))
        log_path = os.path.join(base, "NextWQ-crash.log")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] 启动失败:\n")
            traceback.print_exc(file=f)
            f.write("\n")
    except Exception:
        # 写日志失败时静默，避免掩盖原始异常
        pass


if __name__ == "__main__":
    try:
        # FLET_APP：窗口随进程启动立即显示，避免双击 exe 后长时间
        # 没有任何反馈、被用户误以为"没反应"（issue #2）。
        ft.run(MiniQQDetectApp, name="NextWQ")
    except Exception as exc:
        _log_crash(exc)
        raise
