"""项目图标资源与 UI 图标常量。"""

import os

import flet as ft

APP_ICON = os.path.join(os.path.dirname(__file__), "icon.ico")


class I:
    """界面 Material 图标常量，统一从此处引用。"""

    # 应用
    APP = ft.Icons.SHIELD_OUTLINED
    APPS = ft.Icons.APPS_OUTLINED
    APP_ITEM = ft.Icons.APPS

    # 操作
    SCAN = ft.Icons.REFRESH
    ADD = ft.Icons.ADD_CIRCLE_OUTLINE
    COPY = ft.Icons.CONTENT_COPY
    CLOSE = ft.Icons.CLOSE
    LINK = ft.Icons.LINK

    # 状态
    READY = ft.Icons.CHECK_CIRCLE_OUTLINE
    SCANNING = ft.Icons.HOURGLASS_TOP
    SEARCH = ft.Icons.SEARCH
    ANALYZE = ft.Icons.ANALYTICS_OUTLINED
    ERROR = ft.Icons.ERROR_OUTLINE
    INFO = ft.Icons.INFO_OUTLINE
    WARNING = ft.Icons.WARNING_AMBER_ROUNDED

    # 路径
    FOLDER = ft.Icons.FOLDER_OUTLINED
    FOLDER_OPEN = ft.Icons.FOLDER_OPEN_OUTLINED
    INSTALL = ft.Icons.INSTALL_DESKTOP
    VERSION = ft.Icons.INVENTORY_2_OUTLINED
    RUNTIME = ft.Icons.MEMORY_OUTLINED
    USER = ft.Icons.PERSON_OUTLINE

    # 分析标签
    API = ft.Icons.API_OUTLINED
    URL = ft.Icons.LINK_OUTLINED
    SENSITIVE = ft.Icons.LOCK_OUTLINED
    PERM = ft.Icons.VERIFIED_USER_OUTLINED
    STORAGE = ft.Icons.STORAGE_OUTLINED
    CONFIG = ft.Icons.CODE_OUTLINED

    # 信息项
    RISK = ft.Icons.GPP_BAD_OUTLINED
    SIZE = ft.Icons.SD_STORAGE_OUTLINED
    PAGE = ft.Icons.ARTICLE_OUTLINED
    DEBUG = ft.Icons.BUG_REPORT_OUTLINED
