"""Módulos colectores multiplataforma (Linux y Windows) de solo lectura."""
from __future__ import annotations

import platform
from types import ModuleType


def detect_os() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "windows"
    return "linux"


def load_platform_collector(target_os: str | None = None) -> ModuleType:
    os_key = (target_os or detect_os()).lower()
    if os_key == "windows":
        from . import windows

        return windows
    from . import linux

    return linux
