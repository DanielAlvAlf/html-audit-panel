"""Utilidades compartidas y seguras entre plataformas (Linux y Windows).

No importa `pwd`, `winreg` ni llama a APIs específicas de POSIX/Windows sin
comprobación previa de plataforma.
"""
from __future__ import annotations

import json
import os
import platform
import subprocess
from typing import Any

APP_NAME = "linux-audit-panel"
SCHEMA_VERSION = 3
DEFAULT_PANEL_PORT = int(os.environ.get("LINUX_AUDIT_PORT", "8765"))
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

DEFAULT_BASELINE: dict[str, Any] = {
    # Reglas compartidas de red y acceso remoto
    "expect_ssh_disabled": True,
    "expect_rdp_disabled": True,
    "expect_smb_disabled": True,
    "expected_local_tcp_ports": [53, 631],
    "expected_local_processes": ["containerd"],
    "expected_public_tcp_ports": [],
    # Windows: procesos aceptados en puertos TCP dinámicos (49152-65535), que cambian al reiniciar.
    "expected_public_tcp_processes": [],
    # Windows: programas cuyas conexiones salientes se aceptan aunque vayan a IP no habituales.
    "expected_outbound_processes": [],
    "expected_public_udp_ports": [5353],
    "expected_public_udp_ranges": [],
    "expected_public_udp_processes": ["avahi-daemon", "chronyd"],
    "allow_dhcpv6_link_local": True,
    "known_peer_prefixes": ["127.", "::1", "fe80:", "10.", "172.16.", "192.168."],
    "browsers": [
        "firefox",
        "firefox-bin",
        "firefox.exe",
        "chromium",
        "chrome",
        "chrome.exe",
        "msedge.exe",
        "brave",
        "brave.exe",
    ],
    "browser_ports": [80, 443],
    # Persistencia Linux
    "cron_d": [".placeholder", "anacron", "e2scrub_all"],
    "user_crontab": [],
    "autostart": [],
    "systemd_user": [],
    "launchers": ["mimeapps.list", "mimeinfo.cache"],
    "launcher_prefixes": [],
    "local_bin": [],
    # Persistencia Windows
    "windows_run_entries": ["SecurityHealth"],
    "windows_startup_files": [],
    "windows_scheduled_tasks": [],
}


def is_windows() -> bool:
    return platform.system().lower() == "windows"


def is_windows_admin() -> bool:
    """Detecta si el proceso actual tiene privilegios de Administrador en Windows."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_elevated() -> bool:
    """Devuelve True si el proceso corre como root (Linux/POSIX) o Administrador (Windows)."""
    if os.name == "nt":
        return is_windows_admin()
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid is not None and geteuid() == 0)


def default_baseline_path(home: str | None = None, *, for_windows: bool | None = None) -> str:
    use_win = is_windows() if for_windows is None else for_windows
    if use_win:
        base = os.environ.get("LOCALAPPDATA") or os.path.join(
            home or os.path.expanduser("~"), "AppData", "Local"
        )
        return os.path.join(base, APP_NAME, "baseline.json")
    user_home = home or os.path.expanduser("~")
    return os.path.join(user_home, ".config", APP_NAME, "baseline.json")


def default_output_dir(home: str | None = None, *, for_windows: bool | None = None) -> str:
    env_dir = os.environ.get("LINUX_AUDIT_DIR")
    if env_dir:
        return os.path.expanduser(env_dir)
    use_win = is_windows() if for_windows is None else for_windows
    if use_win:
        base = os.environ.get("LOCALAPPDATA") or os.path.join(
            home or os.path.expanduser("~"), "AppData", "Local"
        )
        return os.path.join(base, APP_NAME, "reports")
    user_home = home or os.path.expanduser("~")
    return os.path.join(user_home, ".local", "share", APP_NAME)


def ensure_private_dir(
    path: str,
    uid: int | None = None,
    gid: int | None = None,
    is_root: bool = False,
) -> None:
    if os.name == "nt":
        os.makedirs(path, exist_ok=True)
        return
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
        if is_root and uid is not None and gid is not None and hasattr(os, "chown"):
            os.chown(path, uid, gid)
    except OSError:
        pass


def write_private_json(
    path: str,
    payload: dict[str, Any],
    uid: int | None = None,
    gid: int | None = None,
    is_root: bool = False,
) -> None:
    parent = os.path.dirname(path)
    if parent:
        ensure_private_dir(parent, uid=uid, gid=gid, is_root=is_root)

    if os.name == "nt":
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        return

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
    finally:
        try:
            os.chmod(path, 0o600)
            if is_root and uid is not None and gid is not None and hasattr(os, "chown"):
                os.chown(path, uid, gid)
        except OSError:
            pass


def normalize_baseline(raw: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for key, default_val in DEFAULT_BASELINE.items():
        val = raw.get(key, default_val)
        if isinstance(default_val, list):
            merged[key] = list(val) if isinstance(val, list) else list(default_val)
        elif isinstance(default_val, bool):
            merged[key] = bool(val)
        else:
            merged[key] = val
    return merged


def load_baseline(path: str, explicit: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    if not os.path.exists(path):
        if explicit:
            raise FileNotFoundError(f"No se encontró el archivo de línea base: {path}")
        return normalize_baseline({}), {
            "path": path,
            "loaded": False,
            "source": "defaults",
        }
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        raise ValueError(f"La línea base debe ser un objeto JSON válido: {path}")
    return normalize_baseline(raw), {
        "path": path,
        "loaded": True,
        "source": "file",
        # Claves escritas en el archivo (frente a valores por defecto), para
        # distinguir una preferencia explícita del usuario.
        "explicit_keys": sorted(k for k in raw if k in DEFAULT_BASELINE),
    }


def local_scope(addr: str) -> str:
    clean = addr.strip("[]").split("%")[0]
    return "local" if clean.startswith("127.") or clean == "::1" else "red"


def split_addr(value: str) -> tuple[str, str]:
    host, _, port = value.rpartition(":")
    return host, port


SEVERITY_WEIGHTS = {"alta": 28, "media": 10, "baja": 3}
# Máximo que pueden restar las medias y bajas de una misma categoría (web/app.js usa el mismo valor).
CATEGORY_CAP = 30


def compute_health_score(
    findings: list[dict[str, Any]],
    skipped: list[str],
    errors: list[str],
) -> int:
    """Calcula el índice de postura (0-100) compartido entre colector, UI y Markdown."""
    # Las altas restan siempre. Medias y bajas restan como mucho CATEGORY_CAP puntos
    # por categoría: decenas de avisos del mismo tipo (p. ej. conexiones) no pueden
    # hundir el índice por sí solos, y tampoco ocultar una alerta alta.
    altas = 0
    per_category: dict[str, int] = {}
    for f in findings:
        sev = f.get("sev", "info")
        if sev == "alta":
            altas += 1
            continue
        weight = SEVERITY_WEIGHTS.get(sev, 0)
        if weight:
            cat = f.get("category") or "general"
            per_category[cat] = per_category.get(cat, 0) + weight
    score = (
        100
        - altas * SEVERITY_WEIGHTS["alta"]
        - sum(min(total, CATEGORY_CAP) for total in per_category.values())
    )
    if skipped or errors:
        score = min(score - 6, 88)
    return max(0, min(100, int(round(score))))


def compute_status(
    findings: list[dict[str, Any]],
    skipped: list[str],
    errors: list[str],
) -> str:
    sevs = {f.get("sev", "info") for f in findings}
    if "alta" in sevs:
        return "URGENTE"
    if "media" in sevs:
        return "REVISAR"
    if skipped or errors:
        return "PARCIAL"
    return "SIN NOVEDADES"


def sort_findings(findings: list[dict[str, str]]) -> list[dict[str, str]]:
    sev_rank = {"alta": 0, "media": 1, "baja": 2, "info": 3}
    findings.sort(key=lambda f: sev_rank.get(f.get("sev", "info"), 9))
    return findings


def subprocess_kwargs(timeout: int = 30) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": timeout,
        "errors": "replace",
    }
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    return kwargs
