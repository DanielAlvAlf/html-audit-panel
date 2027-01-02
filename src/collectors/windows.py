"""Colector de auditoría de seguridad en solo lectura para Windows.

Utiliza exclusivamente la biblioteca estándar de Python (`winreg`, `ctypes`,
`csv`, `subprocess` con `CREATE_NO_WINDOW`) y herramientas nativas de Windows
(`netstat`, `tasklist`, `netsh`, `schtasks`, PowerShell opcional, `winget`
opcional). Nunca modifica el sistema ni intenta autoelevar privilegios.
"""
from __future__ import annotations

import csv
import getpass
import io
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import unicodedata
from datetime import datetime
from typing import Any

from .common import (
    DEFAULT_BASELINE,
    SCHEMA_VERSION,
    compute_health_score,
    compute_status,
    default_baseline_path,
    default_output_dir,
    ensure_private_dir,
    is_windows_admin,
    load_baseline,
    local_scope,
    normalize_baseline,
    sort_findings,
    split_addr,
    subprocess_kwargs,
    write_private_json,
)

WINDOWS_SUSPICIOUS_RE = re.compile(
    r"(?:"
    r"powershell(?:\.exe)?\b[^\r\n]*(?:-enc(?:odedcommand)?\b|-e\s+[A-Za-z0-9+/=]{12,}|-w(?:indowstyle)?\s+hidden\b|\biex\b|invoke-expression|downloadstring)"
    r"|\bcmd(?:\.exe)?\s+/c\b"
    r"|\bmshta(?:\.exe)?\b"
    r"|\bwscript(?:\.exe)?\b"
    r"|\bcscript(?:\.exe)?\b"
    r"|%temp%|\\temp\\"
    r"|\bcurl(?:\.exe)?\b"
    r"|\bcertutil(?:\.exe)?\b"
    r"|\bbitsadmin(?:\.exe)?\b"
    r"|\bregsvr32(?:\.exe)?\b[^\r\n]*https?://"
    r")",
    re.IGNORECASE,
)

ACCESS_DENIED_PATTERNS = (
    "access is denied",
    "acceso denegado",
    "requires elevation",
    "se requiere elevaci",
    "0x80070005",
    "not enough privileges",
    "permisos insuficientes",
    "unauthorizedaccessexception",
)

REMOTE_ACCESS_PORTS: dict[int, tuple[str, str]] = {
    3389: ("RDP", "expect_rdp_disabled"),
    22: ("OpenSSH", "expect_ssh_disabled"),
    445: ("SMB", "expect_smb_disabled"),
}


# Servicios de red que Windows abre de serie: (proto, desde, hasta, procesos esperados, descripción).
# Un puerto de esta tabla servido por su proceso esperado se considera nativo y no resta
# puntos; servido por otro proceso es sospechoso (posible suplantación) y sin proceso
# identificable no se da por bueno. El 445 (SMB) se trata aparte como acceso remoto.
_SVC = frozenset({"svchost.exe"})
_SYS = frozenset({"system"})
_RPC = frozenset({"lsass.exe", "wininit.exe", "services.exe", "spoolsv.exe", "svchost.exe"})
# dasHost.exe (host de asociación de dispositivos) también usa WS-Discovery y UDP efímero.
_DISC = frozenset({"svchost.exe", "dashost.exe"})
EPHEMERAL_UDP_DESC = "Puertos UDP efímeros de servicios del sistema (DNS, etc.)"

# Tipo de puerto:
#   "reservado": solo lo usa Windows; servido por otro proceso es sospechoso (posible suplantación).
#   "compartido": Windows lo usa, pero también programas normales (multidifusión, rango dinámico);
#                 servido por otro proceso se trata como un puerto más, revisable con la línea base.
#   "efimero": puertos UDP efímeros de servicios del sistema; se cuentan aparte en el resumen.
WINDOWS_SYSTEM_PORTS: tuple[tuple[str, int, int, frozenset[str], str, str], ...] = (
    ("tcp", 135, 135, _SVC, "reservado", "RPC (asignador de extremos)"),
    ("tcp", 139, 139, _SYS, "reservado", "NetBIOS (sesión)"),
    ("udp", 137, 138, _SYS, "reservado", "NetBIOS (nombres y datagramas)"),
    ("tcp", 2869, 2869, _SYS, "reservado", "UPnP / SSDP (host de dispositivos)"),
    ("tcp", 5357, 5357, _SYS, "reservado", "WSD (detección de dispositivos web)"),
    ("tcp", 5040, 5040, _SVC, "compartido", "Servicio de plataforma de dispositivos conectados"),
    ("tcp", 5355, 5355, _SVC, "compartido", "LLMNR (resolución de nombres local)"),
    ("tcp", 7680, 7680, _SVC, "compartido", "Optimización de distribución de Windows Update"),
    ("tcp", 49664, 49699, _RPC, "compartido", "RPC dinámico de servicios del sistema"),
    ("udp", 123, 123, _SVC, "compartido", "Hora de Windows (NTP)"),
    ("udp", 500, 500, _SVC, "compartido", "IKE (IPsec)"),
    ("udp", 1900, 1900, _SVC, "compartido", "SSDP (detección UPnP)"),
    ("udp", 2177, 2177, _SVC, "compartido", "qWave (calidad de audio y vídeo en red)"),
    ("udp", 3702, 3702, _DISC, "compartido", "WS-Discovery"),
    ("udp", 4500, 4500, _SVC, "compartido", "IPsec NAT-T"),
    ("udp", 5050, 5050, _SVC, "compartido", "Servicio de plataforma de dispositivos conectados"),
    ("udp", 5353, 5353, _SVC, "compartido", "mDNS (multidifusión DNS)"),
    ("udp", 5355, 5355, _SVC, "compartido", "LLMNR (resolución de nombres local)"),
    ("udp", 49152, 65535, _DISC, "efimero", EPHEMERAL_UDP_DESC),
)


def classify_windows_system_port(row: dict[str, Any]) -> tuple[str | None, str]:
    """Clasifica un puerto frente a la tabla de servicios nativos de Windows.

    Devuelve (clase, descripción), con clase:
      - "system": puerto nativo servido por su proceso esperado.
      - "impostor": puerto reservado de Windows servido por otro proceso.
      - "unverified": puerto nativo sin proceso identificable.
      - None: no es un puerto nativo, o es compartido y lo sirve otro programa.
    """
    proto = row.get("proto")
    port = row.get("port")
    if not isinstance(port, int):
        return None, ""
    proc = (row.get("proc") or "").strip().lower()
    for t_proto, lo, hi, procs, kind, desc in WINDOWS_SYSTEM_PORTS:
        if proto != t_proto or not lo <= port <= hi:
            continue
        if not proc:
            return "unverified", desc
        if proc in procs:
            return "system", desc
        if kind == "reservado":
            return "impostor", desc
        return None, ""
    return None, ""


def get_target_user() -> tuple[str, str, bool]:
    """Devuelve (usuario, directorio home, es_administrador)."""
    user = os.environ.get("USERNAME") or getpass.getuser()
    home = os.path.expanduser("~")
    return user, home, is_windows_admin()


def detect_os_detail() -> str:
    rel = platform.release()
    ver = platform.version()
    if rel and ver:
        return f"Windows {rel} ({ver})"
    return platform.platform()


def get_total_memory_bytes() -> int | None:
    """Lee la memoria física total en Windows mediante GlobalMemoryStatusEx (solo lectura)."""
    if os.name != "nt":
        return None
    try:
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        mem = MEMORYSTATUSEX()
        mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
            return int(mem.ullTotalPhys)
    except Exception:
        pass
    return None


def _oem_codepage() -> str:
    """Página de códigos OEM de la consola (cp850 en Windows en español)."""
    try:
        import ctypes

        return f"cp{ctypes.windll.kernel32.GetOEMCP()}"  # type: ignore[attr-defined]
    except Exception:
        return "cp850"


def decode_console_bytes(data: bytes | str | None, oem: str | None = None) -> str:
    """Decodifica la salida de una herramienta de consola de Windows.

    Cada herramienta escribe con su propia codificación: netsh, por ejemplo,
    puede escribir en UTF-8 aunque la consola use la página 850. Se prueba
    UTF-8 estricto y, si no encaja, la página OEM; como último recurso cp1252.
    """
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    if not data:
        return ""
    try:
        # utf-8-sig: PowerShell 5.1 puede anteponer el BOM al cambiar OutputEncoding.
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        pass
    try:
        return data.decode(oem or _oem_codepage())
    except (UnicodeDecodeError, LookupError):
        return data.decode("cp1252", errors="replace")


def repair_mojibake(text: str) -> str:
    """Repara texto UTF-8 que se decodificó con cp1252 o cp850 («pÃºblico», «S├¡»).

    Es todo o nada: si el texto mezcla partes bien y mal decodificadas, o lleva
    caracteres que no existen en esas páginas, se devuelve sin cambios. Los
    analizadores compensan con comparaciones tolerantes (p. ej. `p.{0,3}blic`).
    """
    if not text or text.isascii():
        return text
    for enc in ("cp1252", "cp850"):
        try:
            fixed = text.encode(enc).decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            continue
        if fixed != text:
            return fixed
    return text


class WindowsRunner:
    """Ejecuta herramientas nativas de Windows sin ventana y registra omisiones/errores."""

    def __init__(self, is_admin: bool) -> None:
        self.is_admin = is_admin
        self.skipped: list[str] = []
        self.errors: list[str] = []

    def _is_access_denied(self, text: str) -> bool:
        low = (text or "").lower()
        return any(p in low for p in ACCESS_DENIED_PATTERNS)

    def run(
        self,
        argv: list[str],
        *,
        label: str | None = None,
        timeout: int = 25,
        ok_codes: tuple[int, ...] = (0,),
        skip_on_error: bool = False,
        record_error: bool = True,
    ) -> tuple[str | None, str]:
        name = label or " ".join(argv)
        kwargs = subprocess_kwargs(timeout=timeout)
        # Se leen bytes y se decodifican aquí: cada herramienta usa su codificación.
        kwargs.pop("text", None)
        kwargs.pop("errors", None)
        try:
            proc = subprocess.run(argv, **kwargs)
        except FileNotFoundError:
            if skip_on_error:
                self.skipped.append(f"{name} (herramienta no disponible)")
                return None, "skipped"
            if record_error:
                self.errors.append(f"{name}: comando no disponible")
            return None, "error"
        except subprocess.TimeoutExpired:
            if skip_on_error:
                self.skipped.append(f"{name} (tiempo de espera agotado)")
                return None, "skipped"
            if record_error:
                self.errors.append(f"{name}: tiempo de espera agotado ({timeout}s)")
            return None, "error"
        except Exception as exc:
            if skip_on_error:
                self.skipped.append(f"{name} ({exc})")
                return None, "skipped"
            if record_error:
                self.errors.append(f"{name}: {exc}")
            return None, "error"

        stdout = decode_console_bytes(proc.stdout)
        stderr = decode_console_bytes(proc.stderr)
        if proc.returncode in ok_codes:
            return stdout, "ok"

        detail = (stderr or stdout or f"código {proc.returncode}").strip()[:220]
        if self._is_access_denied(detail):
            self.skipped.append(f"{name} (requiere permisos de Administrador)")
            return None, "skipped"
        if skip_on_error:
            self.skipped.append(f"{name} (no disponible o restringido)")
            return None, "skipped"
        if record_error:
            self.errors.append(f"{name}: {detail}")
        return None, "error"


def parse_tasklist_csv(raw: str | None) -> tuple[dict[int, str], list[dict[str, Any]]]:
    """Parsea `tasklist /FO CSV /NH` -> (mapa pid->proceso, filas de memoria)."""
    pid_map: dict[int, str] = {0: "System Idle Process", 4: "System"}
    rows: list[dict[str, Any]] = []
    if not raw:
        return pid_map, rows

    reader = csv.reader(io.StringIO(raw))
    for cols in reader:
        if len(cols) < 5:
            continue
        name = cols[0].strip()
        try:
            pid = int(cols[1].strip())
        except ValueError:
            continue
        pid_map[pid] = name
        digits = re.sub(r"[^\d]", "", cols[4])
        mem_kb = int(digits) if digits else 0
        rows.append(
            {
                "pid": pid,
                "cmd": name,
                "session": cols[2].strip(),
                "mem_mb": round(mem_kb / 1024.0, 1),
            }
        )
    return pid_map, rows


def is_expected_listening_windows(
    row: dict[str, Any], baseline: dict[str, Any], panel_port: int
) -> bool:
    proto = row["proto"]
    port = row["port"]
    proc = (row["proc"] or "").lower()
    scope = row["scope"]

    if proto == "tcp" and scope == "red" and port in REMOTE_ACCESS_PORTS:
        _, flag_key = REMOTE_ACCESS_PORTS[port]
        if port in set(baseline["expected_public_tcp_ports"]):
            return True
        return not baseline.get(flag_key, True)

    native, _ = classify_windows_system_port(row)
    if native == "system":
        return True
    if native == "impostor" and scope == "red":
        # Ni la línea base exime un puerto reservado de Windows servido por otro proceso.
        return False

    if scope == "red":
        if proto == "tcp":
            if port in set(baseline["expected_public_tcp_ports"]):
                return True
            # Los puertos dinámicos cambian al reiniciar: se aceptan por proceso.
            return port >= 49152 and bool(proc) and proc in {
                p.lower() for p in baseline.get("expected_public_tcp_processes", [])
            }
        if proto == "udp":
            if port in set(baseline["expected_public_udp_ports"]):
                return True
            if proc and proc in {
                p.lower() for p in baseline["expected_public_udp_processes"]
            }:
                return True
            for rng in baseline["expected_public_udp_ranges"]:
                if isinstance(rng, list) and len(rng) == 2 and rng[0] <= port <= rng[1]:
                    return True
        return False

    if proto == "tcp":
        if port == panel_port:
            return True
        if port in set(baseline["expected_local_tcp_ports"]):
            return True
        if proc and proc in {p.lower() for p in baseline["expected_local_processes"]}:
            return True
        return False

    return True


def parse_netstat_ano(
    raw: str | None,
    pid_map: dict[int, str],
    baseline: dict[str, Any],
    panel_port: int,
) -> tuple[list[dict[str, Any]] | None, list[dict[str, Any]] | None]:
    """Parsea `netstat -ano` en inglés y español -> (listening, established)."""
    if raw is None:
        return None, None

    prefixes = tuple(str(p).lower() for p in baseline["known_peer_prefixes"])
    browsers = {str(b).lower() for b in baseline["browsers"]}
    browser_stems = {b[:-4] if b.endswith(".exe") else b for b in browsers}
    browser_ports = {str(p) for p in baseline["browser_ports"]}
    outbound_ok = {str(p).lower() for p in baseline.get("expected_outbound_processes", [])}

    listening: list[dict[str, Any]] = []
    established: list[dict[str, Any]] = []

    for line in raw.splitlines():
        cols = line.split()
        if len(cols) < 4:
            continue
        proto = cols[0].lower()
        if proto not in ("tcp", "udp"):
            continue

        if proto == "tcp":
            if len(cols) < 5:
                continue
            local_raw, foreign_raw, state_raw, pid_raw = (
                cols[1],
                cols[2],
                cols[3].upper(),
                cols[4],
            )
            try:
                pid = int(pid_raw)
            except ValueError:
                pid = -1
            proc = pid_map.get(pid, "")

            if state_raw in ("LISTENING", "ESCUCHANDO"):
                host, port_s = split_addr(local_raw)
                try:
                    port = int(port_s)
                except ValueError:
                    continue
                row: dict[str, Any] = {
                    "proto": "tcp",
                    "addr": host,
                    "port": port,
                    "pid": pid if pid >= 0 else None,
                    "proc": proc,
                    "scope": local_scope(host),
                }
                row["system"], row["service"] = classify_windows_system_port(row)
                row["expected"] = is_expected_listening_windows(
                    row, baseline, panel_port
                )
                listening.append(row)
            elif state_raw in ("ESTABLISHED", "ESTABLECIDO"):
                peer_host, peer_port = split_addr(foreign_raw)
                peer_ip = peer_host.strip("[]")
                proc_low = proc.lower()
                proc_stem = proc_low[:-4] if proc_low.endswith(".exe") else proc_low
                is_browser = proc_low in browsers or proc_stem in browser_stems
                known = (
                    peer_ip.lower().startswith(prefixes)
                    or (is_browser and peer_port in browser_ports)
                    or (bool(proc_low) and proc_low in outbound_ok)
                )
                established.append(
                    {
                        "proto": "tcp",
                        "local": local_raw,
                        "peer": foreign_raw,
                        "peer_ip": peer_ip,
                        "peer_port": peer_port,
                        "pid": pid if pid >= 0 else None,
                        "proc": proc,
                        "known": known,
                    }
                )
        else:
            # UDP: proto local foreign pid
            local_raw, pid_raw = cols[1], cols[3]
            try:
                pid = int(pid_raw)
            except ValueError:
                pid = -1
            host, port_s = split_addr(local_raw)
            try:
                port = int(port_s)
            except ValueError:
                continue
            row = {
                "proto": "udp",
                "addr": host,
                "port": port,
                "pid": pid if pid >= 0 else None,
                "proc": pid_map.get(pid, ""),
                "scope": local_scope(host),
            }
            row["system"], row["service"] = classify_windows_system_port(row)
            row["expected"] = is_expected_listening_windows(row, baseline, panel_port)
            listening.append(row)

    listening.sort(
        key=lambda r: (0 if r["scope"] == "red" else 1, r["proto"], r["port"])
    )
    return listening, established


def build_remote_access_summary(
    listening: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    ports_info: list[dict[str, Any]] = []
    if listening is None:
        return {
            "rdp_listening": None,
            "ssh_listening": None,
            "smb_exposed": None,
            "ports": [
                {"port": p, "name": name, "listening": None, "scope": None, "proc": ""}
                for p, (name, _) in REMOTE_ACCESS_PORTS.items()
            ],
        }

    flags = {"rdp": False, "ssh": False, "smb": False}
    for port, (name, _) in REMOTE_ACCESS_PORTS.items():
        matches = [r for r in listening if r["proto"] == "tcp" and r["port"] == port]
        red_matches = [r for r in matches if r["scope"] == "red"]
        chosen = red_matches[0] if red_matches else (matches[0] if matches else None)
        is_red = bool(red_matches)
        if port == 3389:
            flags["rdp"] = is_red
        elif port == 22:
            flags["ssh"] = is_red
        elif port == 445:
            flags["smb"] = is_red
        ports_info.append(
            {
                "port": port,
                "name": name,
                "listening": bool(matches),
                "exposed_network": is_red,
                "scope": chosen["scope"] if chosen else None,
                "addr": chosen["addr"] if chosen else "",
                "proc": chosen["proc"] if chosen else "",
            }
        )

    return {
        "rdp_listening": flags["rdp"],
        "ssh_listening": flags["ssh"],
        "smb_exposed": flags["smb"],
        "ports": ports_info,
    }


def _norm_fw_policy(text: str) -> tuple[str | None, str | None]:
    low = text.lower()
    inbound: str | None = None
    outbound: str | None = None
    for part in low.split(","):
        p = part.strip()
        if "inbound" in p or "entrada" in p:
            if "block" in p or "bloquear" in p:
                inbound = "deny"
            elif "allow" in p or "permitir" in p:
                inbound = "allow"
        elif "outbound" in p or "salida" in p:
            if "allow" in p or "permitir" in p:
                outbound = "allow"
            elif "block" in p or "bloquear" in p:
                outbound = "deny"
    return inbound, outbound


FIREWALL_PROFILE_NAMES = {"domain": "Dominio", "private": "Privado", "public": "Público"}


def _new_fw_profile(key: str) -> dict[str, Any]:
    return {
        "key": key,
        "name": FIREWALL_PROFILE_NAMES[key],
        "state": "unknown",
        "state_raw": "",
        "inbound": None,
        "outbound": None,
        "policy_raw": "",
    }


def _norm_fw_state(value: str) -> str:
    """Normaliza el estado de un perfil (inglés/español, tolerante a acentos rotos).

    netsh en español imprime `ACTIVAR`/`DESACTIVAR`; otras versiones usan
    `ACTIVADO`, `Habilitado`, `ON`... Se compara por prefijo y se comprueba
    antes la forma negativa, porque «desactivar» contiene «activ».
    """
    low = unicodedata.normalize("NFKD", value.strip()).encode("ascii", "ignore").decode().lower()
    if low in ("off", "false", "0", "no") or low.startswith(("desactiv", "deshabilit", "inactiv")):
        return "off"
    if low in ("on", "true", "1", "si", "yes") or low.startswith(("activ", "habilit")):
        return "on"
    return "unknown"


def _finalize_firewall(result: dict[str, Any], profiles_by_key: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Ordena los perfiles y calcula estado global y directivas por defecto."""
    ordered = [profiles_by_key[k] for k in ("domain", "private", "public") if k in profiles_by_key]
    result["profiles"] = ordered
    result["missing_profiles"] = [
        FIREWALL_PROFILE_NAMES[k] for k in ("domain", "private", "public") if k not in profiles_by_key
    ]
    states = [p["state"] for p in ordered]
    if ordered:
        # Solo es «activo» si se han leído los tres perfiles y todos están encendidos.
        if all(s == "on" for s in states) and not result["missing_profiles"]:
            result["status"] = "active"
        elif all(s == "off" for s in states):
            result["status"] = "inactive"
        elif any(s == "off" for s in states):
            result["status"] = "partial"

        inbounds = [p["inbound"] for p in ordered if p["inbound"]]
        outbounds = [p["outbound"] for p in ordered if p["outbound"]]
        result["defaults"]["incoming"] = (
            "allow" if "allow" in inbounds else (inbounds[0] if inbounds else None)
        )
        result["defaults"]["outgoing"] = (
            "deny" if "deny" in outbounds else (outbounds[0] if outbounds else None)
        )
        result["defaults"]["raw"] = ordered[0].get("policy_raw", "")
    return result


def _empty_firewall(checked: bool, raw: str | None, source: str) -> dict[str, Any]:
    return {
        "engine": "windows_defender_firewall",
        "source": source,
        "checked": checked,
        "status": "unknown",
        "logging": None,
        "profiles": [],
        "defaults": {"incoming": None, "outgoing": None, "routed": None, "raw": ""},
        "rules": [],
        "rules_total": 0,
        "raw": (raw or "").strip(),
    }


def parse_netsh_profiles(raw: str | None, state: str = "ok") -> dict[str, Any]:
    """Parsea `netsh advfirewall show allprofiles` en inglés y español."""
    result: dict[str, Any] = {
        "engine": "windows_defender_firewall",
        "source": "netsh",
        "checked": state == "ok" and raw is not None,
        "status": "unknown",
        "logging": None,
        "profiles": [],
        "defaults": {
            "incoming": None,
            "outgoing": None,
            "routed": None,
            "raw": "",
        },
        "rules": [],
        "rules_total": 0,
        "raw": (raw or "").strip(),
    }
    if not result["checked"] or not raw:
        return result

    profiles_by_key: dict[str, dict[str, Any]] = {}
    current_key: str | None = None

    for line in repair_mojibake(raw).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("---"):
            continue
        low = stripped.lower()

        # Cabeceras de perfil (inglés y español, tolerante a acentos/codepage)
        if stripped.endswith(":"):
            key = None
            if "domain" in low or "dominio" in low:
                key = "domain"
            elif "private" in low or "privad" in low:
                key = "private"
            elif "public" in low or re.search(r"p.{0,3}blic", low):
                key = "public"
            if key:
                current_key = key
                profiles_by_key.setdefault(key, _new_fw_profile(key))
                continue
            if "perfil" in low or "profile" in low:
                # Cabecera de perfil no reconocida: sus líneas no deben aplicarse
                # al perfil anterior (daría por activo un perfil apagado).
                current_key = None
                continue

        if not current_key:
            continue

        m_state = re.match(r"^(?:state|estado)\s+(\S+)", stripped, re.IGNORECASE)
        if m_state:
            val = m_state.group(1).strip()
            norm = _norm_fw_state(val)
            # Una línea extraña («Estado de notificación…») no pisa un estado ya leído.
            if norm != "unknown" or profiles_by_key[current_key]["state"] == "unknown":
                profiles_by_key[current_key]["state_raw"] = val
                profiles_by_key[current_key]["state"] = norm
            continue

        m_pol = re.match(
            r"^(?:firewall\s+policy|directiva\s+de\s+firewall)\s{2,}(.+)$",
            stripped,
            re.IGNORECASE,
        )
        if m_pol:
            pol_raw = m_pol.group(1).strip()
            inb, outb = _norm_fw_policy(pol_raw)
            profiles_by_key[current_key]["inbound"] = inb
            profiles_by_key[current_key]["outbound"] = outb
            profiles_by_key[current_key]["policy_raw"] = pol_raw

    return _finalize_firewall(result, profiles_by_key)


PS_FIREWALL_CMD = [
    "powershell",
    "-NoProfile",
    "-NonInteractive",
    "-Command",
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
    "Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,"
    "@{n='Enabled';e={[string]$_.Enabled}},"
    "@{n='In';e={[string]$_.DefaultInboundAction}},"
    "@{n='Out';e={[string]$_.DefaultOutboundAction}} | ConvertTo-Json -Compress",
]

# Valores numéricos de los enum de NetSecurity por si llegan sin convertir a texto.
_PS_GPO_BOOL = {0: "off", 1: "on", 2: "on"}  # False, True, NotConfigured (por defecto activo)
_PS_ACTION = {0: None, 2: "allow", 4: "deny"}  # NotConfigured, Allow, Block


_ACTION_ES = {"deny": "bloquear", "allow": "permitir"}


def _ps_state(value: Any) -> tuple[str, str]:
    if isinstance(value, bool):
        return ("on" if value else "off"), str(value)
    if isinstance(value, int):
        return _PS_GPO_BOOL.get(value, "unknown"), str(value)
    text = str(value or "").strip()
    if text.lower() == "notconfigured":
        return "on", text
    return _norm_fw_state(text), text


def _ps_action(value: Any, default_not_configured: str) -> tuple[str | None, str]:
    if isinstance(value, int) and not isinstance(value, bool):
        action = _PS_ACTION.get(value)
        return (action or default_not_configured), str(value)
    text = str(value or "").strip()
    low = text.lower()
    if low in ("block", "4"):
        return "deny", text
    if low in ("allow", "2"):
        return "allow", text
    if low in ("notconfigured", "0", ""):
        return default_not_configured, text
    return None, text


def parse_ps_firewall_json(raw: str | None, state: str = "ok") -> dict[str, Any]:
    """Parsea `Get-NetFirewallProfile | ConvertTo-Json` (independiente del idioma).

    Devuelve la misma estructura que `parse_netsh_profiles`. Si la salida no
    contiene perfiles reconocibles, queda `checked=False` para usar netsh.
    """
    result = _empty_firewall(False, raw, "powershell")
    if state != "ok" or not raw or not raw.strip():
        return result
    try:
        data = json.loads(raw.lstrip("\ufeff"))
    except (ValueError, TypeError):
        return result
    items = data if isinstance(data, list) else [data]

    profiles_by_key: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        key = str(item.get("Name") or "").strip().lower()
        if key not in FIREWALL_PROFILE_NAMES:
            continue
        prof = _new_fw_profile(key)
        prof["state"], prof["state_raw"] = _ps_state(item.get("Enabled"))
        # Sin configurar, Windows bloquea la entrada y permite la salida.
        prof["inbound"], in_raw = _ps_action(item.get("In"), "deny")
        prof["outbound"], out_raw = _ps_action(item.get("Out"), "allow")
        prof["policy_raw"] = (
            f"Entrada: {_ACTION_ES.get(prof['inbound'], '?')} ({in_raw or '—'}) · "
            f"Salida: {_ACTION_ES.get(prof['outbound'], '?')} ({out_raw or '—'})"
        )
        profiles_by_key[key] = prof

    if not profiles_by_key:
        return result
    result["checked"] = True
    return _finalize_firewall(result, profiles_by_key)


def collect_running_services(runner: Any) -> int | None:
    """Cuenta los servicios en ejecución con `sc query type= service`.

    Sin `state=`, `sc query` ya lista solo los activos (`state= active` no es un
    valor válido y devuelve el error 87). La etiqueta cambia con el idioma.
    """
    raw, state = runner.run(
        ["sc", "query", "type=", "service"],
        label="sc query (servicios activos)",
        timeout=15,
        record_error=False,
    )
    if state != "ok" or not raw:
        return None
    return len(re.findall(r"^\s*(?:SERVICE_NAME|NOMBRE_SERVICIO)\s*:", raw, re.MULTILINE))


def collect_firewall(runner: Any) -> dict[str, Any]:
    """Lee el estado del cortafuegos: PowerShell primero y netsh como respaldo.

    `Get-NetFirewallProfile` devuelve valores que no dependen del idioma de
    Windows; netsh se usa si PowerShell no está disponible o no responde.
    Las reglas entrantes se siguen leyendo con netsh.
    """
    skipped = getattr(runner, "skipped", None)
    errors = getattr(runner, "errors", None)
    marks = (len(skipped) if skipped is not None else 0, len(errors) if errors is not None else 0)

    ps_raw, ps_state = runner.run(
        PS_FIREWALL_CMD,
        label="PowerShell Get-NetFirewallProfile",
        timeout=15,
        record_error=False,
    )
    firewall = parse_ps_firewall_json(ps_raw, ps_state)

    def known(fw: dict[str, Any]) -> int:
        return sum(1 for p in fw["profiles"] if p["state"] != "unknown") if fw["checked"] else -1

    ps_usable = (
        firewall["checked"]
        and not firewall.get("missing_profiles")
        and all(p["state"] != "unknown" for p in firewall["profiles"])
    )
    if not ps_usable:
        fw_raw, fw_state = runner.run(
            ["netsh", "advfirewall", "show", "allprofiles"],
            label="netsh advfirewall show allprofiles",
            timeout=20,
        )
        netsh_fw = parse_netsh_profiles(fw_raw, fw_state)
        # Solo se sustituye PowerShell si netsh reconoce más perfiles (o PowerShell no sirvió).
        if not firewall["checked"] or known(netsh_fw) > known(firewall):
            firewall = netsh_fw

    # Un fallo de PowerShell no es una omisión si el estado se obtuvo igualmente.
    if firewall["checked"] and firewall["source"] == "netsh":
        if skipped is not None:
            del skipped[marks[0]:marks[0] + sum(1 for x in skipped[marks[0]:] if "Get-NetFirewallProfile" in x)]
        if errors is not None:
            del errors[marks[1]:marks[1] + sum(1 for x in errors[marks[1]:] if "Get-NetFirewallProfile" in x)]

    if firewall["checked"]:
        rules_raw, rules_state = runner.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "dir=in"],
            label="netsh advfirewall rules",
            timeout=25,
            skip_on_error=True,
            record_error=False,
        )
        if rules_state == "ok" and rules_raw:
            parsed_rules, rules_total = parse_netsh_inbound_rules(rules_raw, limit=40)
            firewall["rules"] = parsed_rules
            firewall["rules_total"] = rules_total
    return firewall


def parse_netsh_inbound_rules(
    raw: str | None, limit: int = 40
) -> tuple[list[dict[str, str]], int]:
    """Parsea `netsh advfirewall firewall show rule name=all dir=in` (EN + ES)."""
    if not raw:
        return [], 0

    blocks: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in repair_mojibake(raw).splitlines():
        stripped = line.strip()
        if not stripped:
            if cur:
                blocks.append(cur)
                cur = {}
            continue
        if stripped.startswith("---"):
            continue
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        k_low = key.strip().lower()
        v = val.strip()
        if k_low in ("rule name", "nombre de regla"):
            if cur:
                blocks.append(cur)
                cur = {}
            cur["name"] = v
        elif k_low in ("enabled", "habilitada", "habilitado"):
            cur["enabled"] = v.lower()
        elif k_low in ("direction", "dirección") or k_low.startswith("direcci"):
            cur["direction"] = v.lower()
        elif k_low in ("profiles", "perfiles"):
            cur["profile"] = v
        elif k_low in ("action", "acción") or k_low.startswith("acci"):
            cur["action"] = v.lower()
        elif k_low in ("localport", "puerto local"):
            cur["port"] = v
        elif k_low in ("remoteip", "ip remota"):
            cur["remote"] = v
        elif k_low in ("protocol", "protocolo"):
            cur["proto"] = v
    if cur:
        blocks.append(cur)

    allow_rules: list[dict[str, str]] = []
    for b in blocks:
        enabled = b.get("enabled", "")
        action = b.get("action", "")
        # «Sí» puede llegar con la tilde rota («S¡», «SÃ­»): basta con que empiece por «s».
        if not (enabled in ("yes", "sí", "si") or (enabled.startswith("s") and len(enabled) <= 3)):
            continue
        if not (action.startswith("allow") or action.startswith("permitir")):
            continue
        proto = (b.get("proto") or "Any").upper()
        port = b.get("port") or "Any"
        to_val = f"{port}/{proto}" if port.lower() not in ("any", "cualquiera") else proto
        allow_rules.append(
            {
                "to": to_val,
                "action": "ALLOW IN",
                "from": b.get("remote") or "Any",
                "comment": b.get("name") or "",
                "profile": b.get("profile") or "",
            }
        )

    return allow_rules[:limit], len(allow_rules)


def parse_defender_json(raw: str | None, state: str = "ok") -> dict[str, Any]:
    """Parsea la salida JSON de `Get-MpComputerStatus`."""
    result: dict[str, Any] = {
        "checked": False,
        "available": False,
        "antivirus_enabled": None,
        "realtime_enabled": None,
        "service_enabled": None,
        "antispyware_enabled": None,
        "signature_age_days": None,
        "quick_scan_age_days": None,
        "raw": (raw or "").strip(),
    }
    if state != "ok" or not raw or not raw.strip():
        return result
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return result
    if not isinstance(parsed, dict):
        return result

    def _opt_bool(key: str) -> bool | None:
        v = parsed.get(key)
        return bool(v) if isinstance(v, bool) else None

    def _opt_int(key: str) -> int | None:
        v = parsed.get(key)
        try:
            return int(v) if v is not None else None
        except (ValueError, TypeError):
            return None

    result.update(
        {
            "checked": True,
            "available": True,
            "antivirus_enabled": _opt_bool("AntivirusEnabled"),
            "realtime_enabled": _opt_bool("RealTimeProtectionEnabled"),
            "service_enabled": _opt_bool("AMServiceEnabled"),
            "antispyware_enabled": _opt_bool("AntispywareEnabled"),
            "signature_age_days": _opt_int("AntivirusSignatureAge"),
            "quick_scan_age_days": _opt_int("QuickScanAge"),
        }
    )
    return result


def parse_ps_processes_json(
    raw: str | None, total_ram_bytes: int | None = None
) -> list[dict[str, Any]]:
    if not raw or not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return []
    items = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
    total_mb = (total_ram_bytes / (1024 * 1024)) if total_ram_bytes else None
    rows: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        ws_bytes = item.get("WorkingSet64") or 0
        mem_mb = round(float(ws_bytes) / (1024 * 1024), 1)
        mem_pct = round((mem_mb / total_mb) * 100.0, 1) if total_mb and total_mb > 0 else 0.0
        cpu_val = item.get("CPU")
        cpu_num = round(float(cpu_val), 1) if isinstance(cpu_val, (int, float)) else 0.0
        rows.append(
            {
                "user": str(item.get("UserName") or "—"),
                "pid": int(item.get("Id") or 0),
                "cpu": cpu_num,
                "mem": mem_pct,
                "mem_mb": mem_mb,
                "cmd": str(item.get("ProcessName") or "?"),
            }
        )
    rows.sort(key=lambda r: (r["cpu"], r["mem_mb"]), reverse=True)
    return rows[:20]


def procs_from_tasklist(
    tasklist_rows: list[dict[str, Any]], total_ram_bytes: int | None = None
) -> list[dict[str, Any]]:
    total_mb = (total_ram_bytes / (1024 * 1024)) if total_ram_bytes else None
    rows: list[dict[str, Any]] = []
    for item in tasklist_rows:
        mem_mb = float(item.get("mem_mb") or 0.0)
        mem_pct = round((mem_mb / total_mb) * 100.0, 1) if total_mb and total_mb > 0 else 0.0
        rows.append(
            {
                "user": item.get("session") or "—",
                "pid": int(item.get("pid") or 0),
                "cpu": 0.0,
                "mem": mem_pct,
                "mem_mb": mem_mb,
                "cmd": str(item.get("cmd") or "?"),
            }
        )
    rows.sort(key=lambda r: r["mem_mb"], reverse=True)
    return rows[:20]


def collect_registry_run_entries(
    baseline: dict[str, Any],
    *,
    winreg_module: Any = None,
) -> list[dict[str, Any]]:
    """Lee claves Run / RunOnce en modo estrictamente solo lectura (`KEY_READ`)."""
    reg = winreg_module
    if reg is None:
        if os.name != "nt":
            return []
        try:
            import winreg as reg  # type: ignore[no-redef]
        except ImportError:
            return []

    known_names = {str(n).lower() for n in baseline.get("windows_run_entries", [])}
    targets = [
        ("HKCU", reg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "Run"),
        ("HKCU", reg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce"),
        ("HKLM", reg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "Run"),
        ("HKLM", reg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce"),
        (
            "HKLM",
            reg.HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "Run (WOW64)",
        ),
    ]
    entries: list[dict[str, Any]] = []
    for hive_label, hive_const, subkey, key_label in targets:
        try:
            with reg.OpenKey(hive_const, subkey, 0, reg.KEY_READ) as handle:
                idx = 0
                while True:
                    try:
                        name, value, _vtype = reg.EnumValue(handle, idx)
                    except OSError:
                        break
                    idx += 1
                    cmd = str(value)
                    entries.append(
                        {
                            "hive": hive_label,
                            "key": key_label,
                            "name": str(name),
                            "command": cmd,
                            "suspicious": bool(WINDOWS_SUSPICIOUS_RE.search(cmd)),
                            "known": str(name).lower() in known_names,
                        }
                    )
        except OSError:
            continue
    entries.sort(key=lambda e: (0 if e["suspicious"] else 1, e["hive"], e["name"].lower()))
    return entries


def collect_startup_folder(baseline: dict[str, Any]) -> tuple[list[str], list[str]]:
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return [], []
    startup_dir = os.path.join(
        appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"
    )
    try:
        items = sorted(
            f
            for f in os.listdir(startup_dir)
            if f.lower() != "desktop.ini"
        )
    except OSError:
        items = []
    base = {str(x).lower() for x in baseline.get("windows_startup_files", [])}
    extra = [x for x in items if x.lower() not in base]
    return items, extra


def parse_schtasks_csv(
    raw: str | None,
    baseline: dict[str, Any],
    *,
    limit: int = 50,
) -> tuple[list[dict[str, Any]], int]:
    """Parsea `schtasks /Query /FO CSV /V` (EN + ES), filtrando tareas de Microsoft y deshabilitadas."""
    if not raw or not raw.strip():
        return [], 0

    known_tasks = {str(t).lower() for t in baseline.get("windows_scheduled_tasks", [])}
    seen: set[str] = set()
    tasks: list[dict[str, Any]] = []

    reader = csv.DictReader(io.StringIO(raw))
    for row in reader:
        if not row:
            continue

        def pick(*keys: str) -> str:
            for k in keys:
                if k in row and row[k] is not None:
                    return str(row[k]).strip()
            for rk, rv in row.items():
                if not rk or rv is None:
                    continue
                rkl = rk.strip().lower()
                for k in keys:
                    if rkl == k.lower() or rkl.startswith(k.lower()[:12]):
                        return str(rv).strip()
            return ""

        name = pick("TaskName", "Nombre de tarea")
        if not name or name in ("TaskName", "Nombre de tarea"):
            continue
        if name in seen:
            continue
        # Excluir tareas integradas de Microsoft
        if name.lower().startswith("\\microsoft\\"):
            continue

        status = pick("Status", "Estado")
        if status.lower() in ("disabled", "deshabilitado", "deshabilitada"):
            continue

        cmd = pick("Task To Run", "Tarea que se ejecutará", "Tarea que se ejecutar")
        author = pick("Author", "Autor")
        run_as = pick("Run As User", "Ejecutar como usuario")
        seen.add(name)

        tasks.append(
            {
                "name": name,
                "status": status or "Ready",
                "command": cmd,
                "author": author,
                "run_as": run_as,
                "suspicious": bool(WINDOWS_SUSPICIOUS_RE.search(cmd)),
                "known": name.lower() in known_tasks,
            }
        )

    tasks.sort(key=lambda t: (0 if t["suspicious"] else 1, t["name"].lower()))
    return tasks[:limit], len(tasks)


def parse_winget_upgrade(raw: str | None, state: str = "ok") -> dict[str, Any]:
    """Parsea la tabla de texto de `winget upgrade` (EN + ES)."""
    if state != "ok" or raw is None:
        return {
            "manager": "winget",
            "checked": False,
            "upgradable": None,
            "list": [],
            "total_truncated": False,
        }

    lines = raw.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    sep_idx = -1
    for i, ln in enumerate(lines):
        if re.match(r"^\s*-{10,}\s*$", ln):
            sep_idx = i
            break

    if sep_idx == -1:
        return {
            "manager": "winget",
            "checked": True,
            "upgradable": 0,
            "list": [],
            "total_truncated": False,
        }

    parsed: list[dict[str, str]] = []
    for ln in lines[sep_idx + 1 :]:
        s = ln.strip()
        if not s:
            continue
        low = s.lower()
        if (
            re.match(r"^\d+\s+(?:upgrades?|actualizacion)", low)
            or low.startswith(("the following", "los siguientes", "no installed"))
            or "explicit targeting" in low
            or "destino explícito" in low
        ):
            break
        parts = re.split(r"\s{2,}", s)
        if len(parts) >= 4:
            name = parts[0]
            pkg_id = parts[1]
            cur_ver = parts[2]
            new_ver = parts[3]
            source = parts[4] if len(parts) >= 5 else "winget"
            parsed.append(
                {
                    "name": name,
                    "repo": source,
                    "id": pkg_id,
                    "current_version": cur_ver,
                    "new_version": new_ver,
                    "arch": pkg_id,
                    "raw": s,
                }
            )
        else:
            # Fallback por tokens desde la derecha: ... <id> <version> <available> [source]
            toks = s.split()
            if len(toks) >= 4:
                source = toks[-1] if toks[-1].lower() in ("winget", "msstore") else "winget"
                offset = 1 if source == toks[-1] and len(toks) >= 5 else 0
                new_ver = toks[-1 - offset]
                cur_ver = toks[-2 - offset]
                pkg_id = toks[-3 - offset]
                name = " ".join(toks[: -3 - offset]) or pkg_id
                parsed.append(
                    {
                        "name": name,
                        "repo": source,
                        "id": pkg_id,
                        "current_version": cur_ver,
                        "new_version": new_ver,
                        "arch": pkg_id,
                        "raw": s,
                    }
                )

    return {
        "manager": "winget",
        "checked": True,
        "upgradable": len(parsed),
        "list": parsed[:150],
        "total_truncated": len(parsed) > 150,
    }


def build_findings(
    *,
    baseline: dict[str, Any],
    baseline_meta: dict[str, Any],
    lst: list[dict[str, Any]] | None,
    est: list[dict[str, Any]] | None,
    remote_access: dict[str, Any],
    firewall: dict[str, Any],
    defender: dict[str, Any],
    files_info: dict[str, Any],
    updates: dict[str, Any],
    skipped: list[str],
    errors: list[str],
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    # Sin línea base el panel no sabe qué es nuevo: lo que no es sospechoso se agrupa
    # en avisos bajos en vez de marcar cada elemento como «nuevo».
    has_baseline = bool(baseline_meta.get("loaded"))
    unreviewed_run: list[str] = []
    unreviewed_tasks: list[str] = []

    def add(
        sev: str,
        category: str,
        title: str,
        msg: str,
        explain: str,
        action: str,
    ) -> None:
        findings.append(
            {
                "sev": sev,
                "category": category,
                "title": title,
                "msg": msg,
                "explain": explain,
                "action": action,
            }
        )

    if not baseline_meta["loaded"]:
        add(
            "info",
            "sistema",
            "Sin archivo de línea base personalizado",
            f"Usando valores genéricos; no existe {baseline_meta['path']}",
            "Sin una línea base propia del equipo, programas legítimos de inicio o puertos habituales pueden aparecer como novedades.",
            "Ejecuta `python src\\collector.py --init-baseline` y revisa el JSON generado.",
        )

    # Puertos críticos de acceso remoto (RDP 3389, OpenSSH 22, SMB 445)
    fw_blocks_inbound = (
        firewall.get("checked")
        and firewall.get("status") == "active"
        and firewall.get("defaults", {}).get("incoming") == "deny"
    )
    for pinfo in remote_access.get("ports", []):
        port = pinfo["port"]
        name = pinfo["name"]
        _, flag_key = REMOTE_ACCESS_PORTS[port]
        if not (
            pinfo.get("exposed_network")
            and baseline.get(flag_key, True)
            and port not in set(baseline["expected_public_tcp_ports"])
        ):
            continue
        proc_low = (pinfo.get("proc") or "").lower()
        smb_explicit = "expect_smb_disabled" in baseline_meta.get("explicit_keys", [])
        if port == 445 and not smb_explicit and proc_low in ("system", ""):
            # SMB viene activo de serie en Windows: salvo que la línea base pida
            # explícitamente tenerlo desactivado, no es una alerta alta; su gravedad
            # depende de si el cortafuegos bloquea la entrada.
            sev = "baja" if fw_blocks_inbound else "media"
            fw_txt = (
                "el cortafuegos está activo y bloquea la entrada por defecto"
                if fw_blocks_inbound
                else "el cortafuegos no bloquea la entrada en todos los perfiles (o no se pudo comprobar)"
            )
            add(
                sev,
                "ssh",
                "Compartir archivos (SMB, puerto 445) activo",
                f"tcp/445 ({pinfo.get('proc') or '?'}) escuchando en {pinfo.get('addr') or 'red'}; {fw_txt}.",
                "Windows deja SMB activo por defecto para compartir carpetas e impresoras. Si no compartes nada en red, es superficie de ataque innecesaria.",
                "Si no compartes carpetas, desactiva «Uso compartido de archivos e impresoras» en la configuración de red; si lo usas, pon `\"expect_smb_disabled\": false` en tu línea base.",
            )
            continue
        add(
            "alta",
            "ssh",
            f"Puerto de acceso remoto {name} ({port}) expuesto a la red",
            f"tcp/{port} ({pinfo.get('proc') or '?'}) escuchando en {pinfo.get('addr') or 'red'}.",
            f"Exponer {name} (puerto {port}) hacia la red aumenta el riesgo de intrusión lateral o ataques de fuerza bruta si no lo necesitas activo.",
            f"Verifica el servicio con `netstat -ano | findstr :{port}` y revisa las reglas entrantes en Windows Defender Firewall.",
        )

    # Otros puertos en escucha: agrupados por (proto, puerto, proceso) para que
    # IPv4 e IPv6 del mismo servicio cuenten una sola vez.
    groups: dict[tuple[str, int, str, str], list[dict[str, Any]]] = {}
    native_ok: dict[tuple[str, int], str] = {}
    native_ephemeral: set[int] = set()
    dyn_udp: dict[str, list[dict[str, Any]]] = {}
    for row in lst or []:
        if row["proto"] == "tcp" and row["scope"] == "red" and row["port"] in REMOTE_ACCESS_PORTS:
            continue
        if row.get("system") == "system" and row["scope"] == "red":
            if row.get("service") == EPHEMERAL_UDP_DESC:
                native_ephemeral.add(row["port"])
            else:
                native_ok[(row["proto"], row["port"])] = row.get("service") or ""
            continue
        if row["expected"]:
            continue
        if (
            row["scope"] == "red"
            and row["proto"] == "udp"
            and row["port"] >= 49152
            and row["proc"]
            and row.get("system") is None
        ):
            # netstat lista aquí también sockets de cliente (QUIC, mDNS...): no es
            # lo mismo que un servicio escuchando, así que se agrupa por programa.
            dyn_udp.setdefault(row["proc"], []).append(row)
            continue
        scope_key = "red" if row["scope"] == "red" else "local"
        groups.setdefault((row["proto"], row["port"], row["proc"] or "", scope_key), []).append(row)

    for (proto, port, proc, scope_key), rows in groups.items():
        row = rows[0]
        addrs = ", ".join(dict.fromkeys(r["addr"] for r in rows))
        pids = ", ".join(dict.fromkeys(str(r.get("pid")) for r in rows))
        if scope_key == "red":
            if row.get("system") == "impostor":
                add(
                    "alta",
                    "red",
                    f"Puerto del sistema servido por un proceso inesperado: {proto}/{port}",
                    f"{proto}/{port} ({row.get('service')}) lo sirve {proc} (PID {pids}) en {addrs}; en Windows lo abre normalmente un proceso del sistema.",
                    "Un programa que ocupa un puerto reservado a un servicio de Windows puede estar haciéndose pasar por él.",
                    f"Comprueba el ejecutable con `tasklist /FI \"PID eq {row.get('pid')}\"` y su ruta en el Administrador de tareas (pestaña Detalles).",
                )
            elif row.get("system") == "unverified":
                add(
                    "baja",
                    "red",
                    f"Puerto nativo de Windows sin proceso verificable: {proto}/{port}",
                    f"{proto}/{port} ({row.get('service')}) en {addrs} (PID {pids}), sin nombre de proceso.",
                    "Es un puerto que Windows usa de serie, pero no se pudo confirmar qué proceso lo abrió (el proceso pudo terminar entre comprobaciones).",
                    f"Vuelve a ejecutar la auditoría o consulta el PID con `netstat -ano | findstr :{port}`.",
                )
            elif not proc:
                add(
                    "info",
                    "red",
                    f"Puerto de red {proto}/{port} sin proceso identificable",
                    f"Puerto {proto}/{port} en {addrs} (PID {pids}).",
                    "El puerto escucha en interfaces de red, pero no pudo asociarse al nombre del proceso con los permisos actuales.",
                    f"Ejecuta `netstat -ano | findstr :{port}` y consulta el PID en el Administrador de tareas.",
                )
            else:
                add(
                    "alta",
                    "red",
                    f"Puerto nuevo expuesto a la red: {proto}/{port}",
                    f"{proto}/{port} ({proc}, PID {pids}) escuchando en {addrs}.",
                    "Un servicio enlazado a todas las interfaces o a la LAN puede ser alcanzado por otros equipos si el firewall lo permite.",
                    f"Inspecciona el proceso con `tasklist /FI \"PID eq {row.get('pid')}\"` y revisa las reglas con `netsh advfirewall firewall show rule name=all dir=in`.",
                )
        elif proto == "tcp":
            add(
                ("media" if has_baseline else "baja") if proc else "info",
                "red",
                f"Puerto local fuera de línea base: tcp/{port}",
                f"tcp/{port} ({proc or 'PID ' + pids}) escuchando en {addrs}.",
                "Aunque solo escucha en loopback (127.0.0.1/::1), conviene confirmar qué aplicación local abrió este puerto.",
                f"Comprueba el proceso con `tasklist /FI \"PID eq {row.get('pid')}\"`.",
            )

    for proc, rows in sorted(dyn_udp.items(), key=lambda kv: kv[0].lower()):
        ports = sorted({r["port"] for r in rows})
        add(
            "baja",
            "red",
            f"Puertos UDP dinámicos de {proc} ({len(ports)})",
            f"udp {', '.join(str(p) for p in ports[:12])}{' …' if len(ports) > 12 else ''} abiertos por {proc} en {', '.join(dict.fromkeys(r['addr'] for r in rows))}.",
            "Los programas abren puertos UDP altos para su propio tráfico (vídeo, QUIC, detección en la red local). Cambian en cada arranque.",
            f"Si reconoces {proc}, añádelo a `expected_public_udp_processes` en tu línea base.",
        )

    if native_ok or native_ephemeral:
        listed = ", ".join(
            f"{proto}/{port}" for proto, port in sorted(native_ok, key=lambda k: (k[0], k[1]))[:20]
        ) or "ninguno fijo"
        extra = "" if len(native_ok) <= 20 else f" y {len(native_ok) - 20} más"
        eph = (
            f" Además, {len(native_ephemeral)} puerto(s) UDP efímero(s) de svchost.exe (cambian en cada arranque)."
            if native_ephemeral
            else ""
        )
        add(
            "info",
            "red",
            f"Servicios de red nativos de Windows ({len(native_ok)} puertos)",
            f"Puertos abiertos por servicios del sistema con su proceso esperado: {listed}{extra}.{eph}",
            "Son puertos que Windows abre de serie (RPC, NetBIOS, detección de dispositivos, hora...). Se comprueba que los sirve el proceso habitual.",
            "No requiere acción. Si no usas la red local para compartir ni descubrir dispositivos, puedes limitar la detección de redes en la configuración de red.",
        )

    # Conexiones salientes no habituales, agrupadas por programa
    by_proc: dict[str, list[dict[str, Any]]] = {}
    for conn in est or []:
        if not conn["known"]:
            by_proc.setdefault(conn["proc"] or f"PID {conn.get('pid')}", []).append(conn)
    ordered_conns = sorted(by_proc.items(), key=lambda kv: (-len(kv[1]), kv[0].lower()))
    if ordered_conns and not has_baseline:
        summary = ", ".join(f"{proc} ({len(conns)})" for proc, conns in ordered_conns[:10])
        extra = "" if len(ordered_conns) <= 10 else f" y {len(ordered_conns) - 10} más"
        add(
            "baja",
            "red",
            f"Conexiones de {len(ordered_conns)} programa(s) a IP no habituales (sin línea base)",
            f"{summary}{extra}.",
            "Sin línea base no se puede saber cuáles son habituales en tu equipo. Muchas son de programas normales (actualizaciones, sincronización, telemetría).",
            "Revisa la lista y crea tu línea base con `python src\\collector.py --init-baseline`: los programas que reconozcas quedarán aceptados en `expected_outbound_processes`.",
        )
        ordered_conns = []
    for proc, conns in ordered_conns:
        peers = list(dict.fromkeys(c["peer"] for c in conns))
        add(
            "media",
            "red",
            f"Conexiones salientes a IP no habituales: {proc} ({len(conns)})",
            f"{proc} -> {', '.join(peers[:5])}{' …' if len(peers) > 5 else ''}",
            "Conexiones establecidas hacia direcciones fuera de tus prefijos conocidos o de los puertos web de tus navegadores conviene comprobarlas.",
            f"Si reconoces {proc}, añádelo a `expected_outbound_processes` en tu línea base; si no, revisa las IP con `netstat -ano`.",
        )

    # Windows Defender Firewall
    if firewall.get("checked"):
        disabled_profiles = [
            p["name"] for p in firewall.get("profiles", []) if p.get("state") == "off"
        ]
        if disabled_profiles:
            add(
                "alta",
                "firewall",
                "Windows Defender Firewall desactivado en perfil(es): " + ", ".join(disabled_profiles),
                f"Perfiles con Estado OFF/DESACTIVADO: {', '.join(disabled_profiles)}.",
                "Tener uno o más perfiles del cortafuegos desactivados deja expuestos los puertos locales frente a la red actual.",
                "Comprueba el estado detallado con `netsh advfirewall show allprofiles`.",
            )
        elif firewall.get("defaults", {}).get("incoming") == "allow":
            add(
                "alta",
                "firewall",
                "Política entrante permisiva en Windows Defender Firewall",
                f"Directiva detectada: {firewall['defaults'].get('raw')}",
                "Permitir por defecto el tráfico entrante debilita el filtrado frente a servicios recién iniciados.",
                "Revisa las directivas con `netsh advfirewall show allprofiles`.",
            )
        unknown_profiles = [
            p for p in firewall.get("profiles", []) if p.get("state") == "unknown"
        ]
        missing = firewall.get("missing_profiles") or []
        if unknown_profiles or missing or not firewall.get("profiles"):
            parts = [f"{p.get('name')}: «{p.get('state_raw') or 'sin dato'}»" for p in unknown_profiles]
            if missing and firewall.get("profiles"):
                parts.append("sin datos del perfil " + ", ".join(missing))
            detail = ", ".join(parts) or "no se encontró ningún perfil en la salida"
            add(
                "baja",
                "firewall",
                "Estado del cortafuegos no reconocido",
                f"No se pudo interpretar el estado ({detail}).",
                "El panel no ha sabido leer si el cortafuegos está activo, así que no puede avisarte si algún perfil está desactivado.",
                "Comprueba el estado en Seguridad de Windows o con `netsh advfirewall show allprofiles`, y si puedes, comparte esa salida para mejorar el panel.",
            )

    # Windows Defender Antivirus
    if defender.get("checked"):
        if defender.get("realtime_enabled") is False or defender.get("antivirus_enabled") is False:
            add(
                "alta",
                "firewall",
                "Protección en tiempo real de Windows Defender desactivada",
                f"AntivirusEnabled={defender.get('antivirus_enabled')}, RealTimeProtectionEnabled={defender.get('realtime_enabled')}.",
                "Sin protección en tiempo real activa (salvo que uses otro antivirus gestionado), el equipo queda más expuesto a malware.",
                "Verifica el estado en Seguridad de Windows o con `powershell -Command \"Get-MpComputerStatus\"`.",
            )
        elif (
            defender.get("signature_age_days") is not None
            and defender["signature_age_days"] > 7
        ):
            add(
                "media",
                "firewall",
                f"Firmas de Windows Defender desactualizadas ({defender['signature_age_days']} días)",
                f"AntivirusSignatureAge = {defender['signature_age_days']} días.",
                "Mantener actualizadas las definiciones de virus permite detectar amenazas recientes.",
                "Comprueba Windows Update o ejecuta `powershell -Command \"Get-MpComputerStatus | Select AntivirusSignatureLastUpdated\"`.",
            )

    # Persistencia: Registro Run / RunOnce
    for entry in files_info.get("run_entries", []):
        if entry["suspicious"]:
            add(
                "alta",
                "persistencia",
                f"Entrada sospechosa en Registro ({entry['hive']}\\{entry['key']}): {entry['name']}",
                f"{entry['hive']}\\{entry['key']} -> {entry['name']} = {entry['command']}",
                "El comando de inicio automático contiene patrones frecuentes en scripts ofuscados o de persistencia (PowerShell codificado, cmd /c, mshta, wscript, %TEMP%, curl o certutil).",
                f"Inspecciona la clave en solo lectura con `reg query \"{entry['hive']}\\Software\\Microsoft\\Windows\\CurrentVersion\\{entry['key'].split()[0]}\" /v \"{entry['name']}\"`.",
            )
        elif not entry["known"] and not has_baseline:
            unreviewed_run.append(entry["name"])
        elif not entry["known"]:
            add(
                "media",
                "persistencia",
                f"Entrada nueva en Registro ({entry['hive']}\\{entry['key']}): {entry['name']}",
                f"{entry['name']} = {entry['command']}",
                "Los programas listados en claves Run/RunOnce se inician automáticamente al arrancar Windows o iniciar sesión.",
                "Confirma si corresponde a una aplicación que instalaste; si es legítima, añádela a `windows_run_entries` en tu línea base.",
            )

    if unreviewed_run:
        add(
            "baja",
            "persistencia",
            f"{len(unreviewed_run)} programas de inicio sin revisar (sin línea base)",
            "Registro Run/RunOnce: " + ", ".join(unreviewed_run[:15]) + (" …" if len(unreviewed_run) > 15 else "") + ".",
            "Sin línea base no se puede saber cuáles son nuevos. Ninguno contiene comandos sospechosos; si los hubiera, aparecerían como alerta alta.",
            "Revísalos y crea tu línea base con `python src\\collector.py --init-baseline`: a partir de ahí solo se avisará de los nuevos.",
        )

    # Persistencia: Carpeta Startup
    if files_info.get("autostart_extra") and not has_baseline:
        extra_files = files_info["autostart_extra"]
        add(
            "baja",
            "persistencia",
            f"{len(extra_files)} archivo(s) en la carpeta Inicio sin revisar (sin línea base)",
            "Carpeta Startup: " + ", ".join(extra_files[:15]) + ".",
            "Cualquier acceso directo o script en la carpeta Startup se ejecuta al iniciar tu sesión.",
            "Revísalos en `%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup` y crea tu línea base.",
        )
    elif files_info.get("autostart_extra"):
        add(
            "media",
            "persistencia",
            "Archivos nuevos en la carpeta Inicio de usuario (Startup)",
            "Elementos fuera de línea base: " + ", ".join(files_info["autostart_extra"]),
            "Cualquier acceso directo o script en la carpeta Startup se ejecuta automáticamente al iniciar tu sesión.",
            "Inspecciona el destino de cada archivo en `%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup`.",
        )

    # Persistencia: Tareas programadas
    for task in files_info.get("scheduled_tasks", []):
        if task["suspicious"]:
            add(
                "alta",
                "persistencia",
                f"Tarea programada con comando sospechoso: {task['name']}",
                f"Acción: {task['command']} (Usuario: {task['run_as'] or '?'})",
                "La acción de la tarea programada incluye comandos de descarga o ejecución encadenada frecuentemente abusados para persistencia.",
                f"Inspecciona el detalle completo con `schtasks /Query /TN \"{task['name']}\" /FO LIST /V`.",
            )
        elif not task["known"] and not has_baseline:
            unreviewed_tasks.append(task["name"])
        elif not task["known"]:
            add(
                "media",
                "persistencia",
                f"Tarea programada activa fuera de línea base: {task['name']}",
                f"Acción: {task['command'] or '(sin comando)'}",
                "Las tareas programadas fuera de \\Microsoft\\ permiten ejecuciones periódicas automáticas.",
                f"Comprueba su origen con `schtasks /Query /TN \"{task['name']}\" /FO LIST /V`.",
            )
    if unreviewed_tasks:
        add(
            "baja",
            "persistencia",
            f"{len(unreviewed_tasks)} tareas programadas sin revisar (sin línea base)",
            "Tareas fuera de \\Microsoft\\: " + ", ".join(unreviewed_tasks[:15]) + (" …" if len(unreviewed_tasks) > 15 else "") + ".",
            "Sin línea base no se puede saber cuáles son nuevas. Ninguna contiene comandos sospechosos; si los hubiera, aparecerían como alerta alta.",
            "Revísalas y crea tu línea base con `python src\\collector.py --init-baseline`.",
        )

    # Actualizaciones winget
    if updates.get("upgradable"):
        add(
            "baja",
            "paquetes",
            f"{updates['upgradable']} actualización(es) disponibles en winget",
            f"winget informa {updates['upgradable']} paquete(s) con versión más reciente.",
            "Mantener las aplicaciones al día corrige fallos de seguridad conocidos en software de escritorio.",
            "Consulta los detalles en la pestaña Resumen o con `winget upgrade`.",
        )

    for err in errors:
        add(
            "info",
            "sistema",
            "Comprobación no completada",
            err,
            "Una herramienta nativa de Windows devolvió un error; los datos de esa área pueden estar incompletos.",
            "Prueba el comando manualmente en PowerShell para ver el detalle completo.",
        )
    if skipped:
        add(
            "info",
            "sistema",
            f"{len(skipped)} comprobación(es) omitidas o restringidas",
            "Omitidas: " + "; ".join(skipped),
            "El colector nunca solicita elevación UAC de forma automática; ciertas consultas de Defender, tareas o herramientas opcionales como winget pueden requerir permisos adicionales o no estar instaladas.",
            "Abre el bloque de ayuda de Permisos de Administrador en el panel para saber cómo generar un informe puntual con privilegios si lo necesitas.",
        )

    return sort_findings(findings)


def init_baseline(
    *,
    baseline_path: str | None,
    panel_port: int,
    force: bool,
) -> int:
    _user, home, is_admin = get_target_user()
    target = (
        os.path.expanduser(baseline_path)
        if baseline_path
        else default_baseline_path(home, for_windows=True)
    )
    if os.path.exists(target) and not force:
        print(
            f"Ya existe una línea base en {target}. Usa --force si deseas sobrescribirla.",
            file=sys.stderr,
        )
        return 1

    runner = WindowsRunner(is_admin=is_admin)
    empty_base = normalize_baseline({})
    tl_raw, _ = runner.run(["tasklist", "/FO", "CSV", "/NH"], record_error=False)
    pid_map, _ = parse_tasklist_csv(tl_raw)
    ns_raw, _ = runner.run(["netstat", "-ano"], record_error=False)
    lst, est = parse_netstat_ano(ns_raw, pid_map, empty_base, panel_port)
    lst = lst or []
    est = est or []

    run_entries = collect_registry_run_entries(empty_base)
    startup_files, _ = collect_startup_folder(empty_base)
    st_raw, _ = runner.run(
        ["schtasks", "/Query", "/FO", "CSV", "/V"],
        timeout=30,
        skip_on_error=True,
        record_error=False,
    )
    sched_tasks, _ = parse_schtasks_csv(st_raw, empty_base)

    remote = build_remote_access_summary(lst)
    local_tcp = sorted(
        {
            r["port"]
            for r in lst
            if r["scope"] == "local"
            and r["proto"] == "tcp"
            and r["port"] != panel_port
        }
    )

    # En red solo se aprenden puertos de terceros: los nativos ya los cubre
    # WINDOWS_SYSTEM_PORTS (comprobando su proceso), los servidos por un proceso
    # inesperado o sin proceso no se dan por buenos, y los TCP del rango dinámico
    # (49152-65535) cambian al reiniciar, así que se avisan en vez de guardarse.
    def learnable(r: dict[str, Any]) -> bool:
        return r["scope"] == "red" and r.get("system") is None

    public_tcp_set: set[int] = set()
    dynamic_tcp: set[tuple[int, str]] = set()
    for r in lst:
        if not learnable(r) or r["proto"] != "tcp" or r["port"] in REMOTE_ACCESS_PORTS:
            continue
        if r["port"] >= 49152:
            dynamic_tcp.add((r["port"], r["proc"] or "?"))
        else:
            public_tcp_set.add(r["port"])
    public_tcp = sorted(public_tcp_set)
    generic_procs = {"svchost.exe", "system", "lsass.exe", "services.exe", "wininit.exe", "spoolsv.exe"}
    public_tcp_procs = sorted(
        {proc for _port, proc in dynamic_tcp if proc != "?" and proc.lower() not in generic_procs}
    )
    # Los UDP dinámicos (49152+) tampoco se guardan por puerto: se aceptan por proceso.
    public_udp = sorted(
        {r["port"] for r in lst if learnable(r) and r["proto"] == "udp" and r["port"] < 49152}
    )
    public_udp_procs = sorted(
        {
            r["proc"]
            for r in lst
            if learnable(r)
            and r["proto"] == "udp"
            and r["proc"]
            and r["proc"].lower() not in generic_procs
        }
    )
    outbound_procs = sorted(
        {
            c["proc"]
            for c in est
            if not c["known"] and c["proc"] and c["proc"].lower() not in generic_procs
        }
    )
    suspicious_native = sorted(
        {f"{r['proto']}/{r['port']} ({r['proc'] or '?'})" for r in lst if r.get("system") == "impostor"}
    )
    clean_run = sorted({e["name"] for e in run_entries if not e["suspicious"]})
    clean_tasks = sorted({t["name"] for t in sched_tasks if not t["suspicious"]})

    generated: dict[str, Any] = {
        "os": "windows",
        # El acceso remoto nunca se acepta en silencio: si lo necesitas, cámbialo a mano.
        "expect_rdp_disabled": True,
        "expect_ssh_disabled": True,
        "expected_local_tcp_ports": local_tcp,
        "expected_local_processes": [],
        "expected_public_tcp_ports": public_tcp,
        "expected_public_tcp_processes": public_tcp_procs,
        "expected_public_udp_ports": public_udp,
        "expected_public_udp_ranges": [],
        "expected_public_udp_processes": public_udp_procs,
        "expected_outbound_processes": outbound_procs,
        "known_peer_prefixes": list(DEFAULT_BASELINE["known_peer_prefixes"]),
        "browsers": ["msedge.exe", "chrome.exe", "firefox.exe", "brave.exe"],
        "browser_ports": list(DEFAULT_BASELINE["browser_ports"]),
        "windows_run_entries": clean_run,
        "windows_startup_files": startup_files,
        "windows_scheduled_tasks": clean_tasks,
    }
    if not remote["smb_exposed"]:
        # SMB estaba desactivado: si aparece más adelante, será una alerta alta.
        generated["expect_smb_disabled"] = True

    write_private_json(target, generated)
    print(f"Línea base inicial (Windows) creada en: {target}")
    print(
        f"  Acceso remoto detectado en red: RDP={bool(remote['rdp_listening'])} · SSH={bool(remote['ssh_listening'])} · SMB={bool(remote['smb_exposed'])}"
    )
    print(
        f"  Puertos locales TCP: {len(local_tcp)} · Puertos red TCP/UDP: {len(public_tcp)}/{len(public_udp)}"
    )
    print(
        f"  Registro Run: {len(clean_run)} · Inicio Startup: {len(startup_files)} · Tareas no-Microsoft: {len(clean_tasks)}"
    )
    if remote["rdp_listening"]:
        print(
            "  AVISO: Escritorio remoto (RDP, 3389) está activo. No se ha aceptado: si lo usas a propósito, "
            'pon "expect_rdp_disabled": false en el archivo.'
        )
    if remote["ssh_listening"]:
        print(
            "  AVISO: OpenSSH (22) está activo. No se ha aceptado: si lo usas a propósito, "
            'pon "expect_ssh_disabled": false en el archivo.'
        )
    if remote["smb_exposed"]:
        print(
            "  AVISO: Compartir archivos (SMB, 445) está activo, como viene de serie en Windows. "
            "Seguirá apareciendo con gravedad baja o media según el cortafuegos; si no compartes "
            'carpetas, desactívalo. Si lo usas, pon "expect_smb_disabled": false.'
        )
    if dynamic_tcp:
        listed = ", ".join(f"{port} ({proc})" for port, proc in sorted(dynamic_tcp))
        print(
            f"  AVISO: puertos TCP del rango dinámico no guardados (cambian al reiniciar): {listed}."
        )
        if public_tcp_procs:
            print(
                "  Se aceptan por nombre de proceso en puertos dinámicos: "
                + ", ".join(public_tcp_procs)
                + ". Revisa que sean programas que reconoces."
            )
    if outbound_procs:
        print(
            "  Se aceptan conexiones salientes de: "
            + ", ".join(outbound_procs)
            + ". Revisa que sean programas que reconoces (svchost.exe y otros genéricos no se aceptan)."
        )
    if suspicious_native:
        print(
            "  AVISO: puertos del sistema servidos por un proceso inesperado (no se han aceptado): "
            + ", ".join(suspicious_native)
        )
    print("Revisa el archivo manualmente para confirmar que todo lo registrado es legítimo.")
    return 0


def collect_updates(runner: Any, *, check_updates: bool) -> dict[str, Any]:
    """Consulta actualizaciones con winget solo si se pide (`--check-updates`).

    `winget upgrade` se conecta a Internet y acepta los términos de sus orígenes,
    así que no encaja con «local y sin peticiones externas» por defecto. Sin la
    opción, la sección queda como no comprobada y no cuenta como omisión.
    """
    if not check_updates:
        result = parse_winget_upgrade(None, "skipped")
        result["optional"] = True
        return result
    if not shutil.which("winget"):
        runner.skipped.append("winget upgrade (winget no está disponible en PATH)")
        return parse_winget_upgrade(None, "skipped")
    wg_raw, wg_state = runner.run(
        ["winget", "upgrade", "--accept-source-agreements", "--disable-interactivity"],
        label="winget upgrade",
        timeout=25,
        ok_codes=(0,),
        skip_on_error=True,
    )
    return parse_winget_upgrade(wg_raw, wg_state)


def run_audit(
    *,
    baseline_path: str | None,
    output_dir: str | None,
    panel_port: int,
    check_updates: bool = False,
) -> int:
    user, home, is_admin = get_target_user()
    target_baseline = (
        os.path.expanduser(baseline_path)
        if baseline_path
        else default_baseline_path(home, for_windows=True)
    )
    target_dir = (
        os.path.expanduser(output_dir)
        if output_dir
        else default_output_dir(home, for_windows=True)
    )
    ensure_private_dir(target_dir)

    try:
        baseline, baseline_meta = load_baseline(
            target_baseline, explicit=bool(baseline_path)
        )
    except Exception as exc:
        print(f"Error al cargar línea base: {exc}", file=sys.stderr)
        return 2

    runner = WindowsRunner(is_admin=is_admin)
    total_ram = get_total_memory_bytes()

    # Procesos y mapeo PID -> proceso
    tl_raw, _ = runner.run(["tasklist", "/FO", "CSV", "/NH"], label="tasklist /FO CSV /NH")
    pid_map, tl_rows = parse_tasklist_csv(tl_raw)

    ps_procs_cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
        "Get-Process | Sort-Object -Property CPU -Descending | Select-Object -First 20 ProcessName,Id,CPU,WorkingSet64 | ConvertTo-Json -Compress",
    ]
    ps_procs_raw, ps_procs_state = runner.run(
        ps_procs_cmd,
        label="PowerShell Get-Process",
        timeout=15,
        record_error=False,
    )
    procs = (
        parse_ps_processes_json(ps_procs_raw, total_ram)
        if ps_procs_state == "ok"
        else []
    )
    if not procs:
        procs = procs_from_tasklist(tl_rows, total_ram)

    # Red: puertos en escucha y conexiones establecidas
    ns_raw, _ = runner.run(["netstat", "-ano"], label="netstat -ano", timeout=20)
    lst, est = parse_netstat_ano(ns_raw, pid_map, baseline, panel_port)
    remote_access = build_remote_access_summary(lst)

    # Servicios activos (conteo rápido de solo lectura)
    running_count = collect_running_services(runner)

    # Windows Defender Firewall (PowerShell con respaldo netsh)
    firewall = collect_firewall(runner)

    # Windows Defender Antivirus (solo lectura, opcional)
    def_cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
        "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AMServiceEnabled,AntispywareEnabled,AntivirusSignatureAge,QuickScanAge | ConvertTo-Json -Compress",
    ]
    def_raw, def_state = runner.run(
        def_cmd,
        label="PowerShell Get-MpComputerStatus (Windows Defender)",
        timeout=15,
        skip_on_error=True,
    )
    defender = parse_defender_json(def_raw, def_state)

    # Persistencia: Registro Run/RunOnce + Startup + Tareas programadas
    run_entries = collect_registry_run_entries(baseline)
    startup_files, startup_extra = collect_startup_folder(baseline)
    st_raw, _ = runner.run(
        ["schtasks", "/Query", "/FO", "CSV", "/V"],
        label="schtasks /Query /FO CSV /V",
        timeout=30,
        skip_on_error=True,
    )
    sched_tasks, sched_total = parse_schtasks_csv(st_raw, baseline, limit=50)

    files_info = {
        "run_entries": run_entries,
        "autostart": startup_files,
        "autostart_extra": startup_extra,
        "scheduled_tasks": sched_tasks,
        "scheduled_tasks_total": sched_total,
        "systemd_user": [],
        "systemd_user_extra": [],
        "systemd_user_missing": [],
        "launchers": [],
        "local_bin": [],
    }

    # Actualizaciones winget (opcional: se conecta a Internet)
    updates = collect_updates(runner, check_updates=check_updates)

    findings = build_findings(
        baseline=baseline,
        baseline_meta=baseline_meta,
        lst=lst,
        est=est,
        remote_access=remote_access,
        firewall=firewall,
        defender=defender,
        files_info=files_info,
        updates=updates,
        skipped=runner.skipped,
        errors=runner.errors,
    )

    status = compute_status(findings, runner.skipped, runner.errors)
    score = compute_health_score(findings, runner.skipped, runner.errors)

    ssh_compat = {
        "listening22": remote_access["ssh_listening"],
        "rdp_listening3389": remote_access["rdp_listening"],
        "smb_exposed445": remote_access["smb_exposed"],
        "accepted": None,
        "failed": None,
        "authorized_keys_bytes": None,
        "authorized_keys_count": 0,
        "window_days": 7,
    }

    now = datetime.now()
    data: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "os": "windows",
        "os_detail": detect_os_detail(),
        "ts": now.isoformat(timespec="seconds"),
        "host": socket.gethostname(),
        "user": user,
        "is_root": is_admin,
        "is_admin": is_admin,
        "status": status,
        "score": score,
        "baseline": baseline_meta,
        "findings": findings,
        "listening": lst or [],
        "established": est or [],
        "net_ok": lst is not None and est is not None,
        "procs": procs,
        "failed": [],
        "running_count": running_count,
        "cron": {"crontab": [], "cron_d": [], "cron_d_extra": [], "crontab_extra": []},
        "remote_access": remote_access,
        "ssh": ssh_compat,
        "defender": defender,
        "fail2ban": {
            "checked": False,
            "jail": "sshd",
            "active": None,
            "currently_failed": None,
            "total_failed": None,
            "currently_banned": None,
            "total_banned": None,
            "banned_ips": [],
            "raw": "",
        },
        "updates": updates,
        "apt": updates,
        "firewall": firewall,
        "ufw": firewall,
        "files": files_info,
        "skipped": runner.skipped,
        "errors": runner.errors,
    }

    filename = now.strftime("audit-%Y-%m-%d_%H%M%S.json")
    for fname in (filename, "latest.json"):
        write_private_json(os.path.join(target_dir, fname), data)

    non_info = sum(1 for f in findings if f["sev"] != "info")
    print(
        f"{status} (índice {score}/100): {non_info} hallazgo(s) relevantes ({len(findings)} total). Guardado en {os.path.join(target_dir, filename)}"
    )
    return 0
