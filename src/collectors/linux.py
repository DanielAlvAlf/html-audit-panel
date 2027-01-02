"""Colector de auditoría de seguridad en solo lectura para Linux.

Preserva íntegramente las comprobaciones de solo lectura (`sudo -n`, directorios
`0700`, archivos `0600`, reporte honesto de omisiones y errores).
"""
from __future__ import annotations

import os
import platform
try:
    import pwd
except ImportError:  # Windows: el módulo solo existe en sistemas POSIX.
    pwd = None  # type: ignore[assignment]
import re
import socket
import subprocess
import sys
import time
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
    load_baseline,
    local_scope,
    normalize_baseline,
    sort_findings,
    split_addr,
    write_private_json,
)

SUSPICIOUS_EXEC_RE = re.compile(
    r"/tmp/|curl\b|wget\b|bash\s+-c|sh\s+-c|base64\b|nc\s+-e|ncat\b|/dev/tcp/",
    re.IGNORECASE,
)

SUDO_DENIED_PATTERNS = (
    "a password is required",
    "se requiere una contraseña",
    "password is required",
    "not allowed to execute",
    "no tiene permitido ejecutar",
    "no tty present",
    "terminal is required",
)


def get_target_user() -> tuple[str, str, int, int, bool]:
    """Determina el usuario efectivo propietario de los informes y la línea base."""
    is_root = os.geteuid() == 0
    user = os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
    pw = pwd.getpwnam(user)
    return user, pw.pw_dir, pw.pw_uid, pw.pw_gid, is_root


def detect_os_detail() -> str:
    pretty = ""
    try:
        with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("PRETTY_NAME="):
                    pretty = line.split("=", 1)[1].strip().strip('"')
                    break
    except OSError:
        pass
    kernel = platform.release()
    if pretty:
        return f"{pretty} (Linux {kernel})"
    return f"Linux {kernel}"


class CommandRunner:
    """Ejecuta comandos estrictamente de solo lectura y registra omisiones o errores."""

    def __init__(self, is_root: bool) -> None:
        self.is_root = is_root
        self.skipped: list[str] = []
        self.errors: list[str] = []

    def _is_sudo_denial(self, stderr: str) -> bool:
        low = (stderr or "").lower()
        return low.startswith("sudo:") or any(p in low for p in SUDO_DENIED_PATTERNS)

    def run(
        self,
        argv: list[str],
        *,
        root: bool = False,
        timeout: int = 60,
        fallback: bool = False,
        ok_codes: tuple[int, ...] = (0,),
        record_error: bool = True,
    ) -> tuple[str | None, str]:
        name = " ".join(argv)
        if root and not self.is_root:
            try:
                proc = subprocess.run(
                    ["sudo", "-n", *argv],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                if proc.returncode in ok_codes:
                    return proc.stdout, "ok"
                stderr = (proc.stderr or proc.stdout or "").strip()
                if not self._is_sudo_denial(stderr):
                    if record_error:
                        self.errors.append(
                            f"{name}: {stderr[:220] or f'código {proc.returncode}'}"
                        )
                    return None, "error"
            except FileNotFoundError:
                pass
            except Exception as exc:
                if record_error:
                    self.errors.append(f"{name}: {exc}")
                return None, "error"

            note = (
                " (ejecutado sin sudo: pueden faltar nombres de proceso)"
                if fallback
                else ""
            )
            self.skipped.append(name + note)
            if not fallback:
                return None, "skipped"

        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except FileNotFoundError:
            if record_error:
                self.errors.append(f"{name}: comando no instalado")
            return None, "error"
        except Exception as exc:
            if record_error:
                self.errors.append(f"{name}: {exc}")
            return None, "error"

        if proc.returncode not in ok_codes:
            msg = (proc.stderr or proc.stdout or f"código {proc.returncode}").strip()[
                :220
            ]
            if record_error:
                self.errors.append(f"{name}: {msg}")
            return None, "error"
        return proc.stdout, "ok"


def extract_procname(extra: str) -> str:
    match = re.search(r'\(\("([^"]+)"', extra or "")
    return match.group(1) if match else ""


def is_expected_listening(
    row: dict[str, Any], baseline: dict[str, Any], panel_port: int
) -> bool:
    proto = row["proto"]
    port = row["port"]
    proc = row["proc"]
    addr = row["addr"]
    scope = row["scope"]

    if port == 22 and proto == "tcp":
        return not baseline["expect_ssh_disabled"]

    if scope == "red":
        if proto == "tcp":
            return port in set(baseline["expected_public_tcp_ports"])
        if proto == "udp":
            if port in set(baseline["expected_public_udp_ports"]):
                return True
            if proc and proc in set(baseline["expected_public_udp_processes"]):
                return True
            for rng in baseline["expected_public_udp_ranges"]:
                if isinstance(rng, list) and len(rng) == 2 and rng[0] <= port <= rng[1]:
                    return True
            if (
                baseline["allow_dhcpv6_link_local"]
                and port == 546
                and proc in ("NetworkManager", "systemd-networkd", "dhclient")
                and addr.lower().startswith(("[fe80:", "fe80:"))
            ):
                return True
        return False

    if proto == "tcp":
        if port == panel_port:
            return True
        if port in set(baseline["expected_local_tcp_ports"]):
            return True
        if proc and proc in set(baseline["expected_local_processes"]):
            return True
        return False

    return True


def collect_listening(
    runner: CommandRunner, baseline: dict[str, Any], panel_port: int
) -> list[dict[str, Any]] | None:
    rows: list[dict[str, Any]] = []
    for proto, flag in (("tcp", "-tlnpH"), ("udp", "-ulnpH")):
        out, _ = runner.run(["ss", flag], root=True, fallback=True)
        if out is None:
            return None
        for line in out.splitlines():
            cols = line.split(None, 5)
            if len(cols) < 5:
                continue
            host, port_s = split_addr(cols[3])
            try:
                port = int(port_s)
            except ValueError:
                continue
            row = {
                "proto": proto,
                "addr": host,
                "port": port,
                "proc": extract_procname(cols[5] if len(cols) > 5 else ""),
                "scope": local_scope(host),
            }
            row["expected"] = is_expected_listening(row, baseline, panel_port)
            rows.append(row)
    rows.sort(key=lambda r: (0 if r["scope"] == "red" else 1, r["proto"], r["port"]))
    return rows


def collect_established(
    runner: CommandRunner, baseline: dict[str, Any]
) -> list[dict[str, Any]] | None:
    out, _ = runner.run(
        ["ss", "-tupnH", "state", "established"], root=True, fallback=True
    )
    if out is None:
        return None
    prefixes = tuple(str(p) for p in baseline["known_peer_prefixes"])
    browsers = {str(b).lower() for b in baseline["browsers"]}
    browser_ports = {str(p) for p in baseline["browser_ports"]}
    rows: list[dict[str, Any]] = []
    for line in out.splitlines():
        cols = line.split(None, 5)
        if len(cols) < 5:
            continue
        peer_host, peer_port = split_addr(cols[4])
        peer_ip = peer_host.strip("[]")
        proc = extract_procname(cols[5] if len(cols) > 5 else "")
        known = peer_ip.startswith(prefixes) or (
            proc.lower() in browsers and peer_port in browser_ports
        )
        rows.append(
            {
                "proto": cols[0],
                "local": cols[3],
                "peer": cols[4],
                "peer_ip": peer_ip,
                "peer_port": peer_port,
                "proc": proc,
                "known": known,
            }
        )
    return rows


def collect_procs(runner: CommandRunner) -> list[dict[str, Any]]:
    out, _ = runner.run(["ps", "-eo", "user:16,pid,pcpu,pmem,comm", "--sort=-pcpu"])
    rows: list[dict[str, Any]] = []
    for line in (out or "").splitlines()[1:21]:
        cols = line.split(None, 4)
        if len(cols) == 5:
            try:
                rows.append(
                    {
                        "user": cols[0],
                        "pid": int(cols[1]),
                        "cpu": float(cols[2]),
                        "mem": float(cols[3]),
                        "cmd": cols[4],
                    }
                )
            except ValueError:
                continue
    return rows


def list_dir(path: str) -> list[str]:
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def collect_files(home: str, baseline: dict[str, Any]) -> dict[str, Any]:
    now = time.time()
    autostart = list_dir(os.path.join(home, ".config", "autostart"))

    sysd_root = os.path.join(home, ".config", "systemd", "user")
    systemd_user: list[str] = []
    if os.path.isdir(sysd_root):
        for root_dir, _dirs, files in os.walk(sysd_root):
            for fname in files:
                systemd_user.append(
                    os.path.relpath(os.path.join(root_dir, fname), sysd_root)
                )
    systemd_user.sort()

    known_launchers = set(baseline["launchers"])
    launcher_prefixes = tuple(str(p) for p in baseline["launcher_prefixes"])
    appdir = os.path.join(home, ".local", "share", "applications")
    launchers: list[dict[str, Any]] = []
    for name in list_dir(appdir):
        full = os.path.join(appdir, name)
        try:
            mtime = os.path.getmtime(full)
        except OSError:
            continue
        exec_lines: list[str] = []
        if name.endswith(".desktop") and os.path.isfile(full):
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    exec_lines = [ln.strip()[5:] for ln in fh if ln.startswith("Exec=")]
            except OSError:
                pass
        suspicious = any(SUSPICIOUS_EXEC_RE.search(cmd) for cmd in exec_lines)
        known = name in known_launchers or (
            bool(launcher_prefixes) and name.startswith(launcher_prefixes)
        )
        launchers.append(
            {
                "name": name,
                "mtime": datetime.fromtimestamp(mtime).isoformat(timespec="minutes"),
                "recent": (now - mtime) < 8 * 86400,
                "exec": exec_lines[:2],
                "suspicious": suspicious,
                "known": known,
            }
        )

    known_bin = set(baseline["local_bin"])
    bin_dir = os.path.join(home, ".local", "bin")
    local_bin = [
        {
            "name": name,
            "kind": (
                "enlace" if os.path.islink(os.path.join(bin_dir, name)) else "archivo"
            ),
            "known": name in known_bin,
        }
        for name in list_dir(bin_dir)
    ]

    base_sysd = set(baseline["systemd_user"])
    base_auto = set(baseline["autostart"])
    return {
        "autostart": autostart,
        "autostart_extra": sorted(set(autostart) - base_auto),
        "systemd_user": systemd_user,
        "systemd_user_extra": sorted(set(systemd_user) - base_sysd),
        "systemd_user_missing": sorted(base_sysd - set(systemd_user)),
        "launchers": launchers,
        "local_bin": local_bin,
    }


def _norm_policy(word: str) -> str:
    low = word.strip().lower()
    mapping = {
        "deny": "deny",
        "denegar": "deny",
        "allow": "allow",
        "permitir": "allow",
        "reject": "reject",
        "rechazar": "reject",
        "disabled": "disabled",
        "desactivado": "disabled",
    }
    return mapping.get(low, low)


def parse_ufw(raw: str | None, state: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "engine": "ufw",
        "checked": state == "ok" and raw is not None,
        "status": "unknown",
        "logging": None,
        "defaults": {
            "incoming": None,
            "outgoing": None,
            "routed": None,
            "raw": "",
        },
        "rules": [],
        "raw": (raw or "").strip(),
    }
    if not result["checked"] or not raw:
        return result

    lines = raw.splitlines()
    in_rules = False
    action_re = re.compile(
        r"\s{2,}(ALLOW|DENY|REJECT|LIMIT|PERMITIR|DENEGAR|RECHAZAR|LIMITAR)"
        r"(?:\s+(IN|OUT|FWD))?\s{2,}",
        re.IGNORECASE,
    )

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("--"):
            in_rules = True
            continue
        if not in_rules:
            low = stripped.lower()
            if low.startswith(("status:", "estado:")):
                val = stripped.split(":", 1)[1].strip().lower()
                if "inactiv" in val:
                    result["status"] = "inactive"
                elif "activ" in val:
                    result["status"] = "active"
            elif low.startswith(("logging:", "registro:")):
                result["logging"] = stripped.split(":", 1)[1].strip()
            elif low.startswith(("default:", "por defecto:")):
                dval = stripped.split(":", 1)[1].strip()
                result["defaults"]["raw"] = dval
                for part in dval.split(","):
                    m = re.match(r"\s*([a-zA-Z]+)\s*\(([^)]+)\)", part.strip())
                    if not m:
                        continue
                    policy = _norm_policy(m.group(1))
                    direction = m.group(2).strip().lower()
                    if direction in ("incoming", "entrante"):
                        result["defaults"]["incoming"] = policy
                    elif direction in ("outgoing", "saliente"):
                        result["defaults"]["outgoing"] = policy
                    elif direction in ("routed", "enrutado"):
                        result["defaults"]["routed"] = policy
        else:
            comment = ""
            rule_text = stripped
            if " # " in rule_text:
                rule_text, comment = rule_text.split(" # ", 1)
                comment = comment.strip()
            m = action_re.search(rule_text)
            if m:
                to_col = rule_text[: m.start()].strip()
                act_col = m.group(1).upper() + (
                    f" {m.group(2).upper()}" if m.group(2) else ""
                )
                from_col = rule_text[m.end() :].strip()
                result["rules"].append(
                    {
                        "to": to_col,
                        "action": act_col,
                        "from": from_col,
                        "comment": comment,
                    }
                )
            else:
                parts = re.split(r"\s{2,}", rule_text)
                if len(parts) >= 3:
                    result["rules"].append(
                        {
                            "to": parts[0].strip(),
                            "action": parts[1].strip(),
                            "from": " ".join(p.strip() for p in parts[2:]),
                            "comment": comment,
                        }
                    )
    return result


def parse_fail2ban(raw: str | None, state: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "checked": state == "ok" and raw is not None,
        "jail": "sshd",
        "active": None,
        "currently_failed": None,
        "total_failed": None,
        "currently_banned": None,
        "total_banned": None,
        "banned_ips": [],
        "raw": (raw or "").strip(),
    }
    if not result["checked"] or not raw:
        return result

    result["active"] = True
    patterns = {
        "currently_failed": r"Currently failed:\s*(\d+)",
        "total_failed": r"Total failed:\s*(\d+)",
        "currently_banned": r"Currently banned:\s*(\d+)",
        "total_banned": r"Total banned:\s*(\d+)",
    }
    for key, pat in patterns.items():
        m = re.search(pat, raw)
        if m:
            result[key] = int(m.group(1))
    m_ips = re.search(r"Banned IP list:\s*(.*)", raw)
    if m_ips:
        result["banned_ips"] = [ip for ip in m_ips.group(1).strip().split() if ip]
    return result


def parse_apt_upgradable(raw: str | None) -> dict[str, Any]:
    if raw is None:
        return {
            "manager": "apt",
            "checked": False,
            "upgradable": None,
            "list": [],
            "total_truncated": False,
        }
    lines = [ln.strip() for ln in raw.splitlines() if "/" in ln and "[" in ln]
    parsed: list[dict[str, str]] = []
    pkg_re = re.compile(
        r"^([^/\s]+)/(\S+)\s+(\S+)\s+(\S+)\s+\[(?:upgradable from|actualizable desde):\s*([^\]]+)\]",
        re.IGNORECASE,
    )
    for ln in lines[:150]:
        m = pkg_re.match(ln)
        if m:
            parsed.append(
                {
                    "name": m.group(1),
                    "repo": m.group(2),
                    "new_version": m.group(3),
                    "arch": m.group(4),
                    "current_version": m.group(5).strip(),
                    "raw": ln,
                }
            )
        else:
            name = ln.split("/", 1)[0]
            parsed.append(
                {
                    "name": name,
                    "repo": "",
                    "new_version": "",
                    "arch": "",
                    "current_version": "",
                    "raw": ln,
                }
            )
    return {
        "manager": "apt",
        "checked": True,
        "upgradable": len(lines),
        "list": parsed,
        "total_truncated": len(lines) > 150,
    }


def collect_authorized_keys(home: str) -> tuple[int | None, int]:
    path = os.path.join(home, ".ssh", "authorized_keys")
    if not os.path.exists(path):
        return None, 0
    try:
        size = os.path.getsize(path)
        count = 0
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if s and not s.startswith("#"):
                    count += 1
        return size, count
    except OSError:
        return None, 0


def build_findings(
    *,
    baseline: dict[str, Any],
    baseline_meta: dict[str, Any],
    lst: list[dict[str, Any]] | None,
    est: list[dict[str, Any]] | None,
    failed_units: list[str] | None,
    ssh_info: dict[str, Any],
    cron_info: dict[str, Any],
    files_info: dict[str, Any],
    ufw_info: dict[str, Any],
    apt_info: dict[str, Any],
    skipped: list[str],
    errors: list[str],
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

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
            "Sin una línea base propia del equipo, algunos servicios o lanzadores legítimos pueden aparecer como novedades.",
            "Ejecuta `python3 src/collector.py --init-baseline` y revisa el archivo JSON generado.",
        )

    if ssh_info["listening22"] is True:
        if baseline["expect_ssh_disabled"]:
            add(
                "alta",
                "ssh",
                "Servicio SSH activo en el puerto 22",
                "tcp/22 está en escucha mientras la línea base espera SSH desactivado.",
                "Un servidor SSH activo aumenta la superficie de exposición remota si no lo necesitas de forma habitual.",
                "Comprueba el estado con `systemctl status ssh` y verifica si realmente necesitas acceso remoto.",
            )
        else:
            add(
                "info",
                "ssh",
                "Servicio SSH activo (permitido por línea base)",
                "tcp/22 está en escucha según tu configuración de línea base.",
                "Conviene revisar periódicamente los registros de acceso y mantener autenticación solo por clave.",
                "Inspecciona la configuración efectiva con `sudo sshd -T | grep -E 'passwordauthentication|permitrootlogin'`.",
            )

    for row in lst or []:
        if row["port"] == 22 and row["proto"] == "tcp":
            continue
        if row["expected"]:
            continue
        if row["scope"] == "red":
            if not row["proc"]:
                add(
                    "info",
                    "red",
                    f"Puerto de red {row['proto']}/{row['port']} sin proceso identificable",
                    f"Puerto {row['proto']}/{row['port']} en {row['addr']} (sin permisos sudo para leer el proceso).",
                    "El puerto escucha hacia interfaces de red, pero sin leer el nombre del proceso no se puede validar contra la línea base.",
                    f"Ejecuta `sudo ss -tulnp | grep :{row['port']}` para identificar qué proceso lo abrió.",
                )
            else:
                add(
                    "alta",
                    "red",
                    f"Puerto nuevo expuesto a la red: {row['proto']}/{row['port']}",
                    f"{row['proto']}/{row['port']} ({row['proc']}) escuchando en {row['addr']}.",
                    "Un servicio enlazado a todas las interfaces o a la red local puede ser alcanzado por otros equipos si el cortafuegos lo permite.",
                    f"Comprueba el proceso con `ps -fp $(pgrep -x {row['proc']} | head -n1)` y verifica las reglas con `sudo ufw status verbose`.",
                )
        elif row["proto"] == "tcp":
            sev = "media" if row["proc"] else "info"
            proc_label = row["proc"] or "proceso no identificable sin sudo"
            add(
                sev,
                "red",
                f"Puerto local fuera de línea base: tcp/{row['port']}",
                f"tcp/{row['port']} ({proc_label}) escuchando en {row['addr']}.",
                "Aunque solo escucha en loopback (127.0.0.1/::1), conviene saber qué servicio local se inició fuera de lo habitual.",
                f"Revisa el proceso asociado con `ss -tlnp sport = :{row['port']}`.",
            )

    for conn in est or []:
        if not conn["known"]:
            add(
                "media",
                "red",
                f"Conexión saliente a IP no habitual ({conn['proc'] or 'proceso desconocido'})",
                f"{conn['proto']} {conn['local']} -> {conn['peer']} ({conn['proc'] or '?'})",
                "Una conexión establecida hacia una dirección fuera de tus prefijos conocidos o navegadores merece comprobación rápida.",
                f"Consulta información del destino con `whois {conn['peer_ip']}` o revisa el proceso con `ss -tupn dst {conn['peer_ip']}`.",
            )

    if failed_units:
        add(
            "media",
            "servicios",
            f"{len(failed_units)} servicio(s) systemd en estado fallido",
            "Unidades fallidas: " + ", ".join(failed_units),
            "Un servicio caído puede indicar una actualización incompleta, un problema de configuración o un agente detenido.",
            f"Consulta el motivo con `systemctl status {failed_units[0]}` y `journalctl -u {failed_units[0]} -n 30 --no-pager`.",
        )

    if ssh_info["accepted"]:
        add(
            "alta",
            "ssh",
            f"{ssh_info['accepted']} inicio(s) de sesión SSH aceptado(s) en 7 días",
            f"Se registraron {ssh_info['accepted']} eventos 'Accepted' en journalctl (-7d).",
            "Si no te conectaste por SSH recientemente, un acceso aceptado puede señalar uso no autorizado de credenciales o claves.",
            "Revisa los detalles con `sudo journalctl -u ssh -S -7d --no-pager | grep Accepted`.",
        )
    if ssh_info["failed"]:
        add(
            "media",
            "ssh",
            f"{ssh_info['failed']} intento(s) SSH fallido(s) o inválido(s) en 7 días",
            f"Se registraron {ssh_info['failed']} eventos 'Failed password/Invalid user' en 7 días.",
            "Los intentos fallidos repetidos suelen reflejar escaneos automáticos o pruebas de fuerza bruta contra el puerto SSH.",
            "Comprueba las IPs origen con `sudo journalctl -u ssh -S -7d --no-pager | grep -E 'Failed|Invalid' | tail -n 20`.",
        )
    if ssh_info["authorized_keys_bytes"]:
        add(
            "media",
            "ssh",
            "Claves presentes en ~/.ssh/authorized_keys",
            f"~/.ssh/authorized_keys contiene {ssh_info['authorized_keys_count']} clave(s) ({ssh_info['authorized_keys_bytes']} bytes).",
            "Cualquier clave pública listada en este archivo puede iniciar sesión en tu cuenta si el servicio SSH está activo.",
            "Revisa cada clave autorizada con `cat ~/.ssh/authorized_keys` y verifica que todas te pertenecen.",
        )

    cron_extra = cron_info["cron_d_extra"]
    crontab_extra = cron_info["crontab_extra"]
    if cron_extra or crontab_extra:
        detail = ", ".join(cron_extra + crontab_extra)
        add(
            "media",
            "persistencia",
            "Tareas cron fuera de la línea base",
            f"Entradas adicionales detectadas: {detail}",
            "Cron permite ejecutar comandos periódicamente en segundo plano; las entradas no reconocidas son una vía clásica de persistencia.",
            "Inspecciona el contenido con `crontab -l` y `ls -la /etc/cron.d/`.",
        )

    if files_info["autostart_extra"]:
        add(
            "media",
            "persistencia",
            "Elementos nuevos en inicio automático (~/.config/autostart)",
            "Archivos fuera de línea base: " + ", ".join(files_info["autostart_extra"]),
            "Los archivos .desktop en autostart se ejecutan automáticamente al iniciar tu sesión gráfica.",
            "Lee cada archivo con `grep -H '^Exec=' ~/.config/autostart/*.desktop`.",
        )

    sysd_extra = files_info["systemd_user_extra"]
    sysd_missing = files_info["systemd_user_missing"]
    if sysd_extra or sysd_missing:
        parts = []
        if sysd_extra:
            parts.append("nuevos: " + ", ".join(sysd_extra))
        if sysd_missing:
            parts.append("ausentes: " + ", ".join(sysd_missing))
        add(
            "media",
            "persistencia",
            "Cambios en servicios de usuario (systemd/user)",
            "Diferencias respecto a la línea base — " + "; ".join(parts),
            "Los servicios de usuario pueden mantener procesos activos en cada inicio de sesión sin requerir permisos de administrador.",
            "Inspecciona las unidades activas con `systemctl --user list-unit-files --state=enabled`.",
        )

    for launcher in files_info["launchers"]:
        if launcher["suspicious"]:
            add(
                "alta",
                "persistencia",
                f"Lanzador con comando Exec sospechoso: {launcher['name']}",
                f"Exec={'; '.join(launcher['exec'])}",
                "El campo Exec contiene patrones habitualmente usados en scripts de descarga o ejecución encadenada (curl, wget, /tmp, base64, shell inline).",
                f"Inspecciona el archivo completo con `cat ~/.local/share/applications/{launcher['name']}` antes de abrirlo.",
            )
        elif not launcher["known"]:
            add(
                "media",
                "persistencia",
                f"Lanzador nuevo en aplicaciones: {launcher['name']}",
                f"Modificado: {launcher['mtime']} · Exec: {'; '.join(launcher['exec']) or '(sin Exec)'}",
                "Se creó o modificó un lanzador de escritorio fuera de tu línea base. Suele ocurrir al instalar apps, pero conviene confirmarlo.",
                f"Revisa su contenido con `cat ~/.local/share/applications/{launcher['name']}`.",
            )

    for entry in files_info["local_bin"]:
        if not entry["known"]:
            add(
                "media",
                "persistencia",
                f"Archivo nuevo en ~/.local/bin: {entry['name']}",
                f"{entry['name']} ({entry['kind']}) no está incluido en la línea base.",
                "~/.local/bin suele tener prioridad en el PATH del usuario; un binario o script nuevo puede interceptar comandos habituales.",
                f"Comprueba su tipo y origen con `ls -la ~/.local/bin/{entry['name']}` y `file ~/.local/bin/{entry['name']}`.",
            )

    if ufw_info["checked"] and ufw_info["status"] == "inactive":
        add(
            "alta",
            "firewall",
            "El cortafuegos UFW está inactivo",
            "ufw status verbose informó estado inactivo.",
            "Sin un cortafuegos activo, cualquier servicio que escuche en interfaces de red queda accesible sin filtrado de entrada.",
            "Verifica el estado con `sudo ufw status verbose` y revisa tus reglas antes de reactivarlo.",
        )
    elif (
        ufw_info["checked"]
        and ufw_info["status"] == "active"
        and ufw_info["defaults"].get("incoming") == "allow"
    ):
        add(
            "alta",
            "firewall",
            "Política entrante de UFW permisiva (allow)",
            f"Política por defecto: {ufw_info['defaults']['raw']}",
            "Permitir todo el tráfico entrante por defecto anula la protección principal del cortafuegos frente a puertos nuevos.",
            "Revisa la configuración actual con `sudo ufw status verbose`.",
        )

    if apt_info["upgradable"]:
        add(
            "baja",
            "paquetes",
            f"{apt_info['upgradable']} paquete(s) pendientes de actualizar",
            f"APT informa {apt_info['upgradable']} actualizaciones disponibles.",
            "Mantener los paquetes al día corrige vulnerabilidades conocidas del sistema operativo y las librerías.",
            "Consulta los detalles en la pestaña Resumen o con `apt list --upgradable`.",
        )

    for err in errors:
        add(
            "info",
            "sistema",
            "Comprobación no completada",
            err,
            "Una herramienta del sistema no estuvo disponible o devolvió error; el resultado de esa área puede estar incompleto.",
            "Verifica si la herramienta está instalada o prueba el comando manualmente en terminal.",
        )
    if skipped:
        add(
            "info",
            "sistema",
            f"{len(skipped)} comprobación(es) omitidas por falta de sudo sin contraseña",
            "Comandos omitidos: " + "; ".join(skipped),
            "El colector nunca solicita contraseña ni escala privilegios de forma interactiva; sin sudoers de solo lectura, UFW, fail2ban o los nombres de proceso de root no pueden leerse.",
            "Abre el bloque de ayuda sudoers de solo lectura en el panel para configurar permisos mínimos si deseas auditorías completas.",
        )

    return sort_findings(findings)


def init_baseline(
    *,
    baseline_path: str | None,
    panel_port: int,
    force: bool,
) -> int:
    user, home, uid, gid, is_root = get_target_user()
    target = (
        os.path.expanduser(baseline_path)
        if baseline_path
        else default_baseline_path(home, for_windows=False)
    )
    if os.path.exists(target) and not force:
        print(
            f"Ya existe una línea base en {target}. Usa --force si deseas sobrescribirla.",
            file=sys.stderr,
        )
        return 1

    runner = CommandRunner(is_root=is_root)
    empty_base = normalize_baseline({})
    lst = collect_listening(runner, empty_base, panel_port) or []
    files_info = collect_files(home, empty_base)

    ctab_raw, _ = runner.run(
        ["crontab", "-u", user, "-l"] if is_root else ["crontab", "-l"],
        ok_codes=(0, 1),
        record_error=False,
    )
    ctab_lines = [
        ln
        for ln in (ctab_raw or "").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    cron_d = list_dir("/etc/cron.d")

    ssh_listening = any(r["port"] == 22 and r["proto"] == "tcp" for r in lst)
    local_tcp = sorted(
        {
            r["port"]
            for r in lst
            if r["scope"] == "local"
            and r["proto"] == "tcp"
            and r["port"] != panel_port
            and r["port"] != 22
        }
    )
    public_tcp = sorted(
        {
            r["port"]
            for r in lst
            if r["scope"] == "red" and r["proto"] == "tcp" and r["port"] != 22
        }
    )
    public_udp = sorted(
        {
            r["port"]
            for r in lst
            if r["scope"] == "red"
            and r["proto"] == "udp"
            and not (r["port"] == 546 and r["addr"].lower().startswith(("[fe80:", "fe80:")))
        }
    )
    public_udp_procs = sorted(
        {
            r["proc"]
            for r in lst
            if r["scope"] == "red" and r["proto"] == "udp" and r["proc"]
        }
    )

    clean_launchers = sorted(
        l["name"] for l in files_info["launchers"] if not l["suspicious"]
    )
    local_bin = sorted(item["name"] for item in files_info["local_bin"])

    generated: dict[str, Any] = {
        "os": "linux",
        "expect_ssh_disabled": not ssh_listening,
        "expected_local_tcp_ports": local_tcp,
        "expected_local_processes": ["containerd"],
        "expected_public_tcp_ports": public_tcp,
        "expected_public_udp_ports": public_udp,
        "expected_public_udp_ranges": [],
        "expected_public_udp_processes": public_udp_procs,
        "allow_dhcpv6_link_local": True,
        "known_peer_prefixes": list(DEFAULT_BASELINE["known_peer_prefixes"]),
        "browsers": ["firefox", "firefox-bin", "chromium", "chrome", "brave"],
        "browser_ports": list(DEFAULT_BASELINE["browser_ports"]),
        "cron_d": cron_d,
        "user_crontab": ctab_lines,
        "autostart": files_info["autostart"],
        "systemd_user": files_info["systemd_user"],
        "launchers": clean_launchers,
        "launcher_prefixes": [],
        "local_bin": local_bin,
    }

    write_private_json(target, generated, uid=uid, gid=gid, is_root=is_root)
    print(f"Línea base inicial (Linux) creada en: {target} (permisos 0600)")
    print(
        f"  SSH puerto 22 detectado: {'activo (expect_ssh_disabled=false)' if ssh_listening else 'inactivo (expect_ssh_disabled=true)'}"
    )
    print(
        f"  Puertos locales TCP: {len(local_tcp)} · Puertos red TCP/UDP: {len(public_tcp)}/{len(public_udp)}"
    )
    print(
        f"  Lanzadores: {len(clean_launchers)} · systemd/user: {len(files_info['systemd_user'])} · ~/.local/bin: {len(local_bin)}"
    )
    if runner.skipped:
        print(
            "  Aviso: algunas comprobaciones se ejecutaron sin sudo; revisa los procesos UDP/TCP en el archivo generado."
        )
    print("Revisa el archivo manualmente para confirmar que todo lo registrado es legítimo.")
    return 0


def run_audit(
    *,
    baseline_path: str | None,
    output_dir: str | None,
    panel_port: int,
    check_updates: bool = False,  # noqa: ARG001 - apt list es local; la opción solo afecta a winget.
) -> int:
    user, home, uid, gid, is_root = get_target_user()
    target_baseline = (
        os.path.expanduser(baseline_path)
        if baseline_path
        else default_baseline_path(home, for_windows=False)
    )
    target_dir = (
        os.path.expanduser(output_dir)
        if output_dir
        else default_output_dir(home, for_windows=False)
    )
    ensure_private_dir(target_dir, uid=uid, gid=gid, is_root=is_root)

    try:
        baseline, baseline_meta = load_baseline(
            target_baseline, explicit=bool(baseline_path)
        )
    except Exception as exc:
        print(f"Error al cargar línea base: {exc}", file=sys.stderr)
        return 2

    runner = CommandRunner(is_root=is_root)

    lst = collect_listening(runner, baseline, panel_port)
    est = collect_established(runner, baseline)
    pr = collect_procs(runner)
    files_info = collect_files(home, baseline)

    ufw_raw, ufw_state = runner.run(["ufw", "status", "verbose"], root=True)
    ufw_info = parse_ufw(ufw_raw, ufw_state)

    failed_raw, _ = runner.run(
        ["systemctl", "--failed", "--no-pager", "--plain", "--no-legend"]
    )
    failed_units = (
        None
        if failed_raw is None
        else [ln.split()[0] for ln in failed_raw.splitlines() if ln.strip()]
    )

    running_raw, _ = runner.run(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--state=running",
            "--no-pager",
            "--plain",
            "--no-legend",
        ]
    )
    running_count = (
        None
        if running_raw is None
        else len([ln for ln in running_raw.splitlines() if ln.strip()])
    )

    ctab_raw, _ = runner.run(
        ["crontab", "-u", user, "-l"] if is_root else ["crontab", "-l"],
        ok_codes=(0, 1),
    )
    ctab_lines = [
        ln
        for ln in (ctab_raw or "").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    cron_d = list_dir("/etc/cron.d")
    cron_info = {
        "crontab": ctab_lines,
        "cron_d": cron_d,
        "cron_d_extra": sorted(set(cron_d) - set(baseline["cron_d"])),
        "crontab_extra": sorted(set(ctab_lines) - set(baseline["user_crontab"])),
    }

    f2b_raw, f2b_state = runner.run(["fail2ban-client", "status", "sshd"], root=True)
    f2b_info = parse_fail2ban(f2b_raw, f2b_state)

    ssh_raw, _ = runner.run(
        ["journalctl", "-u", "ssh", "-S", "-7d", "--no-pager"], root=True
    )
    ssh_acc = None if ssh_raw is None else len(re.findall(r"Accepted", ssh_raw))
    ssh_bad = (
        None
        if ssh_raw is None
        else len(re.findall(r"Failed password|Invalid user", ssh_raw))
    )
    ak_size, ak_count = collect_authorized_keys(home)
    ssh_info = {
        "listening22": (
            None
            if lst is None
            else any(r["port"] == 22 and r["proto"] == "tcp" for r in lst)
        ),
        "accepted": ssh_acc,
        "failed": ssh_bad,
        "authorized_keys_bytes": ak_size,
        "authorized_keys_count": ak_count,
        "window_days": 7,
    }

    apt_raw, _ = runner.run(["apt", "list", "--upgradable"])
    apt_info = parse_apt_upgradable(apt_raw)

    findings = build_findings(
        baseline=baseline,
        baseline_meta=baseline_meta,
        lst=lst,
        est=est,
        failed_units=failed_units,
        ssh_info=ssh_info,
        cron_info=cron_info,
        files_info=files_info,
        ufw_info=ufw_info,
        apt_info=apt_info,
        skipped=runner.skipped,
        errors=runner.errors,
    )

    status = compute_status(findings, runner.skipped, runner.errors)
    score = compute_health_score(findings, runner.skipped, runner.errors)

    now = datetime.now()
    data: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "os": "linux",
        "os_detail": detect_os_detail(),
        "ts": now.isoformat(timespec="seconds"),
        "host": socket.gethostname(),
        "user": user,
        "is_root": is_root,
        "is_admin": is_root,
        "status": status,
        "score": score,
        "baseline": baseline_meta,
        "findings": findings,
        "listening": lst or [],
        "established": est or [],
        "net_ok": lst is not None and est is not None,
        "procs": pr,
        "failed": failed_units,
        "running_count": running_count,
        "cron": cron_info,
        "fail2ban": f2b_info,
        "ssh": ssh_info,
        "apt": apt_info,
        "updates": apt_info,
        "ufw": ufw_info,
        "firewall": ufw_info,
        "files": files_info,
        "skipped": runner.skipped,
        "errors": runner.errors,
    }

    filename = now.strftime("audit-%Y-%m-%d_%H%M%S.json")
    for fname in (filename, "latest.json"):
        write_private_json(
            os.path.join(target_dir, fname),
            data,
            uid=uid,
            gid=gid,
            is_root=is_root,
        )

    non_info = sum(1 for f in findings if f["sev"] != "info")
    print(
        f"{status} (índice {score}/100): {non_info} hallazgo(s) relevantes ({len(findings)} total). Guardado en {os.path.join(target_dir, filename)}"
    )
    return 0
