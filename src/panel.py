#!/usr/bin/env python3
"""Servidor local endurecido para Linux Audit Panel (Linux y Windows).

Escucha exclusivamente en 127.0.0.1 (nunca accesible desde la red), rechaza
ejecutarse con privilegios elevados (root en Linux / Administrador en Windows),
valida Host y Origin contra DNS rebinding, exige un token de sesión aleatorio en
X-Token comparado con secrets.compare_digest y envía cabeceras HTTP estrictas
(CSP sin unsafe-inline, X-Frame-Options: DENY, nosniff, no-store).

Uso:
  python3 src/panel.py
  python3 src/panel.py --demo
  python3 src/panel.py --port 8765 --no-browser
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

SRC_DIR = os.path.dirname(os.path.realpath(__file__))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from collectors import detect_os  # noqa: E402
from collectors.common import (  # noqa: E402
    DEFAULT_PANEL_PORT,
    compute_health_score,
    default_output_dir,
    is_elevated,
    is_windows,
    subprocess_kwargs,
)

REPO_ROOT = os.path.dirname(SRC_DIR)
COLLECTOR = os.path.join(SRC_DIR, "collector.py")
WEB_DIR = os.path.join(REPO_ROOT, "web")
DEMO_FILE = os.path.join(WEB_DIR, "demo-data.json")
DEFAULT_DIR = default_output_dir()

REPORT_NAME_RE = re.compile(r"^audit-\d{4}-\d{2}-\d{2}_\d{6}\.json$")

CSP_HEADER = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)

STATIC_ALLOWLIST: dict[str, tuple[str, str]] = {
    "/styles.css": ("styles.css", "text/css"),
    "/app.js": ("app.js", "application/javascript"),
    "/demo-data.json": ("demo-data.json", "application/json"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}


def summarize_report(filename: str, data: dict[str, Any]) -> dict[str, Any]:
    counts = {"alta": 0, "media": 0, "baja": 0, "info": 0}
    findings = data.get("findings") or []
    for finding in findings:
        sev = finding.get("sev", "info")
        if sev in counts:
            counts[sev] += 1
    non_info = counts["alta"] + counts["media"] + counts["baja"]
    score = data.get("score")
    if not isinstance(score, (int, float)):
        score = compute_health_score(
            findings, data.get("skipped") or [], data.get("errors") or []
        )
    return {
        "file": filename,
        "os": data.get("os", "linux"),
        "ts": data.get("ts", ""),
        "status": data.get("status", "SIN NOVEDADES"),
        "score": int(score),
        "findings": non_info,
        "total_findings": len(findings),
        "counts": counts,
        "host": data.get("host", ""),
        "net_ok": bool(data.get("net_ok", True)),
    }


class PanelContext:
    """Estado compartido del servidor local (modo real o modo demo multiplataforma)."""

    def __init__(
        self,
        *,
        port: int,
        output_dir: str,
        baseline: str | None,
        demo: bool,
        check_updates: bool = False,
    ) -> None:
        self.port = port
        self.check_updates = check_updates
        self.output_dir = output_dir
        self.baseline = baseline
        self.demo = demo
        self.host_os = detect_os()
        self.token = secrets.token_urlsafe(24)
        self.allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        self.allowed_origins = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
        self.lock = threading.Lock()
        self.state: dict[str, Any] = {
            "running": False,
            "last": "",
            "demo": demo,
            "started_at": None,
        }
        self.demo_reports: dict[str, dict[str, Any]] = {}
        self.demo_order_by_os: dict[str, list[str]] = {"linux": [], "windows": []}
        if demo:
            self._load_demo_data()

    def _load_demo_data(self) -> None:
        with open(DEMO_FILE, "r", encoding="utf-8") as fh:
            payload = json.load(fh)

        platforms = payload.get("platforms")
        if isinstance(platforms, dict):
            for os_key in ("linux", "windows"):
                snaps = platforms.get(os_key) or []
                loaded: list[tuple[str, dict[str, Any]]] = []
                for idx, snap in enumerate(snaps):
                    fname = snap.get("file") or f"audit-{os_key}-demo-{idx + 1:02d}.json"
                    data = snap.get("data") if isinstance(snap.get("data"), dict) else snap
                    loaded.append((fname, data))
                loaded.sort(key=lambda item: item[1].get("ts", ""), reverse=True)
                self.demo_order_by_os[os_key] = [name for name, _ in loaded]
                for name, data in loaded:
                    self.demo_reports[name] = data
        else:
            snaps = payload.get("snapshots") or []
            loaded = []
            for idx, snap in enumerate(snaps):
                fname = snap.get("file") or f"audit-demo-{idx + 1:02d}.json"
                data = snap.get("data") if isinstance(snap.get("data"), dict) else snap
                loaded.append((fname, data))
            loaded.sort(key=lambda item: item[1].get("ts", ""), reverse=True)
            self.demo_order_by_os["linux"] = [name for name, _ in loaded]
            for name, data in loaded:
                self.demo_reports[name] = data

    def reports(self, target_os: str | None = None) -> list[str]:
        if self.demo:
            with self.lock:
                if target_os in self.demo_order_by_os:
                    return list(self.demo_order_by_os[target_os])
                return list(self.demo_reports.keys())
        try:
            names = [
                n for n in os.listdir(self.output_dir) if REPORT_NAME_RE.match(n)
            ]
        except OSError:
            return []
        return sorted(names, reverse=True)

    def history(self, limit: int = 60, target_os: str | None = None) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if self.demo:
            os_key = target_os if target_os in ("linux", "windows") else self.host_os
            with self.lock:
                order = self.demo_order_by_os.get(os_key) or self.demo_order_by_os.get("linux") or []
                for name in order[:limit]:
                    data = self.demo_reports.get(name)
                    if data:
                        out.append(summarize_report(name, data))
            return out

        for name in self.reports()[:limit]:
            full = os.path.join(self.output_dir, name)
            try:
                with open(full, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                out.append(summarize_report(name, data))
            except Exception:
                continue
        return out

    def read_report_bytes(self, name: str) -> bytes | None:
        if not name:
            return None
        if self.demo:
            with self.lock:
                data = self.demo_reports.get(name)
                if data is None:
                    return None
                return json.dumps(data, ensure_ascii=False).encode("utf-8")
        if name not in self.reports():
            return None
        full = os.path.join(self.output_dir, name)
        try:
            with open(full, "rb") as fh:
                return fh.read()
        except OSError:
            return None

    def trigger_run(self, demo_os: str | None = None) -> bool:
        with self.lock:
            if self.state["running"]:
                return False
            self.state["running"] = True
            self.state["started_at"] = datetime.now().isoformat(timespec="seconds")
            if self.demo:
                os_key = demo_os if demo_os in ("linux", "windows") else self.host_os
                threading.Thread(
                    target=self._run_demo_worker, args=(os_key,), daemon=True
                ).start()
            else:
                threading.Thread(target=self._run_collector_worker, daemon=True).start()
            return True

    def _run_demo_worker(self, os_key: str) -> None:
        try:
            time.sleep(1.0)
            now = datetime.now()
            prefix = "audit-win-" if os_key == "windows" else "audit-"
            fname = now.strftime(f"{prefix}%Y-%m-%d_%H%M%S.json")
            with self.lock:
                order = self.demo_order_by_os.setdefault(os_key, [])
                base_name = order[0] if order else None
                base_data = (
                    copy.deepcopy(self.demo_reports[base_name]) if base_name else {}
                )
                base_data["ts"] = now.isoformat(timespec="seconds")
                self.demo_reports[fname] = base_data
                order.insert(0, fname)
                if len(order) > 30:
                    old = order.pop()
                    self.demo_reports.pop(old, None)
            self.state["last"] = (
                f"Simulación completada (Modo Demo · {os_key.capitalize()}): nueva instantánea {fname}"
            )
        except Exception as exc:
            self.state["last"] = f"Error en modo demo: {exc}"
        finally:
            self.state["running"] = False

    def _run_collector_worker(self) -> None:
        cmd = [
            sys.executable,
            "-I",
            COLLECTOR,
            "--output-dir",
            self.output_dir,
            "--panel-port",
            str(self.port),
        ]
        if self.baseline:
            cmd.extend(["--baseline", self.baseline])
        if self.check_updates:
            cmd.append("--check-updates")
        try:
            proc = subprocess.run(cmd, **subprocess_kwargs(timeout=300))
            if proc.returncode == 0:
                self.state["last"] = proc.stdout.strip() or "Auditoría completada."
            else:
                err = (proc.stderr or proc.stdout).strip()[-400:]
                self.state["last"] = f"Error: {err}"
        except Exception as exc:
            self.state["last"] = f"Error al ejecutar colector: {exc}"
        finally:
            self.state["running"] = False

    def render_index_html(self) -> bytes:
        index_path = os.path.join(WEB_DIR, "index.html")
        with open(index_path, "r", encoding="utf-8") as fh:
            html = fh.read()
        mode = "demo" if self.demo else "live"
        html = html.replace(
            '<meta name="audit-session-token" content="">',
            f'<meta name="audit-session-token" content="{self.token}">',
            1,
        )
        html = html.replace(
            '<meta name="audit-mode" content="static">',
            f'<meta name="audit-mode" content="{mode}">',
            1,
        )
        return html.encode("utf-8")


def make_handler(ctx: PanelContext) -> type[BaseHTTPRequestHandler]:
    class AuditHandler(BaseHTTPRequestHandler):
        server_version = "LinuxAuditPanel/3.0"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def send_payload(
            self,
            code: int,
            body: bytes | dict[str, Any] | list[Any],
            ctype: str = "application/json",
        ) -> None:
            if isinstance(body, bytes):
                raw = body
            else:
                raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            if ctype.startswith("text/") or ctype in (
                "application/json",
                "application/javascript",
                "image/svg+xml",
            ):
                self.send_header("Content-Type", f"{ctype}; charset=utf-8")
            else:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP_HEADER)
            self.end_headers()
            self.wfile.write(raw)

        def authorize(self, *, need_token: bool = True) -> bool:
            host = self.headers.get("Host", "")
            if host not in ctx.allowed_hosts:
                self.send_payload(403, {"error": "host_no_permitido"})
                return False
            origin = self.headers.get("Origin")
            if origin is not None and origin not in ctx.allowed_origins:
                self.send_payload(403, {"error": "origen_no_permitido"})
                return False
            if need_token:
                sent = self.headers.get("X-Token", "").encode("utf-8")
                expected = ctx.token.encode("utf-8")
                if not secrets.compare_digest(sent, expected):
                    self.send_payload(403, {"error": "token_invalido"})
                    return False
            return True

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                if not self.authorize(need_token=False):
                    return
                try:
                    self.send_payload(200, ctx.render_index_html(), "text/html")
                except OSError:
                    self.send_payload(500, {"error": "frontend_no_disponible"})
                return

            if path in STATIC_ALLOWLIST:
                if not self.authorize(need_token=False):
                    return
                rel_name, ctype = STATIC_ALLOWLIST[path]
                full = os.path.join(WEB_DIR, rel_name)
                try:
                    with open(full, "rb") as fh:
                        self.send_payload(200, fh.read(), ctype)
                except OSError:
                    self.send_payload(404, {"error": "recurso_no_encontrado"})
                return

            if not path.startswith("/api/"):
                if not self.authorize(need_token=False):
                    return
                self.send_payload(404, {"error": "ruta_no_encontrada"})
                return

            if not self.authorize(need_token=True):
                return

            qs = parse_qs(parsed.query, keep_blank_values=False)

            if path == "/api/status":
                with ctx.lock:
                    status_copy = dict(ctx.state)
                self.send_payload(200, status_copy)
            elif path == "/api/history":
                os_param = qs.get("os", [""])[0].lower() or None
                self.send_payload(200, ctx.history(limit=60, target_os=os_param))
            elif path == "/api/report":
                filename = qs.get("f", [""])[0]
                raw = ctx.read_report_bytes(filename)
                if raw is None:
                    self.send_payload(404, {"error": "informe_no_encontrado"})
                    return
                self.send_payload(200, raw, "application/json")
            else:
                self.send_payload(404, {"error": "ruta_api_no_encontrada"})

        def do_POST(self) -> None:
            parsed = urlsplit(self.path)
            if not self.authorize(need_token=True):
                return
            if parsed.path != "/api/run":
                self.send_payload(404, {"error": "ruta_api_no_encontrada"})
                return
            qs = parse_qs(parsed.query, keep_blank_values=False)
            os_param = qs.get("os", [""])[0].lower() or None
            ctx.trigger_run(demo_os=os_param)
            self.send_payload(202, {"running": True, "demo": ctx.demo})

    return AuditHandler


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Servidor HTTP local (127.0.0.1) para visualizar auditorías de seguridad en Linux y Windows."
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PANEL_PORT,
        help=f"Puerto local en 127.0.0.1 (por defecto: {DEFAULT_PANEL_PORT}).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Arranca con datos de demostración sanitizados (Linux y Windows) sin leer el sistema.",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="No abre el navegador automáticamente al iniciar.",
    )
    parser.add_argument(
        "--output-dir",
        default=DEFAULT_DIR,
        help=f"Directorio de informes JSON (por defecto: {DEFAULT_DIR}).",
    )
    parser.add_argument(
        "--baseline",
        help="Ruta personalizada de baseline.json reenviada al colector.",
    )
    parser.add_argument(
        "--check-updates",
        action="store_true",
        help="Windows: incluye la consulta de actualizaciones con winget (se conecta a Internet).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    if is_elevated():
        if is_windows():
            sys.exit(
                "Error: no ejecutes el panel como Administrador. Ábrelo desde una consola de usuario estándar."
            )
        sys.exit(
            "Error: no ejecutes el panel como root ni con sudo. Ábrelo con tu usuario normal."
        )

    args = parse_args(sys.argv[1:] if argv is None else argv)
    if not (1024 <= args.port <= 65535):
        sys.exit("Error: elige un puerto no privilegiado entre 1024 y 65535.")

    ctx = PanelContext(
        port=args.port,
        output_dir=os.path.expanduser(args.output_dir),
        baseline=os.path.expanduser(args.baseline) if args.baseline else None,
        demo=args.demo,
        check_updates=args.check_updates,
    )

    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(ctx))
    url = f"http://127.0.0.1:{args.port}/"
    mode_tag = " [MODO DEMO]" if args.demo else ""
    print(f"HTML Audit Panel{mode_tag} escuchando solo en {url}  (Ctrl+C para cerrar)")

    if not args.no_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nPanel cerrado.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
