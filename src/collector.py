#!/usr/bin/env python3
"""Colector multiplataforma de auditoría de seguridad (Linux y Windows, solo lectura).

Despacha automáticamente al colector nativo de la plataforma (`collectors.linux`
o `collectors.windows`) sin dependencias externas de Python.

Uso:
  python3 src/collector.py
  python3 src/collector.py --baseline /ruta/baseline.json
  python3 src/collector.py --init-baseline [--force]
"""
from __future__ import annotations

import argparse
import os
import sys

SRC_DIR = os.path.dirname(os.path.realpath(__file__))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from collectors import detect_os, load_platform_collector  # noqa: E402
from collectors.common import DEFAULT_PANEL_PORT  # noqa: E402


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Colector de auditoría de seguridad en solo lectura para Linux y Windows."
    )
    parser.add_argument(
        "--baseline",
        help=(
            "Ruta al archivo JSON de línea base "
            "(Linux: ~/.config/linux-audit-panel/baseline.json; "
            "Windows: %%LOCALAPPDATA%%\\linux-audit-panel\\baseline.json)."
        ),
    )
    parser.add_argument(
        "--output-dir",
        help=(
            "Directorio privado donde guardar informes JSON "
            "(Linux: ~/.local/share/linux-audit-panel; "
            "Windows: %%LOCALAPPDATA%%\\linux-audit-panel\\reports)."
        ),
    )
    parser.add_argument(
        "--init-baseline",
        action="store_true",
        help="Genera un archivo de línea base limpio a partir del estado actual de este equipo y sale.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Con --init-baseline, sobrescribe un archivo de línea base existente.",
    )
    parser.add_argument(
        "--check-updates",
        action="store_true",
        help=(
            "Windows: consulta actualizaciones con winget. Se conecta a Internet y acepta "
            "los términos de los orígenes de winget, por eso va desactivado por defecto."
        ),
    )
    parser.add_argument(
        "--panel-port",
        type=int,
        default=DEFAULT_PANEL_PORT,
        help=f"Puerto local reservado al panel para no marcarlo como hallazgo (por defecto: {DEFAULT_PANEL_PORT}).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    collector_mod = load_platform_collector(detect_os())

    if args.init_baseline:
        return int(
            collector_mod.init_baseline(
                baseline_path=args.baseline,
                panel_port=args.panel_port,
                force=args.force,
            )
        )

    return int(
        collector_mod.run_audit(
            baseline_path=args.baseline,
            output_dir=args.output_dir,
            panel_port=args.panel_port,
            check_updates=args.check_updates,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
