"""Interfaz de línea de comandos unificada para ai-agent-guard."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from ai_agent_guard import __version__
from ai_agent_guard.artifact_auditor import audit_artifact
from ai_agent_guard.ioc_scanner import scan_system
from ai_agent_guard.models import ExitCode, ScanReport

DEFAULT_WSL_MOUNT = Path("/mnt/c")


def _build_parser() -> argparse.ArgumentParser:
    """Construye el parser CLI con los subcomandos scan-system y audit-artifact."""
    parser = argparse.ArgumentParser(
        prog="ai-agent-guard",
        description="Herramientas defensivas locales para usuarios de agentes de IA.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan-system",
        help="Revisión pasiva de solo lectura en carpetas de agentes, historial y WSL/Windows.",
    )
    scan.add_argument("--root", type=Path, default=Path.home(), help="Directorio raíz ($HOME).")
    scan.add_argument("--windows-mount", type=Path, default=None, help="Montaje Windows/WSL.")
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="NOMBRE",
        help="Omite nombres exactos verificados como falsos positivos en alertas -kit (repetible).",
    )
    scan.add_argument("--json", action="store_true", help="Imprime el reporte en JSON.")

    audit = subparsers.add_parser(
        "audit-artifact",
        help="Auditoría estática en 3 capas para archivos, carpetas, ZIP o TAR en memoria.",
    )
    audit.add_argument("target", type=Path, help="Ruta de archivo, carpeta, .zip o .tar/.tgz.")
    audit.add_argument("--vt", action="store_true", help="Consulta VirusTotal solo por hash.")
    audit.add_argument("--json", action="store_true", help="Imprime el reporte en JSON.")
    return parser


def _format_text_report(report: ScanReport) -> str:
    """Formatea un reporte legible en español para consola."""
    status_labels = {
        ExitCode.CLEAN: "LIMPIO (0)",
        ExitCode.WARNING: "AVISO (1)",
        ExitCode.CRITICAL: "CRÍTICO / ERROR (2)",
    }
    lines = [
        f"[ai-agent-guard] Modo: {report.mode}",
        f"Objetivo: {report.target}",
        f"Resultado: {status_labels[report.exit_code]}",
    ]
    if report.sha256:
        lines.append(f"SHA-256: {report.sha256}")
    if report.vt_summary:
        lines.append(f"VirusTotal (solo hash): {report.vt_summary}")

    if not report.findings:
        lines.append("Hallazgos: Ninguno.")
        return "\n".join(lines)

    lines.append(f"Hallazgos ({len(report.findings)}):")
    for item in report.findings:
        lines.append(f"  - [{item.severity.value}] ({item.code}) {item.path}: {item.message}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada principal de la CLI."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else int(ExitCode.CRITICAL)

    if args.command == "scan-system":
        win_mount = args.windows_mount
        if win_mount is None and DEFAULT_WSL_MOUNT.is_dir():
            win_mount = DEFAULT_WSL_MOUNT
        report = scan_system(
            root=args.root,
            windows_mount=win_mount,
            exclude_names=frozenset(args.exclude),
        )
    else:
        report = audit_artifact(target=args.target, check_vt=bool(args.vt))

    output = report.to_json() if args.json else _format_text_report(report)
    print(output)
    return int(report.exit_code)


if __name__ == "__main__":
    sys.exit(main())
