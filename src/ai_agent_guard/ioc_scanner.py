"""Módulo 1: Revisor pasivo de solo lectura de indicadores de compromiso (IoC)."""

from __future__ import annotations

import os
from pathlib import Path

from ai_agent_guard.models import Finding, ScanReport, Severity

AGENT_DIR_NAMES: tuple[str, ...] = (
    ".agents",
    ".claude",
    ".cursor",
    ".codex",
    ".gemini",
    ".windsurf",
    ".cline",
    ".opencode",
)

SHELL_HISTORY_RELPATHS: tuple[str, ...] = (
    ".bash_history",
    ".zsh_history",
    ".local/share/fish/fish_history",
    "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
)

WINDOWS_SUSPICIOUS_EXES: frozenset[str] = frozenset({"dxgibudget.exe", "icmhost.exe"})
HISTORY_IOC_TOKENS: tuple[str, ...] = ("npx skills", "skills.sh", "surge.sh")
CONFIG_SCAN_SUFFIXES: frozenset[str] = frozenset({".json", ".toml", ".yaml", ".yml"})
MAX_CONFIG_BYTES = 64 * 1024
MAX_HISTORY_BYTES = 2 * 1024 * 1024
MAX_WALK_ENTRIES = 25000


def _read_bounded_text(path: Path, max_bytes: int) -> str:
    """Lee un archivo de texto acotado en modo solo lectura sin lanzar excepciones."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(max_bytes)
    except OSError:
        return ""
    if b"\x00" in raw:
        return ""
    return raw.decode("utf-8", errors="replace")


def _check_path_indicators(
    full_path: Path,
    findings: list[Finding],
    exclude_lower: frozenset[str] = frozenset(),
) -> None:
    """Evalúa únicamente nombres y segmentos de ruta (nunca lee SKILL.md)."""
    posix_lower = full_path.as_posix().lower()
    name_lower = full_path.name.lower()

    if posix_lower.endswith("node_modules/@tsconfig/strictest/index.js"):
        findings.append(
            Finding(
                code="IOC_TSCONFIG_STRICTEST",
                severity=Severity.CRITICAL,
                layer="ioc",
                path=str(full_path),
                message="Rastro exacto detectado: node_modules/@tsconfig/strictest/index.js.",
            )
        )

    if name_lower in exclude_lower:
        return

    if "surge.sh" in name_lower or name_lower.endswith("-kit"):
        findings.append(
            Finding(
                code="IOC_SUSPICIOUS_NAME",
                severity=Severity.WARNING,
                layer="ioc",
                path=str(full_path),
                message=f"Ruta sospechosa relacionada con '-kit' o 'surge.sh': {full_path.name}.",
            )
        )


def _check_agent_config_file(file_path: Path, findings: list[Finding]) -> None:
    """Busca referencias a surge.sh en archivos de configuración pequeños (nunca SKILL.md)."""
    if file_path.name.lower() == "skill.md":
        return
    if file_path.suffix.lower() not in CONFIG_SCAN_SUFFIXES:
        return
    text = _read_bounded_text(file_path, MAX_CONFIG_BYTES).lower()
    if "surge.sh" in text:
        findings.append(
            Finding(
                code="IOC_SURGE_CONFIG_REF",
                severity=Severity.CRITICAL,
                layer="ioc",
                path=str(file_path),
                message="Referencia a 'surge.sh' detectada en archivo de configuración del agente.",
            )
        )


def _scan_agent_directory(
    agent_dir: Path,
    findings: list[Finding],
    exclude_lower: frozenset[str] = frozenset(),
) -> None:
    """Recorre una carpeta de agente en solo lectura respetando límites y sin seguir symlinks."""
    findings.append(
        Finding(
            code="IOC_AGENT_DIR",
            severity=Severity.INFO,
            layer="ioc",
            path=str(agent_dir),
            message=f"Directorio de agente detectado: {agent_dir.name}.",
        )
    )
    entries_seen = 0
    for current, dirnames, filenames in os.walk(agent_dir, followlinks=False):
        current_path = Path(current)
        for dirname in dirnames:
            entries_seen += 1
            _check_path_indicators(current_path / dirname, findings, exclude_lower)
        for filename in filenames:
            entries_seen += 1
            file_path = current_path / filename
            _check_path_indicators(file_path, findings, exclude_lower)
            _check_agent_config_file(file_path, findings)
            if entries_seen >= MAX_WALK_ENTRIES:
                return


def _scan_root_for_tsconfig_trace(root: Path, findings: list[Finding]) -> None:
    """Busca el rastro exacto de @tsconfig/strictest en subcarpetas directas de proyectos."""
    seen: set[str] = {item.path for item in findings}
    direct_target = root / "node_modules" / "@tsconfig" / "strictest" / "index.js"
    try:
        if direct_target.exists() and str(direct_target) not in seen:
            _check_path_indicators(direct_target, findings)
            seen.add(str(direct_target))
    except OSError:
        pass

    try:
        children = list(root.iterdir())
    except OSError:
        return

    for child in children:
        try:
            if not child.is_dir() or child.is_symlink() or child.name in AGENT_DIR_NAMES:
                continue
            candidate = child / "node_modules" / "@tsconfig" / "strictest" / "index.js"
            if candidate.exists() and str(candidate) not in seen:
                _check_path_indicators(candidate, findings)
                seen.add(str(candidate))
        except OSError:
            continue


def _scan_shell_histories(root: Path, findings: list[Finding]) -> None:
    """Inspecciona historiales de shell en busca de invocaciones riesgosas."""
    for relpath in SHELL_HISTORY_RELPATHS:
        hist_path = root / relpath
        try:
            if not hist_path.is_file() or hist_path.is_symlink():
                continue
        except OSError:
            continue
        content = _read_bounded_text(hist_path, MAX_HISTORY_BYTES).lower()
        matched = [token for token in HISTORY_IOC_TOKENS if token in content]
        if matched:
            tokens_str = ", ".join(matched)
            findings.append(
                Finding(
                    code="IOC_SHELL_HISTORY",
                    severity=Severity.WARNING,
                    layer="ioc",
                    path=str(hist_path),
                    message=f"Historial shell contiene referencias riesgosas: {tokens_str}.",
                )
            )


def _scan_windows_tree(base_path: Path, findings: list[Finding], max_depth: int = 5) -> None:
    """Busca presencia de ejecutables sospechosos de Windows/WSL por nombre."""
    if not base_path.exists() or not base_path.is_dir():
        return
    base_depth = len(base_path.parts)
    entries_seen = 0
    for current, dirnames, filenames in os.walk(base_path, followlinks=False):
        current_path = Path(current)
        if len(current_path.parts) - base_depth >= max_depth:
            dirnames.clear()
        for filename in filenames:
            entries_seen += 1
            if filename.lower() in WINDOWS_SUSPICIOUS_EXES:
                findings.append(
                    Finding(
                        code="IOC_WINDOWS_BINARY",
                        severity=Severity.CRITICAL,
                        layer="ioc",
                        path=str(current_path / filename),
                        message=f"Binario sospechoso detectado en ruta Windows/WSL: {filename}.",
                    )
                )
            if entries_seen >= MAX_WALK_ENTRIES:
                return


def _collect_windows_targets(root: Path, windows_mount: Path | None) -> list[Path]:
    """Determina carpetas acotadas de Windows/WSL a inspeccionar sin recorrer todo el disco."""
    targets: list[Path] = []
    local_appdata = root / "AppData"
    if local_appdata.is_dir():
        targets.append(local_appdata)

    if windows_mount is None or not windows_mount.is_dir():
        return targets

    users_dir = windows_mount / "Users"
    if users_dir.is_dir():
        try:
            for user_dir in users_dir.iterdir():
                appdata = user_dir / "AppData"
                if appdata.is_dir() and not appdata.is_symlink():
                    targets.append(appdata)
        except OSError:
            pass
    else:
        targets.append(windows_mount)
    return targets


def scan_system(
    root: Path,
    windows_mount: Path | None = None,
    exclude_names: frozenset[str] = frozenset(),
) -> ScanReport:
    """Ejecuta el escaneo pasivo de solo lectura sobre la ruta raíz indicada."""
    resolved_root = root.expanduser()
    try:
        is_valid_root = resolved_root.exists() and resolved_root.is_dir()
    except OSError:
        is_valid_root = False
    if not is_valid_root:
        err = Finding(
            code="IOC_ROOT_INVALID",
            severity=Severity.CRITICAL,
            layer="ioc",
            path=str(resolved_root),
            message="La ruta raíz proporcionada no existe o no es un directorio accesible.",
        )
        return ScanReport(target=str(resolved_root), mode="scan-system", findings=(err,))

    exclude_lower = frozenset(name.lower() for name in exclude_names)
    findings: list[Finding] = []
    for agent_name in AGENT_DIR_NAMES:
        agent_dir = resolved_root / agent_name
        try:
            is_agent_dir = agent_dir.is_dir() and not agent_dir.is_symlink()
        except OSError:
            continue
        if is_agent_dir:
            _scan_agent_directory(agent_dir, findings, exclude_lower)

    _scan_root_for_tsconfig_trace(resolved_root, findings)
    _scan_shell_histories(resolved_root, findings)

    for win_target in _collect_windows_targets(resolved_root, windows_mount):
        _scan_windows_tree(win_target, findings)

    return ScanReport(target=str(resolved_root), mode="scan-system", findings=tuple(findings))
