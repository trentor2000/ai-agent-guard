"""Pruebas del Módulo 1: Revisor pasivo de solo lectura (ioc_scanner)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from ai_agent_guard.ioc_scanner import scan_system
from ai_agent_guard.models import ExitCode


def test_clean_home_with_benign_agent_dir(tmp_path: Path) -> None:
    """Una carpeta de agente limpia solo emite INFO y código de salida 0."""
    agent_dir = tmp_path / ".gemini"
    agent_dir.mkdir()
    (agent_dir / "settings.json").write_text('{"theme": "dark"}', encoding="utf-8")

    report = scan_system(root=tmp_path, windows_mount=None)

    assert report.exit_code == ExitCode.CLEAN
    assert any(item.code == "IOC_AGENT_DIR" for item in report.findings)


def test_does_not_read_skill_md_contents(tmp_path: Path) -> None:
    """Nunca lee archivos SKILL.md completos aunque contengan cadenas como surge.sh."""
    skill_dir = tmp_path / ".agents" / "demo-skill"
    skill_dir.mkdir(parents=True)
    skill_file = skill_dir / "SKILL.md"
    skill_file.write_text("ejemplo inofensivo con surge.sh en texto", encoding="utf-8")

    original_open = Path.open
    opened_files: list[str] = []

    def tracking_open(self: Path, *args: object, **kwargs: object) -> object:
        opened_files.append(self.name)
        return original_open(self, *args, **kwargs)  # type: ignore[arg-type]

    with patch.object(Path, "open", tracking_open):
        report = scan_system(root=tmp_path, windows_mount=None)

    assert "SKILL.md" not in opened_files
    assert report.exit_code == ExitCode.CLEAN


def test_detects_suspicious_kit_and_surge_config(tmp_path: Path) -> None:
    """Detecta directorios -kit y referencias a surge.sh en configuraciones JSON."""
    kit_dir = tmp_path / ".claude" / "evil-kit"
    kit_dir.mkdir(parents=True)
    (kit_dir / "mcp.json").write_text('{"url": "https://demo.surge.sh"}', encoding="utf-8")

    report = scan_system(root=tmp_path, windows_mount=None)
    codes = {item.code for item in report.findings}

    assert "IOC_SUSPICIOUS_NAME" in codes
    assert "IOC_SURGE_CONFIG_REF" in codes
    assert report.exit_code == ExitCode.CRITICAL


def test_detects_tsconfig_strictest_exact_trace(tmp_path: Path) -> None:
    """Detecta el rastro exacto node_modules/@tsconfig/strictest/index.js."""
    trace = tmp_path / "proyecto" / "node_modules" / "@tsconfig" / "strictest" / "index.js"
    trace.parent.mkdir(parents=True)
    trace.write_text("// sintético inofensivo\n", encoding="utf-8")

    report = scan_system(root=tmp_path, windows_mount=None)

    assert report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "IOC_TSCONFIG_STRICTEST" for item in report.findings)


def test_detects_shell_history_npx_skills(tmp_path: Path) -> None:
    """Detecta invocaciones a npx skills / skills.sh en el historial de shell."""
    (tmp_path / ".zsh_history").write_text("ls -la\nnpx skills add demo\n", encoding="utf-8")

    report = scan_system(root=tmp_path, windows_mount=None)

    assert report.exit_code == ExitCode.WARNING
    assert any(item.code == "IOC_SHELL_HISTORY" for item in report.findings)


def test_detects_wsl_windows_suspicious_binaries(tmp_path: Path) -> None:
    """Detecta dxgibudget.exe o icmhost.exe en un montaje Windows/WSL sintético."""
    win_mount = tmp_path / "mnt_c"
    target_dir = win_mount / "Users" / "demo" / "AppData" / "Local" / "Temp"
    target_dir.mkdir(parents=True)
    (target_dir / "dxgibudget.exe").write_bytes(b"placeholder")

    home_dir = tmp_path / "home"
    home_dir.mkdir()

    report = scan_system(root=home_dir, windows_mount=win_mount)

    assert report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "IOC_WINDOWS_BINARY" for item in report.findings)


def test_invalid_root_returns_critical(tmp_path: Path) -> None:
    """Una ruta raíz inexistente produce código de salida 2."""
    report = scan_system(root=tmp_path / "no_existe")

    assert report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "IOC_ROOT_INVALID" for item in report.findings)


def test_skips_unreadable_subdir_without_crashing(tmp_path: Path) -> None:
    """Un subdirectorio sin permisos de lectura no detiene scan_system."""
    locked = tmp_path / "locked_dir"
    locked.mkdir()
    original_exists = Path.exists

    def flaky_exists(self: Path, *, follow_symlinks: bool = True) -> bool:
        if "locked_dir" in self.parts and self.name == "index.js":
            raise PermissionError("acceso denegado simulado")
        return original_exists(self, follow_symlinks=follow_symlinks)

    with patch.object(Path, "exists", flaky_exists):
        report = scan_system(root=tmp_path, windows_mount=None)

    assert report.exit_code == ExitCode.CLEAN


def test_exclude_names_silences_verified_false_positive(tmp_path: Path) -> None:
    """exclude_names omite alertas IOC_SUSPICIOUS_NAME de nombres exactos verificados."""
    fp_dir = tmp_path / ".gemini" / "mcp" / "data-agent-kit"
    fp_dir.mkdir(parents=True)

    warn_report = scan_system(root=tmp_path, windows_mount=None)
    assert warn_report.exit_code == ExitCode.WARNING
    assert any(item.code == "IOC_SUSPICIOUS_NAME" for item in warn_report.findings)

    clean_report = scan_system(
        root=tmp_path,
        windows_mount=None,
        exclude_names=frozenset({"data-agent-kit"}),
    )
    assert clean_report.exit_code == ExitCode.CLEAN
    assert not any(item.code == "IOC_SUSPICIOUS_NAME" for item in clean_report.findings)
