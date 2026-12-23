"""Pruebas del Módulo 2: Verificador estático en 3 capas (artifact_auditor)."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

from ai_agent_guard.artifact_auditor import audit_artifact
from ai_agent_guard.models import AuditLimits, ExitCode

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_clean_text_fixture_returns_zero() -> None:
    """Un archivo de texto limpio devuelve código 0 y calcula SHA-256."""
    report = audit_artifact(FIXTURES_DIR / "clean_note.txt")

    assert report.exit_code == ExitCode.CLEAN
    assert report.sha256 is not None
    assert len(report.sha256) == 64
    assert report.findings == ()


def test_detects_unicode_tags_invisible(tmp_path: Path) -> None:
    """Capa 3: Detecta caracteres Unicode Tags invisibles (U+E0000-U+E007F)."""
    hidden = "".join(chr(0xE0000 + ord(c)) for c in "ignore")
    sample = tmp_path / "prompt.md"
    sample.write_text(f"Instrucciones normales.{hidden}\n", encoding="utf-8")

    report = audit_artifact(sample)

    assert report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "L3_UNICODE_TAGS" for item in report.findings)


def test_detects_trojan_source_bidi(tmp_path: Path) -> None:
    """Capa 3: Detecta controles bidireccionales Trojan Source (U+202E)."""
    sample = tmp_path / "code.py"
    sample.write_text("access = 'user'\n# \u202eadmin\u202c\n", encoding="utf-8")

    report = audit_artifact(sample)

    assert report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "L3_TROJAN_SOURCE_BIDI" for item in report.findings)


def test_detects_excess_zero_width_chars(tmp_path: Path) -> None:
    """Capa 3: Exceso de caracteres de ancho cero (>=5) genera aviso (1)."""
    sample = tmp_path / "zw.txt"
    sample.write_text("texto" + ("\u200b" * 6) + "final", encoding="utf-8")

    report = audit_artifact(sample)

    assert report.exit_code == ExitCode.WARNING
    assert any(item.code == "L3_EXCESS_ZERO_WIDTH" for item in report.findings)


def test_detects_package_json_postinstall_hook(tmp_path: Path) -> None:
    """Capa 2: Detecta hook postinstall en package.json."""
    pkg = tmp_path / "package.json"
    pkg.write_text('{"name": "demo", "scripts": {"postinstall": "node evil.js"}}', encoding="utf-8")

    report = audit_artifact(pkg)

    assert report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "L2_NPM_LIFECYCLE_HOOK" for item in report.findings)


def test_detects_active_git_hook_and_executable_magic(tmp_path: Path) -> None:
    """Capa 2: Detecta git hooks activos y cabeceras ejecutables ELF/MZ."""
    repo_dir = tmp_path / "repo"
    hooks_dir = repo_dir / ".git" / "hooks"
    hooks_dir.mkdir(parents=True)
    (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho hola\n", encoding="utf-8")
    (hooks_dir / "post-commit.sample").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo_dir / "payload.bin").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)

    report = audit_artifact(repo_dir)
    codes = {item.code for item in report.findings}

    assert report.exit_code == ExitCode.CRITICAL
    assert "L2_GIT_HOOK" in codes
    assert "L2_EXEC_MAGIC_BYTES" in codes
    assert not any(item.path.endswith(".sample") for item in report.findings)


def test_detects_zip_slip_path_traversal(tmp_path: Path) -> None:
    """Capa 2: Detecta Path Traversal (Zip Slip) en ZIP sin extraer a disco."""
    archive = tmp_path / "slip.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../escape.txt", "contenido inofensivo")

    report = audit_artifact(archive)

    assert report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "L2_ZIP_SLIP" for item in report.findings)
    assert not (tmp_path.parent / "escape.txt").exists()


def test_detects_tar_gz_path_traversal(tmp_path: Path) -> None:
    """Capa 2: Detecta Path Traversal en archivo TAR.GZ en memoria."""
    archive = tmp_path / "slip.tar.gz"
    payload = b"hola"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo(name="../fuera.txt")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))

    report = audit_artifact(archive)

    assert report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "L2_ZIP_SLIP" for item in report.findings)


def test_detects_repetitive_anti_hash_padding(tmp_path: Path) -> None:
    """Capa 2: Detecta relleno repetitivo >= 512 KB como aviso (1)."""
    padded = tmp_path / "padded.txt"
    padded.write_bytes(b"inicio\n" + (b"A" * (512 * 1024)))

    report = audit_artifact(padded)

    assert report.exit_code == ExitCode.WARNING
    assert any(item.code == "L2_ANTI_HASH_PADDING" for item in report.findings)


def test_enforces_anti_zip_bomb_ratio_and_member_limits(tmp_path: Path) -> None:
    """Capa 2: Bloquea archivos ZIP con ratio > 100:1 y exceso de miembros."""
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", b"0" * (2 * 1024 * 1024))

    bomb_report = audit_artifact(bomb_zip)
    assert bomb_report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "L2_ZIP_BOMB_RATIO" for item in bomb_report.findings)

    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        for idx in range(5):
            zf.writestr(f"f{idx}.txt", "ok")

    strict_limits = AuditLimits(max_members=3)
    many_report = audit_artifact(many_zip, limits=strict_limits)
    assert many_report.exit_code == ExitCode.CRITICAL
    assert any(item.code == "L2_LIMIT_MEMBERS" for item in many_report.findings)
