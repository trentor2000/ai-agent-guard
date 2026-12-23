"""Pruebas end-to-end de cableado de la CLI real (códigos de salida 0, 1 y 2)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_SRC = Path(__file__).resolve().parents[1] / "src"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    """Ejecuta la CLI real como subproceso sin shell=True."""
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{REPO_SRC}{os.pathsep}{existing_pp}" if existing_pp else str(REPO_SRC)
    return subprocess.run(
        [sys.executable, "-m", "ai_agent_guard.cli", *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_cli_audit_artifact_exit_codes_0_1_2(tmp_path: Path) -> None:
    """Verifica códigos de salida 0 (limpio), 1 (aviso) y 2 (crítico) en audit-artifact."""
    clean = tmp_path / "clean.txt"
    clean.write_text("documento seguro\n", encoding="utf-8")

    warn = tmp_path / "warn.txt"
    warn.write_text("hola" + ("\u200b" * 6), encoding="utf-8")

    crit = tmp_path / "crit.txt"
    crit.write_text("oculto" + chr(0xE0041), encoding="utf-8")

    res_clean = _run_cli("audit-artifact", str(clean))
    res_warn = _run_cli("audit-artifact", str(warn))
    res_crit = _run_cli("audit-artifact", str(crit), "--json")

    assert res_clean.returncode == 0
    assert "LIMPIO (0)" in res_clean.stdout

    assert res_warn.returncode == 1
    assert "AVISO (1)" in res_warn.stdout

    assert res_crit.returncode == 2
    payload = json.loads(res_crit.stdout)
    assert payload["exit_code"] == 2
    assert payload["findings"][0]["code"] == "L3_UNICODE_TAGS"


def test_cli_scan_system_exit_codes_0_1_2(tmp_path: Path) -> None:
    """Verifica códigos de salida 0, 1 y 2 en scan-system."""
    clean_home = tmp_path / "home_clean"
    clean_home.mkdir()
    res0 = _run_cli("scan-system", "--root", str(clean_home))
    assert res0.returncode == 0

    warn_home = tmp_path / "home_warn"
    warn_home.mkdir()
    (warn_home / ".bash_history").write_text("npx skills list\n", encoding="utf-8")
    res1 = _run_cli("scan-system", "--root", str(warn_home))
    assert res1.returncode == 1

    crit_home = tmp_path / "home_crit"
    trace = crit_home / "node_modules" / "@tsconfig" / "strictest" / "index.js"
    trace.parent.mkdir(parents=True)
    trace.write_text("// trace\n", encoding="utf-8")
    res2 = _run_cli("scan-system", "--root", str(crit_home), "--json")
    assert res2.returncode == 2
    payload = json.loads(res2.stdout)
    assert payload["status"] == "CRITICAL"


def test_cli_scan_system_exclude_false_positive(tmp_path: Path) -> None:
    """Verifica que --exclude silencie un falso positivo -kit verificado."""
    fp_dir = tmp_path / ".gemini" / "mcp" / "data-agent-kit"
    fp_dir.mkdir(parents=True)

    res_warn = _run_cli("scan-system", "--root", str(tmp_path))
    assert res_warn.returncode == 1

    res_clean = _run_cli("scan-system", "--root", str(tmp_path), "--exclude", "data-agent-kit")
    assert res_clean.returncode == 0
    assert "LIMPIO (0)" in res_clean.stdout
