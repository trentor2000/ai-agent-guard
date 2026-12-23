"""Modelos de datos y códigos de salida deterministas para ai-agent-guard."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum, IntEnum


class ExitCode(IntEnum):
    """Códigos de salida deterministas de la CLI."""

    CLEAN = 0
    WARNING = 1
    CRITICAL = 2


class Severity(str, Enum):
    """Nivel de severidad de un hallazgo."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class Finding:
    """Hallazgo estructurado emitido por un escáner o auditor."""

    code: str
    severity: Severity
    layer: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        """Serializa el hallazgo a un diccionario plano."""
        return {
            "code": self.code,
            "severity": self.severity.value,
            "layer": self.layer,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class AuditLimits:
    """Límites duros (PCC) para análisis estático en memoria."""

    max_members: int = 2000
    max_total_bytes: int = 100 * 1024 * 1024
    max_compression_ratio: float = 100.0
    max_text_bytes: int = 2 * 1024 * 1024
    padding_threshold_bytes: int = 512 * 1024
    zero_width_warn_threshold: int = 5


@dataclass(frozen=True)
class ScanReport:
    """Resultado consolidado de un escaneo o auditoría."""

    target: str
    mode: str
    findings: tuple[Finding, ...] = ()
    sha256: str | None = None
    vt_summary: str | None = None

    @property
    def exit_code(self) -> ExitCode:
        """Calcula el código de salida a partir de la severidad máxima."""
        severities = {item.severity for item in self.findings}
        if Severity.CRITICAL in severities:
            return ExitCode.CRITICAL
        if Severity.WARNING in severities:
            return ExitCode.WARNING
        return ExitCode.CLEAN

    def to_dict(self) -> dict[str, object]:
        """Serializa el reporte completo a diccionario compatible con JSON."""
        return {
            "mode": self.mode,
            "target": self.target,
            "exit_code": int(self.exit_code),
            "status": self.exit_code.name,
            "sha256": self.sha256,
            "vt_summary": self.vt_summary,
            "findings_count": len(self.findings),
            "findings": [item.to_dict() for item in self.findings],
        }

    def to_json(self) -> str:
        """Devuelve el reporte en formato JSON legible."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)
