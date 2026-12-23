"""Módulo 2: Verificador estático de artefactos en 3 capas (en memoria)."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import posixpath
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from ai_agent_guard.models import AuditLimits, Finding, ScanReport, Severity

EXECUTABLE_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "PE/Windows (MZ)"),
    (b"\x7fELF", "ELF/Linux"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit BE"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit BE"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit LE"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit LE"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal"),
)

NPM_LIFECYCLE_HOOKS: frozenset[str] = frozenset(
    {"preinstall", "install", "postinstall", "prepare", "preuninstall", "postuninstall"}
)

BIDI_CONTROLS: frozenset[int] = frozenset(
    {0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
)

ZERO_WIDTH_CHARS: frozenset[int] = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})
ARCHIVE_TAR_SUFFIXES: tuple[str, ...] = (".tar", ".tar.gz", ".tgz")
PADDING_BLOCK_SIZE = 4096


@dataclass
class _ArchiveState:
    """Estado mutable acotado para controlar límites PCC durante lectura de archivos."""

    members: int = 0
    total_bytes: int = 0


def _crit(code: str, layer: str, path: str, msg: str) -> Finding:
    return Finding(code, Severity.CRITICAL, layer, path, msg)


def _warn(code: str, layer: str, path: str, msg: str) -> Finding:
    return Finding(code, Severity.WARNING, layer, path, msg)


def compute_sha256(path: Path) -> str:
    """Calcula el SHA-256 de un archivo en bloques de 64 KB."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def query_virustotal_hash(sha256: str, api_key: str) -> tuple[str, Finding | None]:
    """Consulta opcional a VirusTotal enviando únicamente el hash SHA-256."""
    conn = http.client.HTTPSConnection("www.virustotal.com", timeout=10)
    try:
        conn.request("GET", f"/api/v3/files/{sha256}", headers={"x-apikey": api_key})
        response = conn.getresponse()
        body = response.read(65536)
    except OSError as exc:
        msg = f"Error de red al consultar VirusTotal (solo hash): {exc}."
        return "error", _warn("L1_VT_ERROR", "layer1", sha256, msg)
    finally:
        conn.close()

    if response.status == 404:
        msg = "Hash SHA-256 sin registro previo en VirusTotal."
        return "not_found", Finding("L1_VT_UNKNOWN", Severity.INFO, "layer1", sha256, msg)
    if response.status != 200:
        msg = f"VirusTotal respondió HTTP {response.status} para la consulta por hash."
        return f"http_{response.status}", _warn("L1_VT_ERROR", "layer1", sha256, msg)
    return _parse_vt_stats(sha256, body)


def _parse_vt_stats(sha256: str, body: bytes) -> tuple[str, Finding | None]:
    """Interpreta las estadísticas de análisis de VirusTotal."""
    try:
        payload = json.loads(body.decode("utf-8", errors="replace"))
        stats = payload["data"]["attributes"]["last_analysis_stats"]
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
    except (KeyError, TypeError, ValueError):
        msg = "Respuesta inesperada de VirusTotal al parsear estadísticas."
        return "parse_error", _warn("L1_VT_ERROR", "layer1", sha256, msg)

    summary = f"malicious={malicious}, suspicious={suspicious}"
    if malicious > 0:
        return summary, _crit(
            "L1_VT_MALICIOUS", "layer1", sha256, f"VirusTotal reporta maliciosos ({summary})."
        )
    if suspicious > 0:
        return summary, _warn(
            "L1_VT_SUSPICIOUS", "layer1", sha256, f"VirusTotal reporta sospechosos ({summary})."
        )
    return summary, None


def _is_path_traversal(member_name: str) -> bool:
    """Detecta rutas absolutas, unidades Windows o segmentos '..' (Zip Slip)."""
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return True
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if ".." in parts:
        return True
    collapsed = posixpath.normpath(normalized)
    return collapsed == ".." or collapsed.startswith("../")


def _detect_magic_bytes(data: bytes) -> str | None:
    """Identifica cabeceras ejecutables conocidas al inicio de los datos."""
    for magic, label in EXECUTABLE_MAGICS:
        if data.startswith(magic):
            return label
    return None


def _has_repetitive_padding(data: bytes, threshold_bytes: int) -> bool:
    """Detecta relleno repetitivo >= threshold_bytes (técnica anti-hash)."""
    if len(data) < threshold_bytes:
        return False
    needed_blocks = max(1, threshold_bytes // PADDING_BLOCK_SIZE)
    run_length = 0
    prev_block = b""
    for offset in range(0, len(data) - PADDING_BLOCK_SIZE + 1, PADDING_BLOCK_SIZE):
        block = data[offset : offset + PADDING_BLOCK_SIZE]
        if block == prev_block or len(set(block)) <= 2:
            run_length += 1
            if run_length >= needed_blocks:
                return True
        else:
            run_length = 1
        prev_block = block
    return False


def _inspect_package_json(path_label: str, text: str, findings: list[Finding]) -> None:
    """Detecta hooks de ciclo de vida peligrosos en package.json."""
    try:
        parsed = json.loads(text)
    except ValueError:
        return
    if not isinstance(parsed, dict) or not isinstance(parsed.get("scripts"), dict):
        return
    flagged = sorted(NPM_LIFECYCLE_HOOKS.intersection(parsed["scripts"].keys()))
    if flagged:
        msg = f"package.json define hooks automáticos: {', '.join(flagged)}."
        findings.append(_crit("L2_NPM_LIFECYCLE_HOOK", "layer2", path_label, msg))


def _inspect_text_layer3(
    path_label: str, text: str, limits: AuditLimits, findings: list[Finding]
) -> None:
    """Capa 3: Detecta Unicode Tags, controles Bidi Trojan Source y exceso de ancho cero."""
    tag_count = bidi_count = zw_count = 0
    for idx, ch in enumerate(text):
        codepoint = ord(ch)
        if 0xE0000 <= codepoint <= 0xE007F:
            tag_count += 1
        elif codepoint in BIDI_CONTROLS:
            bidi_count += 1
        elif codepoint in ZERO_WIDTH_CHARS and not (idx == 0 and codepoint == 0xFEFF):
            zw_count += 1

    if tag_count > 0:
        msg = f"Detectados {tag_count} caracteres Unicode Tags invisibles (U+E0000-E007F)."
        findings.append(_crit("L3_UNICODE_TAGS", "layer3", path_label, msg))
    if bidi_count > 0:
        msg = f"Detectados {bidi_count} controles bidireccionales Trojan Source."
        findings.append(_crit("L3_TROJAN_SOURCE_BIDI", "layer3", path_label, msg))
    if zw_count >= limits.zero_width_warn_threshold:
        msg = f"Exceso de caracteres de ancho cero detectado ({zw_count})."
        findings.append(_warn("L3_EXCESS_ZERO_WIDTH", "layer3", path_label, msg))


def _inspect_payload(
    path_label: str, data: bytes, limits: AuditLimits, findings: list[Finding]
) -> None:
    """Ejecuta las verificaciones de Capa 2 y Capa 3 sobre un bloque de bytes en memoria."""
    norm_path = path_label.replace("\\", "/")
    if "/.git/hooks/" in f"/{norm_path}" and not norm_path.endswith(".sample"):
        msg = "Git hook activo detectado fuera de plantillas .sample."
        findings.append(_crit("L2_GIT_HOOK", "layer2", path_label, msg))

    magic = _detect_magic_bytes(data)
    if magic is not None:
        findings.append(
            _crit("L2_EXEC_MAGIC_BYTES", "layer2", path_label, f"Binario ejecutable: {magic}.")
        )

    if _has_repetitive_padding(data, limits.padding_threshold_bytes):
        msg = "Relleno repetitivo >= 512 KB detectado (posible evasión anti-hash)."
        findings.append(_warn("L2_ANTI_HASH_PADDING", "layer2", path_label, msg))

    if magic is None and b"\x00" not in data[:8192]:
        text = data.decode("utf-8", errors="replace")
        if Path(norm_path).name.lower() == "package.json":
            _inspect_package_json(path_label, text, findings)
        _inspect_text_layer3(path_label, text, limits, findings)


def _read_stream_bounded(
    stream: IO[bytes], compressed_size: int, limits: AuditLimits, state: _ArchiveState
) -> tuple[bytes, Finding | None]:
    """Lee un stream comprimido en memoria validando límites acumulados y ratio."""
    collected = bytearray()
    read_total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        read_total += len(chunk)
        state.total_bytes += len(chunk)
        if state.total_bytes > limits.max_total_bytes:
            msg = "Límite de tamaño descomprimido acumulado excedido (posible zip-bomb)."
            return bytes(collected), _crit("L2_LIMIT_TOTAL_SIZE", "layer2", "<archive>", msg)
        if compressed_size > 0 and (read_total / compressed_size) > limits.max_compression_ratio:
            msg = "Ratio de compresión excede el límite seguro (posible zip-bomb)."
            return bytes(collected), _crit("L2_ZIP_BOMB_RATIO", "layer2", "<archive>", msg)
        if len(collected) < limits.max_text_bytes:
            collected.extend(chunk[: limits.max_text_bytes - len(collected)])
    return bytes(collected), None


def _audit_zip(path: Path, limits: AuditLimits, findings: list[Finding]) -> None:
    """Inspecciona un archivo ZIP completamente en memoria sin extraer a disco."""
    state = _ArchiveState()
    try:
        with zipfile.ZipFile(path, "r") as zf:
            for info in zf.infolist():
                state.members += 1
                if state.members > limits.max_members:
                    msg = f"El ZIP supera el máximo de {limits.max_members} miembros."
                    findings.append(_crit("L2_LIMIT_MEMBERS", "layer2", str(path), msg))
                    return
                if _is_path_traversal(info.filename):
                    msg = "Path Traversal (Zip Slip) detectado en miembro ZIP."
                    findings.append(_crit("L2_ZIP_SLIP", "layer2", info.filename, msg))
                    continue
                if info.is_dir():
                    continue
                if (
                    info.compress_size > 0
                    and (info.file_size / info.compress_size) > limits.max_compression_ratio
                ):
                    msg = "Ratio de compresión declarado excede el límite seguro (zip-bomb)."
                    findings.append(_crit("L2_ZIP_BOMB_RATIO", "layer2", info.filename, msg))
                    return
                with zf.open(info, "r") as member_stream:
                    data, err = _read_stream_bounded(
                        member_stream, info.compress_size, limits, state
                    )
                if err is not None:
                    findings.append(_crit(err.code, err.layer, info.filename, err.message))
                    return
                _inspect_payload(info.filename, data, limits, findings)
    except (zipfile.BadZipFile, OSError) as exc:
        findings.append(_crit("L2_ARCHIVE_ERROR", "layer2", str(path), f"ZIP inválido: {exc}"))


def _audit_tar(path: Path, limits: AuditLimits, findings: list[Finding]) -> None:
    """Inspecciona un archivo TAR/TAR.GZ/TGZ completamente en memoria sin extraer a disco."""
    state = _ArchiveState()
    compressed_size = max(1, path.stat().st_size)
    try:
        with tarfile.open(path, "r:*") as tf:
            for member in tf.getmembers():
                state.members += 1
                if state.members > limits.max_members:
                    msg = f"El TAR supera el máximo de {limits.max_members} miembros."
                    findings.append(_crit("L2_LIMIT_MEMBERS", "layer2", str(path), msg))
                    return
                if _is_path_traversal(member.name):
                    msg = "Path Traversal (Zip Slip) detectado en miembro TAR."
                    findings.append(_crit("L2_ZIP_SLIP", "layer2", member.name, msg))
                    continue
                if not member.isfile():
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                with extracted:
                    data, err = _read_stream_bounded(extracted, compressed_size, limits, state)
                if err is not None:
                    findings.append(_crit(err.code, err.layer, member.name, err.message))
                    return
                _inspect_payload(member.name, data, limits, findings)
    except (tarfile.TarError, OSError) as exc:
        findings.append(_crit("L2_ARCHIVE_ERROR", "layer2", str(path), f"TAR inválido: {exc}"))


def _audit_directory(target: Path, limits: AuditLimits, findings: list[Finding]) -> None:
    """Inspecciona un directorio local respetando límites de miembros y tamaño por archivo."""
    count = 0
    for current, _, filenames in os.walk(target, followlinks=False):
        current_path = Path(current)
        for filename in filenames:
            count += 1
            if count > limits.max_members:
                msg = f"El directorio supera el máximo de {limits.max_members} archivos."
                findings.append(_crit("L2_LIMIT_MEMBERS", "layer2", str(target), msg))
                return
            file_path = current_path / filename
            if file_path.is_symlink():
                continue
            try:
                with file_path.open("rb") as handle:
                    data = handle.read(limits.max_text_bytes)
            except OSError:
                continue
            _inspect_payload(file_path.relative_to(target).as_posix(), data, limits, findings)


def _is_tar_archive(path: Path) -> bool:
    """Determina si el nombre de archivo corresponde a un contenedor TAR soportado."""
    lower = path.name.lower()
    return any(lower.endswith(suffix) for suffix in ARCHIVE_TAR_SUFFIXES)


def _run_vt_if_enabled(resolved: Path, sha256: str, findings: list[Finding]) -> str | None:
    """Ejecuta consulta solo-hash en VirusTotal si VT_API_KEY está configurada."""
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        msg = "Consulta VirusTotal omitida: variable VT_API_KEY no definida."
        findings.append(Finding("L1_VT_NO_KEY", Severity.INFO, "layer1", str(resolved), msg))
        return None
    vt_summary, vt_finding = query_virustotal_hash(sha256, api_key)
    if vt_finding is not None:
        findings.append(vt_finding)
    return vt_summary


def audit_artifact(
    target: Path,
    check_vt: bool = False,
    limits: AuditLimits | None = None,
) -> ScanReport:
    """Audita un archivo, directorio o contenedor comprimido en 3 capas."""
    active_limits = limits or AuditLimits()
    resolved = target.expanduser()
    if not resolved.exists():
        err = _crit("L1_TARGET_NOT_FOUND", "layer1", str(resolved), "El artefacto no existe.")
        return ScanReport(target=str(resolved), mode="audit-artifact", findings=(err,))

    findings: list[Finding] = []
    sha256: str | None = compute_sha256(resolved) if resolved.is_file() else None
    vt_summary = _run_vt_if_enabled(resolved, sha256, findings) if check_vt and sha256 else None

    if resolved.is_dir():
        _audit_directory(resolved, active_limits, findings)
    elif resolved.suffix.lower() == ".zip":
        _audit_zip(resolved, active_limits, findings)
    elif _is_tar_archive(resolved):
        _audit_tar(resolved, active_limits, findings)
    else:
        with resolved.open("rb") as handle:
            data = handle.read(active_limits.max_text_bytes)
        _inspect_payload(resolved.name, data, active_limits, findings)

    return ScanReport(
        target=str(resolved),
        mode="audit-artifact",
        findings=tuple(findings),
        sha256=sha256,
        vt_summary=vt_summary,
    )
