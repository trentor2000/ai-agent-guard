---
name: Falso positivo o falso negativo (reproducible)
about: Reporta un nombre `-kit` legítimo (falso positivo) o una evasión benigna (falso negativo) con muestra sintética.
title: "[DETECCIÓN] "
labels: enhancement
assignees: ""
---

> **Aviso importante:** Este repositorio no ofrece soporte técnico individual ni revisión de equipos personales. Nunca subas malware activo ni datos confidenciales; usa únicamente muestras sintéticas o nombres de paquete públicos.

## Tipo de reporte
- [ ] **Falso positivo** (ej. ruta `-kit` legítima que dispara `IOC_SUSPICIOUS_NAME`)
- [ ] **Falso negativo** (ej. patrón benigno que evade una de las 3 capas de `audit-artifact`)

## Detalles técnicos
- **Versión de `ai-agent-guard`:**
- **Subcomando afectado:** (`scan-system` / `audit-artifact`)
- **Código de hallazgo / salida actual:** (ej. `IOC_SUSPICIOUS_NAME`, salida `1`)
- **Comportamiento esperado:**

## Evidencia mínima reproducible
```text
Pega aquí el nombre exacto de la ruta o el fragmento sintético inofensivo.
```

> **Tip temporal:** mientras se evalúa el reporte en `scan-system`, puedes silenciar nombres exactos verificados con `--exclude <nombre>`.
