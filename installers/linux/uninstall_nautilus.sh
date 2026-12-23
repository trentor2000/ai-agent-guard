#!/usr/bin/env bash
set -euo pipefail

APP_HOME="${HOME}/.local/share/ai-agent-guard"
LAUNCHER="${HOME}/.local/bin/ai-agent-guard"
NAUTILUS_SCRIPT="${HOME}/.local/share/nautilus/scripts/Auditar con ai-agent-guard"

rm -f "${LAUNCHER}" "${NAUTILUS_SCRIPT}"
rm -rf "${APP_HOME}"

echo "[OK] ai-agent-guard y el menú contextual de Nautilus fueron desinstalados limpiamente."
