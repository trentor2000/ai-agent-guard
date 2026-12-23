#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
APP_HOME="${HOME}/.local/share/ai-agent-guard"
BIN_DIR="${HOME}/.local/bin"
LAUNCHER="${BIN_DIR}/ai-agent-guard"
NAUTILUS_DIR="${HOME}/.local/share/nautilus/scripts"
NAUTILUS_SCRIPT="${NAUTILUS_DIR}/Auditar con ai-agent-guard"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 no está instalado o no está en PATH." >&2
  exit 1
fi

mkdir -p "${APP_HOME}" "${BIN_DIR}" "${NAUTILUS_DIR}"
rm -rf "${APP_HOME}/ai_agent_guard"
cp -R "${REPO_ROOT}/src/ai_agent_guard" "${APP_HOME}/ai_agent_guard"

cat > "${LAUNCHER}" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
PYTHONPATH="${HOME}/.local/share/ai-agent-guard${PYTHONPATH:+:${PYTHONPATH}}" \
  exec python3 -m ai_agent_guard.cli "$@"
EOF
chmod 0755 "${LAUNCHER}"

cat > "${NAUTILUS_SCRIPT}" << 'EOF'
#!/usr/bin/env bash
set -u

LAUNCHER="${HOME}/.local/bin/ai-agent-guard"
TARGET="${1:-}"

if [[ -z "${TARGET}" ]]; then
  exit 0
fi

OUTPUT="$("${LAUNCHER}" audit-artifact "${TARGET}" 2>&1)"
STATUS=$?

case "${STATUS}" in
  0) TITLE="ai-agent-guard — LIMPIO (0)"; ICON="info" ;;
  1) TITLE="ai-agent-guard — AVISO (1)"; ICON="warning" ;;
  *) TITLE="ai-agent-guard — CRÍTICO (2)"; ICON="error" ;;
esac

if command -v zenity >/dev/null 2>&1; then
  zenity --text-info \
    --title="${TITLE}" \
    --width=760 \
    --height=460 \
    --filename=<(printf '%s\n' "${OUTPUT}") >/dev/null 2>&1 || true
else
  printf '%s\n%s\n' "${TITLE}" "${OUTPUT}"
fi
EOF
chmod 0755 "${NAUTILUS_SCRIPT}"

echo "[OK] ai-agent-guard instalado en: ${LAUNCHER}"
echo "[OK] Menú contextual de Nautilus creado en: ${NAUTILUS_SCRIPT}"
echo "Asegúrate de que ~/.local/bin esté en tu PATH y de tener 'zenity' instalado para diálogos gráficos."
