# ai-agent-guard: Wrapper fail-closed de npx para ~/.zshrc
# Uso: añade en tu ~/.zshrc -> source /ruta/a/hardening/shell/npx_guard.zsh

npx() {
  local joined_args=" $* "
  local lower_args="${joined_args:l}"
  local requires_gate=0

  if [[ "$lower_args" == *" skills "* ]] \
    || [[ "$lower_args" == *"skills.sh"* ]] \
    || [[ "$lower_args" == *"surge.sh"* ]] \
    || [[ "$lower_args" == *"-kit"* ]]; then
    requires_gate=1
  fi

  if (( requires_gate == 1 )); then
    # Fail-closed: bloquea cualquier invocación desde terminal no interactiva (agentes/scripts)
    if [[ ! -t 0 ]] || [[ ! -t 1 ]]; then
      print -u2 "[ai-agent-guard] BLOQUEADO (fail-closed): invocación no interactiva de 'npx $*'."
      return 126
    fi

    print -u2 "[ai-agent-guard] ALERTA: comando sensible detectado -> npx $*"
    local reply=""
    read -r "reply?¿Autorizas ejecutar este comando? [y/N]: "
    case "$reply" in
      [yY]|[yY][eE][sS])
        ;;
      *)
        print -u2 "[ai-agent-guard] Ejecución cancelada por el usuario."
        return 126
        ;;
    esac
  fi

  command npx "$@"
}
