#!/usr/bin/env bash
set -euo pipefail

# Instalador 24/7 para macOS (launchd + auditoria pmset)
# Uso: ./macos/install_macos.sh

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Este script foi feito para macOS (launchd). No Linux, use systemd --user."
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
HOME_DIR="${HOME}"
PLIST_TEMPLATE="${SCRIPT_DIR}/com.dfdx047.youtube-notifier.plist"
PLIST_DEST="${HOME_DIR}/Library/LaunchAgents/com.dfdx047.youtube-notifier.plist"
LOG_DIR="${HOME_DIR}/Library/Logs"
UID_NUM="$(id -u)"
LABEL="com.dfdx047.youtube-notifier"

if [[ ! -f "${PROJECT_DIR}/.env" ]]; then
  echo "ERRO: Arquivo .env não encontrado em ${PROJECT_DIR}/.env"
  echo "Copie .env.example para .env e preencha DISCORD_TOKEN, YOUTUBE_CHANNEL_ID e DISCORD_CHANNEL_ID."
  exit 1
fi

PYTHON_BIN="$(command -v python3)"
if [[ -z "${PYTHON_BIN}" ]]; then
  echo "ERRO: python3 não encontrado no PATH."
  exit 1
fi

echo "==> Preparando ambiente isolado (.venv) com ${PYTHON_BIN}..."
if [[ ! -d "${PROJECT_DIR}/.venv" ]]; then
  "${PYTHON_BIN}" -m venv "${PROJECT_DIR}/.venv"
fi
"${PROJECT_DIR}/.venv/bin/pip" install --upgrade pip -q
"${PROJECT_DIR}/.venv/bin/pip" install -r "${PROJECT_DIR}/requirements.txt" -q

echo "==> Validando configuração (YouTube + Discord + @everyone)..."
"${PROJECT_DIR}/.venv/bin/python3" "${PROJECT_DIR}/notificar_youtube.py" --check-config

mkdir -p "${HOME_DIR}/Library/LaunchAgents" "${LOG_DIR}"

echo "==> Gerando LaunchAgent em ${PLIST_DEST}..."
sed \
  -e "s|__PROJECT_DIR__|${PROJECT_DIR}|g" \
  -e "s|__HOME_DIR__|${HOME_DIR}|g" \
  "${PLIST_TEMPLATE}" > "${PLIST_DEST}"

plutil -lint "${PLIST_DEST}"

echo "==> Carregando LaunchAgent no launchd (gui/${UID_NUM})..."
launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
launchctl bootstrap "gui/${UID_NUM}" "${PLIST_DEST}"
launchctl kickstart -k "gui/${UID_NUM}/${LABEL}"

sleep 2
echo "==> Status no launchctl:"
launchctl list | grep youtube-notifier || true

echo ""
echo "==> Auditoria de energia do Mac (pmset -g):"
pmset -g | grep -E 'autorestart|sleep|displaysleep|networkoversleep' || pmset -g
echo ""
echo "Dica para manter o Mac 24/7 sem suspender o bot e religar após queda de energia:"
echo "  sudo pmset -a autorestart 1 sleep 0 networkoversleep 1"
echo ""
echo "Comandos úteis no Mac:"
echo "  Ver logs ao vivo:  tail -f ~/Library/Logs/dfd-youtube-notifier.log ~/Library/Logs/dfd-youtube-notifier.err.log"
echo "  Reiniciar serviço: launchctl kickstart -k gui/${UID_NUM}/${LABEL}"
echo "  Parar serviço:     launchctl bootout gui/${UID_NUM}/${LABEL}"
echo "  Checar status:     launchctl list | grep youtube-notifier"
