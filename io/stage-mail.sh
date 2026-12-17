#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

case ${1:-} in
  start)
    AUTH_CF_FROM=${2:-}
    if [[ -z $AUTH_CF_FROM ]]; then
      IFS= read -r -p 'Remitente autorizado en Cloudflare: ' AUTH_CF_FROM
    fi
    export AUTH_CF_FROM
    printf 'Remitente de prueba en Cloudflare: %s\n' "$AUTH_CF_FROM"
    IFS= read -r -p 'Account ID de Cloudflare: ' AUTH_CF_ACCOUNT_ID
    IFS= read -rs -p 'Pegá tu token de Cloudflare y presioná Enter (queda oculto): ' AUTH_CF_EMAIL_TOKEN
    printf '\n'
    if [[ -z $AUTH_CF_EMAIL_TOKEN ]]; then
      echo 'Falta el token de Cloudflare.' >&2
      exit 1
    fi
    export AUTH_CF_ACCOUNT_ID AUTH_CF_EMAIL_TOKEN
    exec make stage-cloudflare
    ;;
  register|resend)
    IFS= read -r -p 'Tu email de destino verificado en Cloudflare: ' email
    if [[ $1 == register ]]; then
      IFS= read -rs -p 'Contraseña nueva para tu usuario de prueba (mínimo 15 caracteres): ' password
      printf '\n'
      endpoint=local/register
      payload=$(printf '%s' "$password" | jq -Rsc --arg email "$email" '{email:$email,password:.,repeat_password:.}')
    else
      endpoint=email/confirmation
      payload=$(jq -nc --arg email "$email" '{email:$email}')
    fi
    printf '%s' "$payload" | curl -q --noproxy '*' --fail-with-body -sS --json @- \
      "http://127.0.0.1:8080/v1/iam/$endpoint"
    echo 'Solicitud aceptada. Revisá tu casilla y abrí el último enlace en esta Mac.'
    ;;
  *)
    echo 'Uso: bash io/stage-mail.sh start [remitente] | register | resend' >&2
    exit 2
    ;;
esac
