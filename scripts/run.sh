#!/usr/bin/env bash
# Arranque. Con TLS directo: TLS_CERT=certs/server.crt TLS_KEY=certs/server.key ./scripts/run.sh
# Detrás de nginx/Caddy (recomendado): déjalo sin TLS_* y escucha solo en 127.0.0.1.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[ -d .venv ] && source .venv/bin/activate
# Un único worker porque las cachés de JWKS/token MKD están en memoria del proceso
ARGS=(app.main:app_factory --factory --host "${HOST:-127.0.0.1}" --port "${PORT:-8443}" --workers 1 --no-server-header)
if [ -n "${TLS_CERT:-}" ]; then ARGS+=(--ssl-certfile "$TLS_CERT" --ssl-keyfile "$TLS_KEY"); fi
if [ -n "${BEHIND_PROXY:-}" ]; then ARGS+=(--proxy-headers --forwarded-allow-ips "$BEHIND_PROXY"); fi
exec uvicorn "${ARGS[@]}"
