#!/usr/bin/env bash
# Arranque de la aplicación en el servidor.
# Con TLS directo: TLS_CERT=certs/server.crt TLS_KEY=certs/server.key ./scripts/run.sh
# Detrás de un proxy HTTPS (recomendado): no definas TLS_* y escucha solo en 127.0.0.1.
# Bash se detiene ante errores y ante variables no definidas.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
# Activa las dependencias del entorno virtual del proyecto, si ya está instalado.
[ -d .venv ] && source .venv/bin/activate
# Se usa un worker: las claves OIDC y el token MKD se guardan en memoria del proceso.
ARGS=(app.main:app_factory --factory --host "${HOST:-127.0.0.1}" --port "${PORT:-8443}" --workers 1 --no-server-header)
# Solo se activa TLS en Uvicorn cuando se proporcionan explícitamente sus certificados.
if [ -n "${TLS_CERT:-}" ]; then ARGS+=(--ssl-certfile "$TLS_CERT" --ssl-keyfile "$TLS_KEY"); fi
# Confía los encabezados del proxy únicamente si se indica cuál es el proxy.
if [ -n "${BEHIND_PROXY:-}" ]; then ARGS+=(--proxy-headers --forwarded-allow-ips "$BEHIND_PROXY"); fi
exec uvicorn "${ARGS[@]}"
