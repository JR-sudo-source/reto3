#!/usr/bin/env bash
# Verifica la integridad de WordPress y plugins en el servidor.
# Uso: ./verify-integrity.sh /ruta/a/wordpress
set -euo pipefail
WP_PATH="${1:?ruta a WordPress}"
wp --path="$WP_PATH" core verify-checksums
wp --path="$WP_PATH" plugin verify-checksums --all
