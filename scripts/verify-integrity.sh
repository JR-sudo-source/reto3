#!/usr/bin/env bash
# Verifica la integridad de WordPress y plugins en el servidor.
# Uso: ./verify-integrity.sh /ruta/a/wordpress
# Detiene la comprobación si falta un dato o una orden falla.
set -euo pipefail
# Obliga a indicar dónde está WordPress; así no se comprueba por accidente otra instalación.
WP_PATH="${1:?ruta a WordPress}"
# WP-CLI compara los archivos instalados con las sumas oficiales publicadas por WordPress.
wp --path="$WP_PATH" core verify-checksums
wp --path="$WP_PATH" plugin verify-checksums --all
