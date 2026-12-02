#!/usr/bin/env bash
# Mantiene el nombre con guion como alias del script canónico gen_certs.sh.
# La ejecución se detiene si falla cualquier comando.
set -euo pipefail
exec "$(dirname "$0")/gen_certs.sh" "$@"
