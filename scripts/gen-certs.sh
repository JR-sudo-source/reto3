#!/usr/bin/env bash
# Alias de compatibilidad hacia gen_certs.sh
set -euo pipefail
exec "$(dirname "$0")/gen_certs.sh" "$@"
