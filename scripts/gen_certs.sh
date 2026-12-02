#!/usr/bin/env bash
# Genera una CA de laboratorio y un certificado de servidor con SAN. Uso: ./scripts/gen_certs.sh banca.lab.local auth.lab.local
# Confía en certs/ca.crt en todos los equipos (navegador, servidor de Keycloak, WordPress). No subas certs/ al repo.
# Bash detiene el script ante errores y evita usar variables vacías por accidente.
set -euo pipefail
# Exige al menos un nombre DNS para el certificado.
[ $# -ge 1 ] || { echo "Uso: $0 host1 [host2 ...]"; exit 1; }
# La CA firma certificados; sus claves quedan protegidas por umask dentro de certs/.
mkdir -p certs && cd certs && umask 077
# Crea una CA de prueba una sola vez y reutilízala para este laboratorio.
[ -f ca.key ] || { openssl genrsa -out ca.key 4096
  openssl req -x509 -new -nodes -key ca.key -sha256 -days 1095 -subj "/CN=DEE Lab CA" -out ca.crt; }
# SAN enumera los dominios válidos; los navegadores modernos comprueban este campo.
SAN=$(for h in "$@"; do printf "DNS:%s," "$h"; done | sed 's/,$//')
openssl genrsa -out server.key 2048
openssl req -new -key server.key -subj "/CN=$1" -out server.csr
# El certificado solo sirve para autenticación de servidor, no como CA ni certificado de usuario.
printf "subjectAltName=%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n" "$SAN" > ext.cnf
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 365 -sha256 -extfile ext.cnf
# La solicitud y configuración temporal ya no hacen falta; se conservan certificado y clave.
rm -f server.csr ext.cnf
echo "Listo: certs/ca.crt (distribuir), certs/server.crt y certs/server.key"
