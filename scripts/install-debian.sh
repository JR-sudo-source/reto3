#!/usr/bin/env bash
# Instalación base en Debian. Revisa cada paso antes de ejecutarlo en producción.
set -euo pipefail
apt-get update
apt-get install -y nginx slapd ldap-utils openjdk-21-jre-headless \
  python3 python3-venv mariadb-server php-fpm php-mysql php-xml php-mbstring php-curl php-zip
# Keycloak: descargar la distribución oficial (verificar firma/hash) en /opt/keycloak.
# TODO: usuario de servicio keycloak, unidad systemd y configuración (hostname, proxy, TLS, LDAPS).
useradd -r -s /usr/sbin/nologin bankapp 2>/dev/null || true
install -d -o root -g bankapp -m 0750 /etc/banking-app
install -d -o bankapp -g bankapp -m 0750 /var/log/banking-app
