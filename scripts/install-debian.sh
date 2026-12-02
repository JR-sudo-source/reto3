#!/usr/bin/env bash
# Instala paquetes base para el laboratorio en Debian; revisa la lista antes de producción.
# Evita seguir si falla un comando o se usa una variable no definida.
set -euo pipefail
# Actualiza el catálogo e instala web server, LDAP, base de datos, Python y PHP.
apt-get update
apt-get install -y nginx slapd ldap-utils openjdk-21-jre-headless \
  python3 python3-venv mariadb-server php-fpm php-mysql php-xml php-mbstring php-curl php-zip
# Keycloak se instala aparte desde su distribución oficial; verifica firma/hash antes de usarla.
# Pendiente: crear servicio Keycloak y configurar nombre público, proxy, TLS y conexión LDAPS.
useradd -r -s /usr/sbin/nologin bankapp 2>/dev/null || true
# Carpetas de ejemplo para configuración protegida y logs de la app bancaria.
install -d -o root -g bankapp -m 0750 /etc/banking-app
install -d -o bankapp -g bankapp -m 0750 /var/log/banking-app
