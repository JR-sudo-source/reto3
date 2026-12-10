#!/usr/bin/env bash
# Instala o actualiza la aplicación en /opt/banca-mkd (ejecutar como root desde la raíz del proyecto).
# Bash detiene el script si falla una orden o se usa una variable no definida.
set -euo pipefail
APP_DIR="/opt/banca-mkd"
# Crea una cuenta de sistema sin acceso interactivo; la app no debe ejecutarse como root.
id -u banca >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin banca
# Prepara carpetas privadas para código, sesiones y auditoría.
install -d -o banca -g banca -m 0750 "$APP_DIR" "$APP_DIR/data" "$APP_DIR/logs"
# Copia código, pero conserva configuración, sesiones y logs del servidor.
rsync -a --delete --exclude '.venv' --exclude '.env' --exclude 'data/*.sqlite3*' --exclude 'logs/*.log' \
  app scripts requirements.txt "$APP_DIR/"
# Instala Python y dependencias aislados del resto del sistema.
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --no-cache-dir -r "$APP_DIR/requirements.txt"
# El código queda administrado por root; los datos mutables pertenecen al servicio banca.
chown -R root:banca "$APP_DIR" && chmod -R o-rwx "$APP_DIR"
chown -R banca:banca "$APP_DIR/data" "$APP_DIR/logs"
chmod +x "$APP_DIR/scripts/run.sh"
install -m 0644 deploy/banca.service /etc/systemd/system/banca.service
# Recarga unidades y habilita el servicio para este arranque y los siguientes.
systemctl daemon-reload && systemctl enable --now banca
