#!/usr/bin/env bash
# Despliega la aplicación bancaria en /opt/banca-mkd (ejecutar como root desde la raíz del repo).
set -euo pipefail
APP_DIR="/opt/banca-mkd"
id -u banca >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin banca
install -d -o banca -g banca -m 0750 "$APP_DIR" "$APP_DIR/data" "$APP_DIR/logs"
rsync -a --delete --exclude '.venv' --exclude '.env' --exclude 'data/*.sqlite3*' --exclude 'logs/*.log' \
  app scripts requirements.txt "$APP_DIR/"
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --no-cache-dir -r "$APP_DIR/requirements.txt"
chown -R root:banca "$APP_DIR" && chmod -R o-rwx "$APP_DIR"
chown -R banca:banca "$APP_DIR/data" "$APP_DIR/logs"
chmod +x "$APP_DIR/scripts/run.sh"
install -m 0644 deploy/banca.service /etc/systemd/system/banca.service
systemctl daemon-reload && systemctl enable --now banca
