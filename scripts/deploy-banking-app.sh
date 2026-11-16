#!/usr/bin/env bash
# Despliega banking-app en /opt/banking-app (ejecutar como root desde la raíz del repo).
set -euo pipefail
rsync -a --delete --exclude '.venv' banking-app/ /opt/banking-app/
python3 -m venv /opt/banking-app/.venv
/opt/banking-app/.venv/bin/pip install --no-cache-dir -r /opt/banking-app/requirements.txt
chown -R root:bankapp /opt/banking-app && chmod -R o-rwx /opt/banking-app
install -m 0644 infra/systemd/banking-app.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now banking-app
