#!/usr/bin/env bash
# Run as root on the VPS:
#   curl -fsSL https://raw.githubusercontent.com/rysti0402/honeypot/main/deploy/install-vps.sh | sudo bash
# Then store the GitHub token (it is read from stdin, so it never lands in shell history):
#   sudo install -d -m 700 /etc/hpot-publish
#   sudo bash -c 'read -rs T; printf %s "$T" > /etc/hpot-publish/token; chmod 600 /etc/hpot-publish/token'
#   sudo systemctl start hpot-publish.service; journalctl -u hpot-publish -n 5 --no-pager -o cat
set -euo pipefail
RAW=https://raw.githubusercontent.com/rysti0402/honeypot/main/deploy
for p in python3 curl; do command -v $p >/dev/null || { apt-get update -qq; apt-get install -y -qq $p >/dev/null; }; done
install -d -m 755 /opt/hpot-publish
install -d -m 700 /etc/hpot-publish
curl -fsSL "$RAW/hpot-publish.py" -o /opt/hpot-publish/hpot-publish.py
chmod 755 /opt/hpot-publish/hpot-publish.py

cat > /etc/systemd/system/hpot-publish.service <<'EOF'
[Unit]
Description=Publish honeypot stats.json to GitHub Pages
After=network-online.target wg-quick@wg0.service
Wants=network-online.target
ConditionPathExists=/etc/hpot-publish/token
[Service]
Type=oneshot
DynamicUser=yes
LoadCredential=token:/etc/hpot-publish/token
ExecStart=/usr/bin/python3 /opt/hpot-publish/hpot-publish.py
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
EOF
cat > /etc/systemd/system/hpot-publish.timer <<'EOF'
[Unit]
Description=Hourly honeypot stats publish (5 min after the VM's export)
[Timer]
OnCalendar=*-*-* *:55:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now hpot-publish.timer
echo "--- can the VPS reach the VM's stats? ---"
curl -fsS -m 10 http://10.99.0.2:64299/stats.json | head -c 200; echo
[ -s /etc/hpot-publish/token ] || echo "Next: store the GitHub token (see the top of this script), then start hpot-publish.service"
