#!/usr/bin/env bash
# Run as root INSIDE the T-Pot VM:
#   curl -fsSL https://raw.githubusercontent.com/rysti0402/honeypot/main/deploy/install-vm.sh | sudo bash
# Installs the hourly stats exporter and serves stats.json on the WireGuard address only (10.99.0.2:64299).
# Port 64299 is inside the range the VPS never forwards from the internet, so only the VPS can fetch it.
set -euo pipefail
RAW=https://raw.githubusercontent.com/rysti0402/honeypot/main/deploy
WG_IP=10.99.0.2; PORT=64299

id hpotstats >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin hpotstats
install -d -m 755 /opt/hpot-stats
install -d -m 755 -o hpotstats -g hpotstats /var/lib/hpot-stats
curl -fsSL "$RAW/hpot-stats-export.py" -o /opt/hpot-stats/hpot-stats-export.py
chmod 755 /opt/hpot-stats/hpot-stats-export.py

cat > /etc/systemd/system/hpot-stats-export.service <<'EOF'
[Unit]
Description=Export public-safe honeypot stats from Elasticsearch
After=tpot.service
[Service]
Type=oneshot
User=hpotstats
ExecStart=/usr/bin/python3 /opt/hpot-stats/hpot-stats-export.py
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/hpot-stats
EOF
cat > /etc/systemd/system/hpot-stats-export.timer <<'EOF'
[Unit]
Description=Hourly honeypot stats export
[Timer]
OnBootSec=10min
OnCalendar=*-*-* *:50:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
cat > /etc/systemd/system/hpot-stats-http.service <<EOF
[Unit]
Description=Serve stats.json to the VPS over WireGuard ($WG_IP:$PORT)
After=network-online.target sys-subsystem-net-devices-wg0.device
Wants=network-online.target
[Service]
User=hpotstats
ExecStart=/usr/bin/python3 -m http.server $PORT --bind $WG_IP --directory /var/lib/hpot-stats
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now hpot-stats-http.service hpot-stats-export.timer
echo "--- first export ---"
systemctl start hpot-stats-export.service || true
journalctl -u hpot-stats-export.service -n 12 --no-pager -o cat
systemctl is-active hpot-stats-http.service
