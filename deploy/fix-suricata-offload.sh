#!/usr/bin/env bash
# Run as root INSIDE the T-Pot VM:   sudo bash fix-suricata-truncated.sh
#
# Problem: "SURICATA AF-PACKET truncated packet" + "SURICATA IPv4 truncated packet" fire in equal numbers.
# Cause:   T-Pot's Suricata captures on the default-route interface (wg0 here). The kernel's receive offloads
#          (GRO/LRO, plus GSO/TSO) merge packets into "super packets" larger than Suricata's capture buffer,
#          so they arrive truncated. Suricata's docs say these offloads must be disabled.
# Fix:     turn the offloads off on that interface, keep them off whenever the interface comes up,
#          restart Suricata, then confirm no new truncated-packet events appear.
set -euo pipefail

IF="$(ip route | awk '/^default/ {print $5; exit}')"
[ -n "$IF" ] || { echo "No default route found; is WireGuard up?" >&2; exit 1; }
echo "Suricata capture interface (default route): $IF"
[ "$IF" = "wg0" ] || echo "NOTE: expected wg0; continuing with $IF"

command -v ethtool >/dev/null || { apt-get update -qq && apt-get install -y -qq ethtool; }

show() { ethtool -k "$IF" | grep -E '^(generic-receive-offload|large-receive-offload|rx-gro-list|rx-udp-gro-forwarding|generic-segmentation-offload|tcp-segmentation-offload):' || true; }
echo "--- offloads before ---"; show

# Helper that disables the offloads (features the driver can't change are skipped).
cat > /usr/local/sbin/hpot-offload-off <<'EOF'
#!/bin/sh
IF="${1:?interface}"
for f in gro lro gso tso rx-gro-list rx-udp-gro-forwarding; do
  ethtool -K "$IF" "$f" off 2>/dev/null || true
done
EOF
chmod 755 /usr/local/sbin/hpot-offload-off

# Re-apply every time the interface appears (boot, WireGuard restart).
cat > /etc/systemd/system/hpot-offload-off@.service <<'EOF'
[Unit]
Description=Disable receive/segmentation offloads on %i for Suricata capture
BindsTo=sys-subsystem-net-devices-%i.device
After=sys-subsystem-net-devices-%i.device
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/hpot-offload-off %i
[Install]
WantedBy=sys-subsystem-net-devices-%i.device
EOF
systemctl daemon-reload
systemctl enable "hpot-offload-off@$IF.service" >/dev/null 2>&1
systemctl restart "hpot-offload-off@$IF.service"
echo "--- offloads after ---"; show

# Find Suricata's eve.json (T-Pot data path) and mark the current end of file.
EVE="$(ls -1 /home/*/tpotce/data/suricata/log/eve.json /data/suricata/log/eve.json 2>/dev/null | head -1 || true)"
START=0; [ -n "$EVE" ] && START="$(wc -l < "$EVE")"

echo "--- restarting Suricata ---"
docker restart suricata >/dev/null
sleep 15
docker logs --since 1m suricata 2>&1 | grep -iE 'interface|error' | tail -5 || true

if [ -z "$EVE" ]; then
  echo "eve.json not found; check later in Kibana for new 'truncated packet' alerts."; exit 0
fi
echo "--- watching new events for 3 minutes ($EVE) ---"
sleep 180
NEW="$(tail -n +"$((START + 1))" "$EVE")"
ALERTS="$(printf '%s\n' "$NEW" | grep -c '"event_type":"alert"' || true)"
TRUNC="$(printf '%s\n' "$NEW" | grep -c 'truncated packet' || true)"
echo "New alerts since restart: $ALERTS"
echo "New truncated-packet alerts: $TRUNC"
if [ "$TRUNC" -eq 0 ]; then echo "RESULT: fixed"; else echo "RESULT: still seeing truncated packets (send me this output)"; fi
