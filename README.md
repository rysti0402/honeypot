# Ryan's honeypot

**Live stats: https://rysti0402.github.io/honeypot/**

An internet-facing [T-Pot](https://github.com/telekom-security/tpotce) honeypot (about 25 decoy services plus the
Suricata IDS), isolated on my own Proxmox server and reachable only through a VPS front door. The page above shows
real attack traffic and refreshes every hour.

## Architecture

```
 Internet ──► VPS (public IP, nftables DNAT) ══ WireGuard ══► T-Pot VM (Proxmox, isolated SDN zone)
                 ▲                                               │ Elasticsearch ─► hpot-stats-export (hourly)
                 └──── pulls stats.json over the tunnel ◄────────┘
                 │
                 └──► commits data/stats.json to this repo ──► GitHub Pages
```

- **Front door:** the VPS owns the public IP. Every TCP/UDP port except its own admin SSH and WireGuard is DNAT'd
  through the tunnel, so the honeypot sees the real attacker addresses. The honeypot's outbound traffic also leaves
  through the VPS, so nothing points at the hypervisor.
- **Containment:** the VM sits in its own Proxmox SDN zone. A host-level nftables table allows it exactly one flow,
  WireGuard to the VPS. It cannot reach the hypervisor, the other lab networks, or the internet directly. The
  VPS drops anything the tunnel sends to the VPS itself.
- **Sensors:** Suricata, p0f and fatt capture on the tunnel interface. Logs flow through Logstash into Elasticsearch
  and Kibana, which are reachable only through an SSH tunnel.
- **Publishing:** [`deploy/hpot-stats-export.py`](deploy/hpot-stats-export.py) aggregates the last 30 days into
  `stats.json`. The output is counts only: no source IPs, and IPs, URLs and host names in attacker input are redacted.
  [`deploy/hpot-publish.py`](deploy/hpot-publish.py) on the VPS commits it here with a fine-grained token scoped to
  this repo. No credentials live on the honeypot.

## Files

| Path | What it is |
|---|---|
| `index.html`, `assets/` | the static page (vanilla JS and SVG, no dependencies) |
| `data/stats.json` | the hourly data feed |
| `deploy/install-vm.sh` | installs the exporter and its WireGuard-only HTTP endpoint in the T-Pot VM |
| `deploy/install-vps.sh` | installs the hourly publisher on the VPS |
| `.github/workflows/weekly-notes.yml`, `.github/scripts/weekly_notes.py` | every Monday, turns the exporter's this-week vs last-week block into template-written analyst notes in `data/weekly.json` |
