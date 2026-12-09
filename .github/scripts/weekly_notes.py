#!/usr/bin/env python3
"""Weekly analyst notes: compare this week with the week before and write data/weekly.json.

Runs in GitHub Actions every Monday (.github/workflows/weekly-notes.yml). Reads the "weekly" block that the VM's
exporter adds to data/stats.json. Every note is built from fixed templates and lookup tables, so nothing here
invents a claim the numbers do not support. Attacker strings go in as {"code": ...} segments; the page renders
them with textContent only.

    python3 .github/scripts/weekly_notes.py [stats.json] [weekly.json]
"""
import json, re, sys
from datetime import datetime, timedelta

SRC = sys.argv[1] if len(sys.argv) > 1 else "data/stats.json"
OUT = sys.argv[2] if len(sys.argv) > 2 else "data/weekly.json"
KEEP_WEEKS = 12

PORTS = {   # port: (service, why attackers want it)
    21: ("FTP", "credential guessing"), 22: ("SSH", "credential guessing"), 23: ("Telnet", "IoT botnet recruiting"),
    25: ("SMTP", "open-relay and credential probing"), 53: ("DNS", "resolver abuse"), 80: ("HTTP", "web exploits"),
    81: ("HTTP alt", "IoT camera and router exploits"), 102: ("Siemens S7", "ICS reconnaissance"),
    123: ("NTP", "amplification probing"), 135: ("MS-RPC", "Windows service probing"),
    161: ("SNMP", "device enumeration"), 443: ("HTTPS", "web exploits"), 445: ("SMB", "Windows file-sharing exploits"),
    502: ("Modbus", "ICS reconnaissance"), 1080: ("SOCKS", "open-proxy hunting"), 1433: ("MSSQL", "database logins"),
    1521: ("Oracle DB", "database logins"), 1883: ("MQTT", "IoT broker access"), 1900: ("SSDP", "amplification probing"),
    2323: ("Telnet alt", "IoT botnet recruiting"), 2375: ("Docker API", "container hijacking for cryptomining"),
    3000: ("web dev / Grafana", "web exploits"), 3128: ("HTTP proxy", "open-proxy hunting"),
    3306: ("MySQL", "database logins"), 3389: ("RDP", "remote desktop credential guessing"),
    5038: ("Asterisk AMI", "phone-system takeover"), 5060: ("SIP", "VoIP toll fraud"),
    5432: ("PostgreSQL", "database logins"), 5555: ("Android ADB", "Android device takeover"),
    5900: ("VNC", "remote desktop access"), 6379: ("Redis", "unauthenticated database abuse"),
    7547: ("TR-069", "router management exploits"), 8080: ("HTTP alt", "web and proxy exploits"),
    8291: ("MikroTik Winbox", "router takeover"), 8443: ("HTTPS alt", "web exploits"),
    8888: ("HTTP alt", "web exploits"), 9100: ("printer", "printer abuse"),
    9200: ("Elasticsearch", "data theft"), 10250: ("Kubelet", "container hijacking"),
    11211: ("memcached", "amplification probing"), 27017: ("MongoDB", "data theft and ransom"),
    37215: ("Huawei router UPnP", "Mirai-family exploits"), 52869: ("Realtek UPnP", "Mirai-family exploits"),
}
LOGIN_SERVICES = {21, 22, 23, 1433, 1521, 2323, 3306, 3389, 5432, 5900}

COMMAND_PATTERNS = [  # regex on a command -> (what it does, ATT&CK)
    (r"authorized_keys|chattr\s+-ia|lockr", "plants or protects an SSH key", "T1098.004 SSH Authorized Keys"),
    (r"busybox", "checks for a BusyBox shell, the Mirai-family fingerprint", "T1082 System Information Discovery"),
    (r"\b(wget|curl|tftp|ftpget)\b", "downloads a payload", "T1105 Ingress Tool Transfer"),
    (r"crontab|/etc/cron|systemctl\s+enable|rc\.local", "sets up persistence", "T1053.003 Cron"),
    (r"xmrig|minerd|stratum|c3pool|nicehash|\bmine", "starts a cryptominer", "T1496 Resource Hijacking"),
    (r"uname|/proc/cpuinfo|nproc|lscpu|free\s+-m|\bdf\b", "profiles the machine", "T1082 System Information Discovery"),
    (r"passwd|chpasswd|useradd|usermod", "changes accounts", "T1098 Account Manipulation"),
    (r"rm\s+-rf|history\s+-c|unset\s+HISTFILE|>\s*/var/log", "covers its tracks", "T1070 Indicator Removal"),
    (r"chmod\s+\+?[0-7]*x|chmod\s+777", "makes a dropped file executable", "T1222.002 File Permissions Modification"),
    (r"iptables|ufw|pkill|killall", "tampers with the host or rival malware", "T1562 Impair Defenses"),
]


def pct(a, b):
    return None if not b else round(100 * (a - b) / b)


def change(a, b):
    p = pct(a, b)
    if p is None:
        return ""
    if abs(p) < 5:
        return f", about the same as the week before ({b:,})"
    return f", {'up' if p > 0 else 'down'} {abs(p)}% from {b:,} the week before"


def keys(rows):
    return [r[0] for r in rows or []]


def newcomers(this, prev, n=3):
    """Entries in this week's top list that were not in last week's."""
    old = set(map(str, keys(prev)))
    return [r for r in this or [] if str(r[0]) not in old][:n]


def risers(this, prev, n=2, min_share=0.02):
    """Entries in both weeks' lists whose count grew the most (relative), ignoring tiny ones."""
    total = sum(v for _, v in this or []) or 1
    before = {str(k): v for k, v in prev or []}
    out = [(k, v, before[str(k)]) for k, v in this or []
           if str(k) in before and v / total >= min_share and before[str(k)] and v >= 2 * before[str(k)]]
    return sorted(out, key=lambda r: -r[1] / r[2])[:n]


def port_name(p):
    try:
        svc = PORTS.get(int(p))
    except (TypeError, ValueError):
        svc = None
    return f"{p} ({svc[0]})" if svc else str(p)


def code(s):
    return {"code": str(s)}


def note(title, body, tags):
    return {"title": title, "body": body, "tags": tags}


def volume(t, p, first):
    a, b = t.get("attacks") or 0, p.get("attacks") or 0
    body = [f"The honeypot logged {a:,} attacks this week" + ("" if first else change(a, b)) + "."]
    ips, pips = t.get("unique_ips"), p.get("unique_ips")
    if ips:
        body.append(f" They came from {ips:,} distinct addresses in {t.get('countries_n') or '?'} countries"
                    + ("" if first or not pips else change(ips, pips)) + ".")
        if a and ips:
            body.append(f" That is about {a / ips:,.0f} hits per address.")
    lg, plg = t.get("logins"), p.get("logins")
    if lg:
        body.append(f" SSH and Telnet saw {lg:,} login attempts" + ("" if first or not plg else change(lg, plg)) + ".")
    return note("Volume", body, ["T1595 Active Scanning", "T1110 Brute Force"])


def ports(t, p, first):
    top = t.get("ports") or []
    if not top:
        return None
    total = sum(v for _, v in top) or 1
    lead, n = top[0]
    svc = PORTS.get(int(lead)) if str(lead).isdigit() else None
    body = [f"Port {port_name(lead)} was the most targeted, with {100 * n / total:.0f}% of the top-10 port traffic"
            + (f", mostly {svc[1]}" if svc else "") + "."]
    tags = {"T1595 Active Scanning"}
    if not first:
        new = newcomers(top, p.get("ports"))
        if new:
            body.append(" New in the top 10: " + ", ".join(f"{port_name(k)} with {v:,} hits" for k, v in new) + ".")
        up = risers(top, p.get("ports"))
        if up:
            body.append(" Growing fastest: " + "; ".join(
                f"{port_name(k)}, {v / b:.1f}× last week" for k, v, b in up) + ".")
    for k, _ in top[:5]:
        k = int(k) if str(k).isdigit() else None
        tags.add("T1110 Brute Force" if k in LOGIN_SERVICES else "T1190 Exploit Public-Facing Application")
    return note("Targeted services", body, sorted(tags))


def suricata(t, p, first):
    sigs, cves = t.get("signatures") or [], t.get("cves") or []
    if not sigs and not cves:
        return None
    body, tags = [], ["T1190 Exploit Public-Facing Application"]
    a, b = t.get("alerts") or 0, p.get("alerts") or 0
    body.append(f"Suricata raised {a:,} inbound alerts" + ("" if first else change(a, b)) + ".")
    if sigs:
        body += [" The top rule was ", code(sigs[0][0]), f" ({sigs[0][1]:,})."]
    if not first:
        new = [r for r in newcomers(sigs, p.get("signatures"), 3) if r[0] != sigs[0][0]][:2]
        if new:
            body.append(" New in the top 10: ")
            for i, (k, v) in enumerate(new):
                body += [" and " if i else "", code(k), f" ({v:,})"]
            body.append(".")
        newc = newcomers(cves, p.get("cves"))
        if newc:
            body.append(" CVEs seen in exploit alerts for the first time in the top list: ")
            for i, (k, v) in enumerate(newc):
                body += [", " if i else "", code(k), f" ({v:,})"]
            body.append(".")
    elif cves:
        body.append(" Most-cited CVE in exploit alerts: ")
        body += [code(cves[0][0]), f" ({cves[0][1]:,})."]
    return note("IDS alerts", body, tags)


def cowrie(t, p, first):
    cmds = t.get("commands") or []
    if not cmds:
        return None
    body, tags = [], set()
    seen = set()
    for cmd, n in cmds:
        for rx, what, tag in COMMAND_PATTERNS:
            if what not in seen and re.search(rx, str(cmd), re.I):
                seen.add(what)
                tags.add(tag)
                body += [" " if body else "", code(cmd), f" ({n:,}×) {what}."]
                break
        if len(seen) >= 3:
            break
    if not body:
        body += ["The most common command after login was ", code(cmds[0][0]), f" ({cmds[0][1]:,}×)."]
    if not first:
        new = newcomers(cmds, p.get("commands"), 2)
        if new:
            body.append(" New in the top 10 this week: ")
            for i, (k, v) in enumerate(new):
                body += [" and " if i else "", code(k), f" ({v:,}×)"]
            body.append(".")
        creds = newcomers(t.get("passwords"), p.get("passwords"), 3)
        if creds:
            body.append(" New passwords in the top 10: ")
            for i, (k, v) in enumerate(creds):
                body += [", " if i else "", code(k)]
            body.append(".")
            tags.add("T1110.001 Password Guessing")
    return note("What bots ran after logging in", body, sorted(tags) or ["T1059.004 Unix Shell"])


def origins(t, p, first):
    nets, ctry = t.get("networks") or [], t.get("countries") or []
    if not nets and not ctry:
        return None
    body = []
    if ctry:
        body.append(f"{ctry[0][0]} was the top source country ({ctry[0][1]:,} hits)")
        prev_top = keys(p.get("countries"))[:1]
        if not first and prev_top and prev_top[0] != ctry[0][0]:
            body.append(f", taking over from {prev_top[0]}")
        body.append(".")
    if nets:
        body.append(f" The busiest network was {nets[0][0]} ({nets[0][1]:,}).")
    if not first:
        new = newcomers(nets, p.get("networks"))
        if new:
            body.append(" New among the top networks: " + ", ".join(f"{k} ({v:,})" for k, v in new) + ".")
    return note("Where it came from", body, ["Detection takeaway: rank on behaviour, not geography"])


def main():
    stats = json.load(open(SRC, encoding="utf-8"))
    wk = stats.get("weekly")
    if not wk or not wk.get("this", {}).get("attacks"):
        print("stats.json has no weekly block yet (exporter not updated on the VM?); leaving notes unchanged")
        return
    t, p = wk["this"], wk.get("prev") or {}
    since = stats.get("since")
    # the previous week only counts as a baseline if the honeypot was collecting for most of it
    first = not p.get("attacks") or (since and since[:19] > (
        datetime.fromisoformat(t["from"][:19]) - timedelta(days=5)).isoformat())
    notes = [n for n in (volume(t, p, first), ports(t, p, first), suricata(t, p, first),
                         cowrie(t, p, first), origins(t, p, first)) if n]
    entry = {"generated": stats["generated"], "from": t["from"], "to": t["to"], "first_week": bool(first),
             "notes": notes}
    try:
        doc = json.load(open(OUT, encoding="utf-8"))
    except (OSError, ValueError):
        doc = {"weeks": []}
    weeks = [w for w in doc.get("weeks", []) if w.get("to", "")[:10] != entry["to"][:10]]
    doc = {"weeks": ([entry] + weeks)[:KEEP_WEEKS]}
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"wrote {OUT}: week {t['from'][:10]}..{t['to'][:10]}, {len(notes)} notes, first_week={bool(first)}")


if __name__ == "__main__":
    main()
