#!/usr/bin/env python3
"""Summarise T-Pot's Elasticsearch into one public-safe stats.json.

Runs inside the T-Pot VM (hourly, systemd timer). Reads Elasticsearch on 127.0.0.1:64298 (no auth on loopback)
and writes /var/lib/hpot-stats/stats.json, which hpot-stats-http serves on the WireGuard address only.

Public-safe by construction: only counts and aggregates leave. No source IPs; IPs, URLs and host names inside
attacker-typed strings (commands, usernames, passwords) are replaced with <ip> / <url>.
"""
import json, os, re, sys, tempfile, urllib.request
from datetime import datetime, timezone

ES = os.environ.get("HPOT_ES", "http://127.0.0.1:64298")
INDEX = "logstash-*"
OUT = os.environ.get("HPOT_STATS_OUT", "/var/lib/hpot-stats/stats.json")
NOT_ATTACKS = ["Suricata", "P0f", "Fatt", "NGINX"]   # sensors and T-Pot's own web UI, not honeypot hits
WINDOW = "now-30d/h"
SENSOR_NOISE = ["SURICATA AF-PACKET truncated packet", "SURICATA IPv4 truncated packet"]
# traffic FROM these is the honeypot answering (RDP/VNC banners, ICMP unreachable) or admin traffic through the
# VPS (Grafana, stats fetch), never an attack: honeypot tunnel IP, VPS tunnel IP, public IP
OWN_IPS = ["10.99.0.2", "10.99.0.1", "193.239.237.167"]
# rules that merely reference a CVE while flagging ordinary traffic (connection requests, banners, scans,
# reputation lists); CVE figures count only the remaining, exploit-type rules
NON_EXPLOIT_PREFIXES = ["ET INFO", "GPL INFO", "ET POLICY", "GPL POLICY", "ET SCAN", "GPL SCAN", "ET DROP",
                        "ET CINS", "ET COMPROMISED", "ET TOR", "ET DSHIELD", "SURICATA", "GPL MISC", "GPL ICMP",
                        "ET HUNTING"]
TOP = 10
errors = []


def es(path, body=None):
    req = urllib.request.Request(ES + path, method="POST" if body is not None else "GET",
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.load(r)


_caps = None


def field(name):
    """The aggregatable variant of a field (name.keyword or name), or None if T-Pot never logged it."""
    global _caps
    if _caps is None:
        _caps = es(f"/{INDEX}/_field_caps?fields=*&ignore_unavailable=true").get("fields", {})
    for f in (name + ".keyword", name):
        if any(t.get("aggregatable") for t in _caps.get(f, {}).values()):
            return f
    return None


def search(query, aggs=None):
    body = {"size": 0, "track_total_hits": True, "query": query}
    if aggs:
        body["aggs"] = aggs
    return es(f"/{INDEX}/_search?ignore_unavailable=true", body)


NOW = datetime.now(timezone.utc).replace(microsecond=0)


def since(gte):
    # every query stops at the same instant, so totals agree (24h never exceeds 30d) while logs keep arriving
    return {"range": {"@timestamp": {"gte": gte, "lte": NOW.isoformat()}}}


TYPE = SRC = None


def not_own():
    return [{"terms": {SRC: OWN_IPS}}] if SRC else []


def attacks(gte, *extra):
    return {"bool": {"filter": [since(gte), *extra], "must_not": [{"terms": {TYPE: NOT_ATTACKS}}, *not_own()]}}


def of_type(t, gte, *extra):
    return {"bool": {"filter": [since(gte), {"term": {TYPE: t}}, *extra]}}


IP4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
IP6 = re.compile(r"\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b", re.I)
URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s;|&'\"]+", re.I)
HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,24}(?::\d+)?(?=[/\s'\";|&)]|$)", re.I)
KEEP_HOSTS = re.compile(r"^(?:[\w-]+\.(?:sh|py|pl|txt|log|conf|bin|tar|gz|tgz|zip|elf|so|x86|arm\d*|mips|mpsl|ppc|"
                        r"m68k|sh4|spc|i686|x86_64))$", re.I)    # file names like bins.sh are not hosts


def scrub(s, limit=90):
    s = URL.sub("<url>", str(s))
    s = IP6.sub("<ip>", IP4.sub("<ip>", s))
    s = HOST.sub(lambda m: m.group(0) if KEEP_HOSTS.match(m.group(0)) else "<url>", s)
    s = " ".join(s.split())
    return s if len(s) <= limit else s[:limit - 1] + "…"


def terms(query, name, size=TOP, clean=None):
    f = field(name)
    if not f:
        return []
    r = search(query, {"t": {"terms": {"field": f, "size": size * 3 if clean else size}}})
    merged = {}
    for b in r["aggregations"]["t"]["buckets"]:
        k = clean(b["key"]) if clean else b["key"]
        if k == "" or k is None:
            continue
        merged[k] = merged.get(k, 0) + b["doc_count"]
    return sorted(([k, v] for k, v in merged.items()), key=lambda kv: -kv[1])[:size]


def count(query):
    return search(query)["hits"]["total"]["value"]


def cardinality(query, name):
    f = field(name)
    if not f:
        return None
    return search(query, {"c": {"cardinality": {"field": f}}})["aggregations"]["c"]["value"]


def section(key, fn, out):
    try:
        out[key] = fn()
    except Exception as e:     # one missing field must not sink the whole export
        errors.append(f"{key}: {type(e).__name__}: {e}"[:200])


def main():
    global TYPE
    TYPE = field("type")
    if not TYPE:
        sys.exit("no 'type' field in logstash-* yet; is T-Pot logging?")
    global SRC
    SRC = field("src_ip")
    alert = [{"term": {field("event_type") or "event_type": "alert"}}]
    sig = field("alert.signature")
    if sig:    # capture artifacts (GRO super-packets on wg0), not attacks: keep them out of every alert figure
        alert.append({"bool": {"must_not": {"terms": {sig: SENSOR_NOISE}}}})
    if SRC:    # only alerts on traffic sent BY attackers, not the honeypot's replies or admin traffic
        alert.append({"bool": {"must_not": not_own()}})
    exploit = [{"bool": {"must_not": [{"prefix": {sig: p}} for p in NON_EXPLOIT_PREFIXES]}}] if sig else []
    stats = {"generated": NOW.isoformat(), "window_days": 30}
    totals = {}
    section("attacks_30d", lambda: count(attacks(WINDOW)), totals)
    section("attacks_24h", lambda: count(attacks("now-24h")), totals)
    section("unique_ips_30d", lambda: cardinality(attacks(WINDOW), "src_ip"), totals)
    section("countries_30d", lambda: cardinality(attacks(WINDOW), "geoip.country_name"), totals)
    section("suricata_alerts_30d", lambda: count(of_type("Suricata", WINDOW, *alert)), totals)
    section("suricata_alerts_24h", lambda: count(of_type("Suricata", "now-24h", *alert)), totals)
    if field("eventid"):
        logins = {"terms": {field("eventid"): ["cowrie.login.failed", "cowrie.login.success"]}}
        section("logins_30d", lambda: count(of_type("Cowrie", WINDOW, logins)), totals)
    stats["totals"] = totals

    def first_seen():
        r = search(attacks("now-3650d"), {"m": {"min": {"field": "@timestamp"}}})
        return r["aggregations"]["m"].get("value_as_string")
    section("since", first_seen, stats)

    def hourly():
        r = search(attacks("now-7d/h"), {"h": {"date_histogram": {
            "field": "@timestamp", "fixed_interval": "1h", "min_doc_count": 0,
            "extended_bounds": {"min": "now-7d/h", "max": "now/h"}}}})
        return [[b["key"], b["doc_count"]] for b in r["aggregations"]["h"]["buckets"]]
    section("hourly_7d", hourly, stats)

    # honeypot names are capitalised; odd lowercase values (e.g. "ssh-rsa") are parsing artifacts
    section("honeypots", lambda: terms(attacks(WINDOW), "type", 25,
                                       clean=lambda k: k if k[:1].isupper() else ""), stats)
    section("countries", lambda: terms(attacks(WINDOW), "geoip.country_name"), stats)
    section("networks", lambda: terms(attacks(WINDOW), "geoip.as_org"), stats)
    section("ports", lambda: terms(attacks(WINDOW), "dest_port"), stats)

    sur = {}
    q = of_type("Suricata", WINDOW, *alert)
    section("signatures", lambda: terms(q, "alert.signature"), sur)
    section("categories", lambda: terms(q, "alert.category"), sur)
    section("severity", lambda: sorted(terms(q, "alert.severity", 5), key=lambda kv: kv[0]), sur)

    qx = of_type("Suricata", WINDOW, *alert, *exploit)   # exploit-type rules only

    def cves():
        for name in ("alert.cve_id", "alert.metadata.cve"):
            if field(name):
                # CAN- is the pre-2002 candidate name of the same CVE id
                return terms(qx, name, clean=lambda k: re.sub(r"^CAN-", "CVE-", k.strip().upper()))
        tally = {}     # fall back to CVE ids written in the signature names
        for sig, n in terms(qx, "alert.signature", 500):
            for c in set(re.findall(r"CVE[-_ ]?\d{4}[-_ ]\d{4,7}", sig, re.I)):
                c = re.sub(r"[-_ ]", "-", c.upper())
                tally[c] = tally.get(c, 0) + n
        return sorted(([k, v] for k, v in tally.items()), key=lambda kv: -kv[1])[:TOP]
    section("cves", cves, sur)
    stats["suricata"] = sur

    cow = {}
    # web scanners hitting the Telnet port make Cowrie log HTTP request lines and headers as "logins"
    http = re.compile(r"^(?:(?:GET|POST|HEAD|PUT|OPTIONS|CONNECT|DELETE)\s|[A-Za-z][\w-]*:\s|[*$]\d*$|HTTP/)", re.I)   # incl. Redis RESP (*1, $4)
    cred = lambda k: "" if http.match(str(k)) else scrub(k, 40)
    section("usernames", lambda: terms(of_type("Cowrie", WINDOW), "username", clean=cred), cow)
    section("passwords", lambda: terms(of_type("Cowrie", WINDOW), "password", clean=cred), cow)
    section("commands", lambda: terms(of_type("Cowrie", WINDOW), "input", clean=scrub), cow)
    stats["cowrie"] = cow
    stats["errors"] = errors

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(OUT), prefix=".stats-")
    with os.fdopen(fd, "w") as f:
        json.dump(stats, f, separators=(",", ":"))
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)
    t = stats.get("totals", {})
    print(f"wrote {OUT}: {t.get('attacks_30d')} attacks/30d, {t.get('attacks_24h')} /24h, "
          f"{t.get('suricata_alerts_30d')} suricata alerts, {len(stats.get('hourly_7d', []))} hourly points")
    for e in errors:
        print("  warn:", e)


if __name__ == "__main__":
    main()
