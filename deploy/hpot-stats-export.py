#!/usr/bin/env python3
"""Summarise T-Pot's Elasticsearch into one public-safe stats.json.

Runs inside the T-Pot VM (hourly, systemd timer). Reads Elasticsearch on 127.0.0.1:64298 (no auth on loopback)
and writes /var/lib/hpot-stats/stats.json, which hpot-stats-http serves on the WireGuard address only.

Public-safe by construction: only counts and aggregates leave. No source IPs; IPs, URLs and host names inside
attacker-typed strings (commands, usernames, passwords) are replaced with <ip> / <url>.
"""
import json, os, re, sys, tempfile, urllib.request
from datetime import datetime, timedelta, timezone

ES = os.environ.get("HPOT_ES", "http://127.0.0.1:64298")
INDEX = "logstash-*"
OUT = os.environ.get("HPOT_STATS_OUT", "/var/lib/hpot-stats/stats.json")
NOT_ATTACKS = ["Suricata", "P0f", "Fatt", "NGINX"]   # sensors and T-Pot's own web UI, not honeypot hits
WINDOW = "now-30d/h"
SENSOR_NOISE = ["SURICATA AF-PACKET truncated packet", "SURICATA IPv4 truncated packet"]
# Suricata's HOME_NET in T-Pot. Alerts whose source is in here are the honeypot's own replies (RDP/VNC server
# responses and the like), not something an attacker sent, so they stay out of the public alert figures.
PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
# Informational rule families: they tag ordinary protocol use (e.g. a plain RDP login request cites CVE-2001-0540),
# so a CVE on one of these is not an exploit attempt. The CVE chart skips them.
INFO_PREFIXES = ["ET INFO", "GPL INFO", "ET POLICY", "GPL POLICY", "ET REMOTE_ACCESS", "ET DELETED", "GPL DELETED",
                 # scans, reputation lists and decoder events cite CVEs without being exploit attempts either
                 "ET SCAN", "GPL SCAN", "ET DROP", "ET CINS", "ET COMPROMISED", "ET TOR", "ET DSHIELD", "SURICATA",
                 "GPL MISC", "GPL ICMP", "ET HUNTING"]
PUBLIC_IP = "193.239.237.167"    # the VPS front door; traffic from it is the honeypot setup, not an attacker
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


def since(gte, lte=None):
    # every query stops at the same instant, so totals agree (24h never exceeds 30d) while logs keep arriving
    return {"range": {"@timestamp": {"gte": gte, "lte": lte or NOW.isoformat()}}}


TYPE = None


def attacks(gte, *extra, lte=None):
    return {"bool": {"filter": [since(gte, lte), *extra], "must_not": [{"terms": {TYPE: NOT_ATTACKS}}]}}


def of_type(t, gte, *extra, lte=None):
    return {"bool": {"filter": [since(gte, lte), {"term": {TYPE: t}}, *extra]}}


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


def from_home_net():
    """Query matching alerts sent BY the honeypot (source address in HOME_NET), or None without a src_ip field."""
    f = field("src_ip")
    if not f:
        return None
    if set(_caps.get(f, {})) == {"ip"}:     # ip-typed field: CIDR terms work directly
        return {"terms": {f: PRIVATE_NETS + [PUBLIC_IP + "/32"]}}
    return {"bool": {"minimum_should_match": 1, "should": [     # keyword-typed fallback
        {"prefix": {f: "10."}}, {"prefix": {f: "192.168."}}, {"term": {f: PUBLIC_IP}},
        {"regexp": {f: "172\\.(1[6-9]|2[0-9]|3[01])\\..*"}}]}}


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
    alert = [{"term": {field("event_type") or "event_type": "alert"}}]
    sig = field("alert.signature")
    if sig:    # capture artifacts (GRO super-packets on wg0), not attacks: keep them out of every alert figure
        alert.append({"bool": {"must_not": {"terms": {sig: SENSOR_NOISE}}}})
    own = from_home_net()
    if own:
        try:    # probe once: a mapping surprise must not take every alert figure down with it
            count(of_type("Suricata", "now-1h", own))
        except Exception as e:
            errors.append(f"home_net filter disabled: {type(e).__name__}: {e}"[:200])
            own = None
    replies = alert + [own] if own else None            # the honeypot answering attackers
    if own:                                              # keep only traffic arriving at the honeypot
        alert = alert + [{"bool": {"must_not": own}}]
    stats = {"generated": NOW.isoformat(), "window_days": 30}
    totals = {}
    section("attacks_30d", lambda: count(attacks(WINDOW)), totals)
    section("attacks_24h", lambda: count(attacks("now-24h")), totals)
    section("unique_ips_30d", lambda: cardinality(attacks(WINDOW), "src_ip"), totals)
    section("countries_30d", lambda: cardinality(attacks(WINDOW), "geoip.country_name"), totals)
    section("suricata_alerts_30d", lambda: count(of_type("Suricata", WINDOW, *alert)), totals)
    section("suricata_alerts_24h", lambda: count(of_type("Suricata", "now-24h", *alert)), totals)
    if replies:
        section("suricata_replies_30d", lambda: count(of_type("Suricata", WINDOW, *replies)), totals)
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

    def cves(q=q):
        qx = q
        if sig:     # exploit-type rules only: informational rules cite CVEs for ordinary protocol use
            qx = {"bool": {"filter": [q], "must_not": [{"prefix": {sig: p}} for p in INFO_PREFIXES]}}
        for name in ("alert.cve_id", "alert.metadata.cve"):
            if field(name):
                # CAN- is the pre-2002 candidate name of the same CVE id
                return terms(qx, name, clean=lambda k: re.sub(r"^CAN-", "CVE-", k.strip().upper()))
        tally = {}     # fall back to CVE ids written in the signature names
        for sig_name, n in terms(qx, "alert.signature", 500):
            for c in set(re.findall(r"CVE[-_ ]?\d{4}[-_ ]\d{4,7}", sig_name, re.I)):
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

    # this week vs the week before, for the weekly analyst notes (.github/scripts/weekly_notes.py)
    def week(start, end):
        a, b = start.isoformat(), end.isoformat()
        att, ql = attacks(a, lte=b), of_type("Suricata", a, *alert, lte=b)
        cw = of_type("Cowrie", a, lte=b)
        w = {"from": a, "to": b}
        section("attacks", lambda: count(att), w)
        section("unique_ips", lambda: cardinality(att, "src_ip"), w)
        section("countries_n", lambda: cardinality(att, "geoip.country_name"), w)
        section("alerts", lambda: count(ql), w)
        if field("eventid"):
            section("logins", lambda: count(of_type("Cowrie", a, logins, lte=b)), w)
        section("honeypots", lambda: terms(att, "type", 25, clean=lambda k: k if k[:1].isupper() else ""), w)
        section("ports", lambda: terms(att, "dest_port"), w)
        section("countries", lambda: terms(att, "geoip.country_name"), w)
        section("networks", lambda: terms(att, "geoip.as_org"), w)
        section("signatures", lambda: terms(ql, "alert.signature"), w)
        section("cves", lambda: cves(ql), w)
        section("usernames", lambda: terms(cw, "username", clean=cred), w)
        section("passwords", lambda: terms(cw, "password", clean=cred), w)
        section("commands", lambda: terms(cw, "input", clean=scrub), w)
        return w
    wk = NOW - timedelta(days=7)
    stats["weekly"] = {"this": week(wk, NOW), "prev": week(NOW - timedelta(days=14), wk)}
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
