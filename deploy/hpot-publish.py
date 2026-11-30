#!/usr/bin/env python3
"""Runs on the VPS (hourly): fetch stats.json from the T-Pot VM over WireGuard, commit it to GitHub.

The GitHub token never touches the honeypot. systemd hands it in through LoadCredential, so the file on disk
(/etc/hpot-publish/token) stays root-only. The token needs only "Contents: read and write" on rysti0402/honeypot.
"""
import base64, json, os, sys, urllib.error, urllib.request

SRC = os.environ.get("HPOT_SRC", "http://10.99.0.2:64299/stats.json")
REPO = os.environ.get("HPOT_REPO", "rysti0402/honeypot")
BRANCH = os.environ.get("HPOT_BRANCH", "main")
DEST = "data/stats.json"
API = f"https://api.github.com/repos/{REPO}/contents/{DEST}"


def token():
    d = os.environ.get("CREDENTIALS_DIRECTORY")
    path = os.path.join(d, "token") if d else "/etc/hpot-publish/token"
    return open(path).read().strip()


def gh(method, url, body=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body else None, headers={
        "Authorization": f"Bearer {token()}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "hpot-publish"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404 and method == "GET":
            return None
        sys.exit(f"GitHub {method} failed: HTTP {e.code} {e.read()[:300].decode(errors='replace')}")


raw = urllib.request.urlopen(SRC, timeout=30).read()
stats = json.loads(raw)                                   # refuse to publish anything that is not valid JSON
if "generated" not in stats or "totals" not in stats:
    sys.exit("stats.json from the VM is missing 'generated'/'totals'; not publishing")
body = json.dumps(stats, indent=1).encode()

cur = gh("GET", f"{API}?ref={BRANCH}")
if cur and base64.b64decode(cur.get("content", "")) == body:
    print("unchanged, nothing to commit")
    sys.exit()
put = {"message": f"stats: {stats['generated']}", "branch": BRANCH, "content": base64.b64encode(body).decode()}
if cur:
    put["sha"] = cur["sha"]
r = gh("PUT", API, put)
t = stats["totals"]
print(f"published {stats['generated']} ({t.get('attacks_30d')} attacks/30d) -> {r['commit']['sha'][:7]}")
