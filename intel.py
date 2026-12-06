"""Optional threat-intelligence lookups. Only SHA-256 hashes and public IP addresses are ever sent; files never are.

  - local known-bad hash list (offline, free): one SHA-256 per line
  - VirusTotal (file hashes)        key: HOSTGUARD_VT_KEY
  - AbuseIPDB (remote IP addresses) key: HOSTGUARD_ABUSEIPDB_KEY
Results are cached in a local SQLite database so free-tier limits last longer.
"""
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from checks import finding

TTL = 7 * 86400  # how long a cached answer is trusted
LIMIT = 20       # fresh (uncached) lookups per service per run: free tiers are small
ORDER = {"high": 0, "medium": 1, "low": 2}
HASH = re.compile(r"\b[0-9a-fA-F]{64}\b")


def load_hashlist(path):
    """Read SHA-256 hashes from a text file (one per line, '#' comments, extra text after the hash is fine)."""
    out = set()
    try:
        for line in Path(path).read_text(errors="replace").splitlines():
            m = HASH.search(line.split("#", 1)[0])
            if m:
                out.add(m.group().lower())
    except OSError:
        pass
    return out


class Cache:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS intel(kind TEXT, key TEXT, result TEXT, ts REAL, PRIMARY KEY(kind, key))")

    def get(self, kind, key):
        row = self.db.execute("SELECT result, ts FROM intel WHERE kind=? AND key=?", (kind, key)).fetchone()
        return json.loads(row[0]) if row and time.time() - row[1] < TTL else None

    def put(self, kind, key, result):
        self.db.execute("INSERT OR REPLACE INTO intel VALUES (?,?,?,?)", (kind, key, json.dumps(result), time.time()))
        self.db.commit()


def _get(url, headers):
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None
    except (OSError, ValueError):
        return 0, None


def vt_lookup(sha, key, cache):
    """Returns (result, was_cached). result is None when VirusTotal could not answer (limit hit or error)."""
    hit = cache.get("vt", sha)
    if hit is not None:
        return hit, True
    time.sleep(float(os.environ.get("HOSTGUARD_VT_DELAY", 15)))  # free tier allows about 4 lookups a minute
    base = os.environ.get("HOSTGUARD_VT_URL", "https://www.virustotal.com/api/v3/files/")
    status, data = _get(base + sha, {"x-apikey": key})
    try:
        if status == 200:
            s = data["data"]["attributes"]["last_analysis_stats"]
            res = dict(known=True, malicious=s.get("malicious", 0), suspicious=s.get("suspicious", 0), total=sum(s.values()))
        elif status == 404:
            res = dict(known=False, malicious=0, suspicious=0, total=0)
        else:
            return None, False
    except (KeyError, TypeError):
        return None, False
    cache.put("vt", sha, res)
    return res, False


def abuse_lookup(ip, key, cache):
    hit = cache.get("abuse", ip)
    if hit is not None:
        return hit, True
    base = os.environ.get("HOSTGUARD_ABUSEIPDB_URL", "https://api.abuseipdb.com/api/v2/check")
    status, data = _get(base + "?" + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}),
                        {"Key": key, "Accept": "application/json"})
    try:
        if status != 200:
            return None, False
        d = data["data"]
        res = dict(score=d.get("abuseConfidenceScore", 0), reports=d.get("totalReports", 0), country=d.get("countryCode", ""))
    except (KeyError, TypeError):
        return None, False
    cache.put("abuse", ip, res)
    return res, False


def _mark(f, level, text):
    """Attach threat-intel evidence. The AI can never clear evidence (see hostguard.judge)."""
    f["detail"] = (f["detail"] + " | " if f["detail"] else "") + text
    if f.get("evidence") != "malicious":
        f["evidence"] = level
    f["severity"] = "high"


def enrich(findings, notes, conns, hashlist=None, vt_key=None, abuse_key=None, cache_path=None):
    """Check finding hashes and remote IPs against the local list, VirusTotal and AbuseIPDB.
    Marks findings in place and returns new findings (bad remote IPs)."""
    hashlist = hashlist or set()
    if not (hashlist or vt_key or abuse_key):
        notes.append("Threat-intel lookups are off. Add a known-bad hash list, HOSTGUARD_VT_KEY (VirusTotal) or "
                     "HOSTGUARD_ABUSEIPDB_KEY to check files and connections against online databases.")
        return []
    cache = Cache(cache_path) if (vt_key or abuse_key) else None
    new, vt_fresh, vt_checked, vt_stop = [], 0, 0, False

    for f in sorted((f for f in findings if f.get("hashes")), key=lambda f: ORDER[f["severity"]]):
        hits = [h for h in f["hashes"] if h in hashlist]
        if hits:
            _mark(f, "malicious", f"{len(hits)} file(s) match your known-bad hash list")
        flagged = weak = unseen = checked = 0
        for h in f["hashes"]:
            if not vt_key or vt_stop or h in hashlist:
                continue
            if vt_fresh >= LIMIT and cache.get("vt", h) is None:
                continue
            res, cached = vt_lookup(h, vt_key, cache)
            if res is None:
                vt_stop = True
                notes.append("VirusTotal stopped answering (rate limit or error); remaining hashes were not checked.")
                break
            vt_fresh += not cached
            checked += 1
            flagged += res["malicious"] >= 3
            weak += res["malicious"] < 3 and res["malicious"] + res["suspicious"] > 0
            unseen += not res["known"]
        vt_checked += checked
        if checked:
            text = f"VirusTotal: {checked} checked, {flagged} flagged, {unseen} never seen before"
            if flagged:
                _mark(f, "malicious", text)
            elif weak:
                _mark(f, "suspicious", text + " (a few engines object)")
            else:
                f["detail"] = (f["detail"] + " | " if f["detail"] else "") + text

    ips_checked = ips_flagged = 0
    if abuse_key:
        seen = {}
        for ip, port, pid, name in conns:
            seen.setdefault(ip, (port, pid, name))
        fresh = 0
        for ip, (port, pid, name) in seen.items():
            if fresh >= LIMIT and cache.get("abuse", ip) is None:
                continue
            res, cached = abuse_lookup(ip, abuse_key, cache)
            if res is None:
                notes.append("AbuseIPDB stopped answering (rate limit or error); remaining IPs were not checked.")
                break
            fresh += not cached
            ips_checked += 1
            if res["score"] >= 50:
                ips_flagged += 1
                f = finding(f"badip:{ip}", "network", "high",
                            f"{name} is connected to {ip}, which is reported as malicious",
                            f"Port {port}, abuse confidence {res['score']}%, {res['reports']} report(s), country {res['country'] or '?'}",
                            "AbuseIPDB users reported this address for attacks or malware, so a connection to it is a red flag.",
                            [pid] if pid else [])
                f["evidence"] = "malicious" if res["score"] >= 75 else "suspicious"
                new.append(f)
        if len(seen) > ips_checked:
            notes.append(f"{len(seen) - ips_checked} remote IP(s) were not checked (free-tier limit).")

    parts = []
    if hashlist:
        parts.append(f"{len(hashlist)} hashes in your local known-bad list")
    if vt_key:
        parts.append(f"VirusTotal: {vt_checked} file hash(es)")
    if abuse_key:
        parts.append(f"AbuseIPDB: {ips_checked} IP(s), {ips_flagged} reported")
    notes.append("Threat-intel checked - " + "; ".join(parts) + ".")
    return new
