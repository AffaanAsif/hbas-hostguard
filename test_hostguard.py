"""End-to-end test (Linux): plant suspicious behavior and files, check detection, AI verdicts, report, memory."""
import builtins
import hashlib
import http.server
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).parent
TMP = Path(tempfile.mkdtemp(prefix="hg_home_"))
os.environ["HOSTGUARD_HOME"] = str(TMP)
os.environ.pop("HOSTGUARD_API_KEY", None)
os.environ["HOSTGUARD_OLLAMA_URL"] = "http://127.0.0.1:1"  # no AI unless a test turns one on

if not (HERE / "fastscan").exists():
    subprocess.run(["g++", "-O2", "-std=c++17", str(HERE / "fastscan.cpp"), "-o", str(HERE / "fastscan")], check=True)

import checks  # noqa: E402
import hostguard  # noqa: E402
import intel  # noqa: E402

EVIL_DIR = Path("/tmp/hg_test")
SCAN = Path.home() / "hg_scan_test"
ROOTS = [str(SCAN), str(EVIL_DIR)]
spawned = []
real_input = builtins.input


def spawn(*cmd):
    p = subprocess.Popen(list(cmd), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    spawned.append(p)
    return p


def keys(fs):
    return {f["key"] for f in fs}


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("10.255.255.255", 1))
    return s.getsockname()[0]


try:
    # ---------- 1) C++ scanner and Python fallback agree, hashes are right ----------
    (SCAN / "Downloads").mkdir(parents=True, exist_ok=True)
    (SCAN / "packed.bin").write_bytes(os.urandom(200000))
    (SCAN / "report.pdf.exe").write_bytes(b"abc")
    (SCAN / "plain.sh").write_text("#!/bin/sh\necho hi\n")
    (SCAN / "Downloads" / "setup.sh").write_text("#!/bin/sh\necho setup\n")
    for n in ("packed.bin", "plain.sh", "Downloads/setup.sh"):
        (SCAN / n).chmod(0o755)
    cpp, py = checks._run_fastscan([str(SCAN)]), checks._py_fastscan([str(SCAN)])
    assert cpp is not None, "C++ scanner did not run"
    sig = lambda rows: {(r["path"], r["reason"], r["sha256"]) for r in rows}
    assert sig(cpp[0]) == sig(py[0]), (sig(cpp[0]), sig(py[0]))
    for r in cpp[0]:
        assert r["sha256"] == hashlib.sha256(Path(r["path"]).read_bytes()).hexdigest()
    assert {Path(r["path"]).name: r["reason"] for r in cpp[0]} == {
        "packed.bin": "high_entropy", "report.pdf.exe": "double_extension", "setup.sh": "risky_folder"}
    print("1) C++ and Python scanners agree; SHA-256 verified")

    # ---------- plant "attacker" behavior ----------
    EVIL_DIR.mkdir(exist_ok=True)
    evil = EVIL_DIR / "evil"
    shutil.copy("/bin/sleep", evil)
    evil_p = spawn(str(evil), "120")
    for _ in range(16):
        spawn("sleep", "120")
    for _ in range(os.cpu_count() or 1):
        spawn(sys.executable, "-c", "while True: pass")
    spawn(sys.executable, "-c",
          "import socket,time\ns=socket.socket();s.setsockopt(1,2,1);s.bind(('0.0.0.0',5900));s.listen()\n"
          "c,_=s.accept();time.sleep(120)")
    time.sleep(1.5)
    client = socket.create_connection((lan_ip(), 5900))
    time.sleep(1)

    # ---------- 2) detection across processes, network and files ----------
    f1, n1 = checks.scan_all(roots=ROOTS)
    ks = keys(f1)
    print("2) found:", sorted(ks))
    for k in (f"path:{evil}", "many:sleep", f"file:{SCAN}/report.pdf.exe", f"file:{SCAN}/packed.bin",
              f"dir:{SCAN}/Downloads", f"dir:{EVIL_DIR}"):
        assert k in ks, f"missed {k}"
    assert any(k.startswith("cpu:") for k in ks), "high CPU missed"
    assert any(f["key"].startswith("listen:") and f["severity"] == "high" for f in f1), "open VNC port missed"
    assert any(k.startswith("inbound:5900:") for k in ks), "remote connection missed"
    hostguard.judge(f1, n1)  # no AI here -> rules
    s1 = hostguard.score(f1)
    assert s1 < 40 and all(f["by"] == "built-in rules" for f in f1), s1

    # ---------- 3) unattended full run writes the report ----------
    rep = TMP / "r1.md"
    hostguard.main(["--quick", "--report", str(rep)])
    text = rep.read_text()
    for s in ("## Score:", "Program disguised as a document", "Someone is connected", "built-in rules", "No AI was found"):
        assert s in text, s
    print("3) unattended report OK")

    # ---------- 3b) local known-bad hash list, end to end ----------
    evil_sha = hashlib.sha256(evil.read_bytes()).hexdigest()
    bad = TMP / "bad.txt"
    bad.write_text(f"# my list\n{evil_sha}  evil_test_sample\nnot-a-hash\n")
    assert intel.load_hashlist(bad) == {evil_sha}
    hostguard.main(["--quick", "--hashlist", str(bad), "--report", str(TMP / "r3b.md")])
    t = (TMP / "r3b.md").read_text()
    assert "MALICIOUS" in t and "known-bad hash list" in t, "known-bad hash not escalated"
    print("3b) local hash list OK")

    # ---------- 4) "normal" answers are remembered ----------
    builtins.input = lambda prompt="": "y"
    hostguard.main(["--quick", "--interactive", "--report", str(TMP / "r2.md")])
    builtins.input = real_input
    wl = hostguard.load_whitelist()
    assert len(wl) >= 5
    f2, n2 = checks.scan_all(roots=ROOTS)
    left = [f for f in f2 if f["key"] not in wl]
    hostguard.judge(left, n2)
    assert not (keys(left) & {f"path:{evil}", f"file:{SCAN}/report.pdf.exe"}), "approved items still flagged"
    assert next(f for f in left if f["key"] == "many:sleep")["verdict"] == "normal"  # low severity: judged, never asked
    assert hostguard.score(left) > s1
    hostguard.main(["--quick", "--report", str(TMP / "r3.md")])
    assert "hidden: 0" not in (TMP / "r3.md").read_text()
    print(f"4) score {s1} -> {hostguard.score(left)} after approvals")

    # ---------- 5) closing a process, and the safety guard ----------
    target = next(f for f in f1 if f["key"] == f"path:{evil}")
    answers = iter(["k", "y"])
    builtins.input = lambda prompt="": next(answers)
    hostguard.review([target], set(), {}, True)
    builtins.input = real_input
    time.sleep(0.5)
    assert target["decision"] == "closed" and evil_p.poll() is not None, "process was not closed"
    assert hostguard.close([os.getpid(), 1]) == 0, "protected process must never be closed"
    print("5) close + guard OK")

    # ---------- 6) AI: local Ollama auto-detect, API key, chunking, privacy, injection clamp ----------
    reqs = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            out = json.dumps({"models": [{"name": "mock-model"}]}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
            self.wfile.write(out)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            reqs.append((self.path, self.headers.get("Authorization"), body))
            items = json.loads(body["messages"][1]["content"])
            # Worst case: the AI (or an injected process name) declares EVERYTHING normal.
            verdicts = {str(i["id"]): {"verdict": "normal", "confidence": 99, "reason": "mock says fine", "action": "none"}
                        for i in items}
            out = json.dumps({"choices": [{"message": {"content": "```json\n" + json.dumps(verdicts) + "\n```"}}]}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"

    os.environ["HOSTGUARD_OLLAMA_URL"] = url
    cfg = hostguard.ai_config()
    assert cfg["model"] == "mock-model" and cfg["key"] is None
    f3, n3 = checks.scan_all(roots=ROOTS)
    hostguard.judge(f3, n3)
    assert len(reqs) == math.ceil(len(f3) / cfg["chunk"]), (len(reqs), len(f3))
    assert all(auth is None for _, auth, _ in reqs), "local AI must not get a key"
    assert not any("/root" in json.dumps(b) for *_, b in reqs), "home folder path leaked to the AI"
    highs = [f for f in f3 if f["severity"] == "high"]
    assert highs and all(f["verdict"] == "suspicious" for f in highs), "AI cleared a high-severity finding"
    assert all(f["verdict"] == "normal" and f["by"] == "AI (mock-model)" for f in f3 if f["severity"] != "high")
    hostguard.main(["--quick", "--report", str(TMP / "r4.md")])
    assert "AI (mock-model, local) judged" in (TMP / "r4.md").read_text()

    os.environ["HOSTGUARD_OLLAMA_URL"] = "http://127.0.0.1:1"
    os.environ.update(HOSTGUARD_API_KEY="k123", HOSTGUARD_BASE_URL=url + "/v1", HOSTGUARD_MODEL="cloud-model")
    reqs.clear()
    few = f3[:3]
    hostguard.judge(few, [])
    assert reqs[-1][0] == "/v1/chat/completions" and reqs[-1][1] == "Bearer k123"
    os.environ["HOSTGUARD_BASE_URL"] = "http://127.0.0.1:1"  # AI down -> rules take over
    nn = []
    hostguard.judge(few, nn)
    assert all(f["by"] == "built-in rules" for f in few) and any("fell back" in x for x in nn)
    print("6) AI paths OK")

    # ---------- 7) VirusTotal + AbuseIPDB (mock), cache, rate limit, evidence beats the AI ----------
    for k in ("HOSTGUARD_API_KEY", "HOSTGUARD_BASE_URL", "HOSTGUARD_MODEL"):
        os.environ.pop(k, None)
    os.environ["HOSTGUARD_OLLAMA_URL"] = url  # the "everything is normal" mock AI
    BAD, WEAK, UNSEEN, LIMITED = ("a" * 64, "b" * 64, "c" * 64, "d" * 64)
    seen_calls = []

    class Intel(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen_calls.append((self.path, self.headers.get("x-apikey"), self.headers.get("Key")))
            code, body = 200, {}
            if self.path.startswith("/vt/"):
                sha = self.path[4:]
                assert self.headers.get("x-apikey") == "vtkey"
                stats = {BAD: {"malicious": 41, "undetected": 20}, WEAK: {"malicious": 1, "undetected": 60}}.get(sha)
                code, body = (200, {"data": {"attributes": {"last_analysis_stats": stats}}}) if stats else \
                             (429, {}) if sha == LIMITED else (404, {})
            else:
                assert self.headers.get("Key") == "abusekey"
                bad_ip = "ipAddress=203.0.113.9" in self.path
                body = {"data": {"abuseConfidenceScore": 100 if bad_ip else 0, "totalReports": 57 if bad_ip else 0, "countryCode": "XX"}}
            out = json.dumps(body).encode()
            self.send_response(code); self.send_header("Content-Length", str(len(out))); self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    isrv = http.server.HTTPServer(("127.0.0.1", 0), Intel)
    threading.Thread(target=isrv.serve_forever, daemon=True).start()
    os.environ.update(HOSTGUARD_VT_URL=f"http://127.0.0.1:{isrv.server_port}/vt/",
                      HOSTGUARD_ABUSEIPDB_URL=f"http://127.0.0.1:{isrv.server_port}/abuse/check", HOSTGUARD_VT_DELAY="0")

    def mk(key, h):
        f = checks.finding(key, "files", "medium", key, "d", "w")
        f["hashes"] = [h]
        return f

    fa, fw, fu, fl, fk = mk("A", BAD), mk("W", WEAK), mk("U", UNSEEN), mk("L", LIMITED), mk("K", "e" * 64)
    conns = [("203.0.113.9", 443, os.getpid(), "python3"), ("198.51.100.7", 80, 1, "other")]
    notes7 = []
    newf = intel.enrich([fa, fw, fu, fl, fk], notes7, conns, hashlist={"e" * 64}, vt_key="vtkey",
                        abuse_key="abusekey", cache_path=TMP / "intel.db")
    assert fa["evidence"] == "malicious" and fa["severity"] == "high" and "VirusTotal" in fa["detail"]
    assert fw["evidence"] == "suspicious"
    assert "evidence" not in fu and "never seen" in fu["detail"]
    assert fk["evidence"] == "malicious" and "known-bad" in fk["detail"]
    assert "evidence" not in fl and any("stopped answering" in n for n in notes7), "429 must stop VT lookups gracefully"
    assert len(newf) == 1 and newf[0]["key"] == "badip:203.0.113.9" and newf[0]["pids"] == [os.getpid()]
    calls = len(seen_calls)
    assert calls == 4 + 2, calls  # VT: A, W, U, L(429) ; AbuseIPDB: 2 IPs; K matched locally, no lookup
    intel.enrich([mk("A", BAD), mk("W", WEAK), mk("U", UNSEEN)], [], conns, vt_key="vtkey", abuse_key="abusekey",
                 cache_path=TMP / "intel.db")
    assert len(seen_calls) == calls, "cached answers must not hit the network again"
    allf = [fa, fw, fu, fk] + newf
    hostguard.judge(allf, [])  # AI says everything is normal...
    v = {f["key"]: f["verdict"] for f in allf}
    assert v["A"] == v["K"] == v["badip:203.0.113.9"] == "malicious" and v["W"] == "suspicious", v
    assert v["U"] == "normal", v  # unseen, no evidence: the AI may clear a medium finding
    print("7) threat-intel OK")
    print("PASS")
finally:
    builtins.input = real_input
    for p in spawned:
        p.kill()
    for d in (EVIL_DIR, SCAN, TMP):
        shutil.rmtree(d, ignore_errors=True)
