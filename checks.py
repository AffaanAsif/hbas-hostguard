"""Host checks. scan_all() returns (findings, notes). A finding is a plain dict."""
import csv
import hashlib
import io
import ipaddress
import json
import math
import os
import platform
import shutil
import stat
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

import psutil

IS_WIN = platform.system() == "Windows"
SUSPICIOUS_DIRS = ("/appdata/local/temp/", "/windows/temp/", "/temp/", "/downloads/", "/users/public/",
                   "/$recycle.bin/", "/tmp/", "/dev/shm/", "/var/tmp/")
REMOTE_ACCESS_PORTS = {22: "SSH", 23: "Telnet", 3389: "Remote Desktop", 5900: "VNC"}
MANY_INSTANCES = 15
# File-scan rules (fastscan.cpp uses the same ones)
EXEC_EXT = {".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".msi", ".jar"}
DISGUISE_EXT = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".com"}
DISGUISE_AS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg", ".png", ".txt", ".zip", ".rar"}
TRUSTED = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/")
WIN_TRUSTED = ("/windows/", "/program files/", "/program files (x86)/")
SKIP_DIRS = {"/proc", "/sys", "/dev", "/run"}
HIGH_ENTROPY = 7.4
FASTSCAN = Path(__file__).with_name("fastscan.exe" if IS_WIN else "fastscan")


def finding(key, category, severity, title, detail, why, pids=()):
    return dict(key=key, category=category, severity=severity, title=title, detail=detail,
                why=why, pids=sorted(set(pids)), decision="open")


def _norm(path):
    return (path or "").replace("\\", "/").lower()


def _suspicious_path(path):
    p = _norm(path)
    return any(d in p for d in SUSPICIOUS_DIRS)


def _procs():
    out = []
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            p.cpu_percent(None)  # prime the counter
            out.append(p)
        except psutil.Error:
            pass
    return out


def check_resources(procs, notes):
    out = []
    time.sleep(1)
    ncpu = psutil.cpu_count() or 1
    total_ram = psutil.virtual_memory().total
    cpu, rss, pids = defaultdict(float), defaultdict(int), defaultdict(list)
    for p in procs:
        try:
            name = p.info["name"] or "?"
            cpu[name] += p.cpu_percent(None) / ncpu
            rss[name] += p.memory_info().rss
            pids[name].append(p.pid)
        except psutil.Error:
            pass

    top = ", ".join(f"{n} {c:.0f}%" for n, c in sorted(cpu.items(), key=lambda x: -x[1])[:3])
    for name, c in cpu.items():
        if c > 50:
            out.append(finding(f"cpu:{name}", "cpu", "medium", f"{name} is using {c:.0f}% of the CPU",
                               f"Top CPU users: {top}",
                               "Sustained high CPU from one program can mean crypto-mining malware or a runaway task.", pids[name]))
    ram = psutil.virtual_memory().percent
    if ram > 85:
        out.append(finding("ram:high", "ram", "medium", f"RAM is {ram:.0f}% full",
                           "", "Very high memory use slows the PC and can hide a memory-hungry malicious process."))
    for name, r in rss.items():
        if r > 0.25 * total_ram:
            out.append(finding(f"ram:{name}", "ram", "low", f"{name} uses {100 * r / total_ram:.0f}% of RAM",
                               f"{len(pids[name])} process(es)", "One program holding a quarter of your RAM is unusual unless you are running something heavy.", pids[name]))
    for name, ids in pids.items():
        if len(ids) >= MANY_INSTANCES:
            out.append(finding(f"many:{name}", "processes", "low", f"{len(ids)} copies of {name} are running",
                               "", "Many copies are normal for browsers, but can also be a fork-bomb or a malware swarm.", ids))
    return out


def check_paths(procs, notes):
    by_exe = defaultdict(list)
    for p in procs:
        try:
            exe = p.info["exe"]
            if exe and _suspicious_path(exe):
                by_exe[exe].append(p.pid)
        except psutil.Error:
            pass
    return [finding(f"path:{exe}", "processes", "high", f"Program running from a risky folder: {exe}",
                    f"{len(ids)} process(es)",
                    "Legitimate software rarely runs from Temp, Downloads or Public folders; malware often does.", ids)
            for exe, ids in by_exe.items()]


def _pname(pid):
    try:
        return psutil.Process(pid).name() if pid else "unknown"
    except psutil.Error:
        return "unknown"


def check_network(procs, notes):
    out = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        notes.append("Network connections could not be read (run as Administrator/root for full visibility).")
        return out
    risky_pids = {p.pid for p in procs if p.info.get("exe") and _suspicious_path(p.info["exe"])}

    listening = defaultdict(set)
    for c in conns:
        if c.status == psutil.CONN_LISTEN and c.laddr.ip in ("0.0.0.0", "::"):
            listening[_pname(c.pid)].add((c.laddr.port, c.pid))
    for name, items in listening.items():
        ports = sorted({p for p, _ in items})
        risky = [f"{p} ({REMOTE_ACCESS_PORTS[p]})" for p in ports if p in REMOTE_ACCESS_PORTS]
        out.append(finding(f"listen:{name}", "network", "high" if risky else "medium",
                           f"{name} accepts connections from the network on port(s) {', '.join(map(str, ports))}",
                           f"Remote-access ports: {', '.join(risky)}" if risky else "",
                           "A program listening on all interfaces can be reached by other machines.",
                           [pid for _, pid in items if pid]))

    for c in conns:
        if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
            continue
        rip = ipaddress.ip_address(c.raddr.ip)
        if c.laddr.port in REMOTE_ACCESS_PORTS and not rip.is_loopback:
            svc = REMOTE_ACCESS_PORTS[c.laddr.port]
            out.append(finding(f"inbound:{c.laddr.port}:{rip}", "network", "high",
                               f"Someone is connected to this PC via {svc} from {rip}",
                               f"Local port {c.laddr.port}, process {_pname(c.pid)}",
                               "An active remote-access session means another person or machine is controlling or viewing this PC.",
                               [c.pid] if c.pid else []))
        if c.pid in risky_pids and rip.is_global:
            out.append(finding(f"conn:{_pname(c.pid)}:{rip}", "network", "high",
                               f"{_pname(c.pid)} (risky folder) is talking to {rip}",
                               f"Port {c.raddr.port}", "A program from a risky folder contacting the internet may be malware phoning home.", [c.pid]))
    return out


def public_connections():
    """[(remote_ip, remote_port, pid, process_name)] for live connections to public internet addresses."""
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return []
    return [(c.raddr.ip, c.raddr.port, c.pid, _pname(c.pid)) for c in conns
            if c.status == psutil.CONN_ESTABLISHED and c.raddr and ipaddress.ip_address(c.raddr.ip).is_global]


def check_users(procs, notes):
    out = []
    for u in psutil.users():
        if u.host and not u.host.startswith(":"):
            out.append(finding(f"remote_user:{u.name}@{u.host}", "users", "medium",
                               f"User {u.name} is logged in remotely from {u.host}", "",
                               "Remote logins are expected only if you started them."))
    return out


def check_startup(procs, notes):
    entries = []  # (name, command)
    if IS_WIN:
        import winreg
        for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            try:
                with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
                    for i in range(winreg.QueryInfoKey(k)[1]):
                        n, v, _ = winreg.EnumValue(k, i)
                        entries.append((f"{hname}\\{n}", str(v)))
            except OSError:
                pass
        folder = Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup"
        entries += [(f.name, str(f)) for f in folder.glob("*")] if folder.is_dir() else []
    else:
        folder = Path.home() / ".config/autostart"
        entries += [(f.name, str(f)) for f in folder.glob("*.desktop")] if folder.is_dir() else []
    return [finding(f"startup:{n}", "startup", "high" if _suspicious_path(cmd) else "low",
                    f"Runs at startup: {n}", cmd,
                    "Startup entries are how malware survives a reboot; most are legitimate apps.")
            for n, cmd in entries]


def check_defender(procs, notes, run_scan=False):
    if not IS_WIN:
        return []
    out = []
    try:
        if run_scan:  # Windows' own antivirus engine, free and built in
            subprocess.run(["powershell", "-NoProfile", "-Command", "Start-MpScan -ScanType QuickScan"],
                           capture_output=True, timeout=3600)
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "Get-MpComputerStatus | Select RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json"],
                           capture_output=True, text=True, timeout=40)
        s = json.loads(r.stdout)
        if not s.get("RealTimeProtectionEnabled"):
            out.append(finding("defender:off", "antivirus", "high", "Windows Defender real-time protection is OFF", "",
                               "Malware often turns Defender off first."))
        if s.get("AntivirusSignatureAge", 0) > 7:
            out.append(finding("defender:old", "antivirus", "medium",
                               f"Defender virus definitions are {s['AntivirusSignatureAge']} days old", "",
                               "Old definitions miss new malware."))
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "Get-MpThreat | Where-Object {$_.IsActive} | Select ThreatName | ConvertTo-Json"],
                           capture_output=True, text=True, timeout=40)
        if r.stdout.strip():
            t = json.loads(r.stdout)
            for x in (t if isinstance(t, list) else [t]):
                out.append(finding(f"defender:threat:{x['ThreatName']}", "antivirus", "high",
                                   f"Defender reports an active threat: {x['ThreatName']}", "",
                                   "Defender found malware that is not yet cleaned up."))
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        notes.append(f"Windows Defender status could not be read ({type(e).__name__}).")
    return out


def check_clamav(path):
    exe = shutil.which("clamscan")
    if not (exe and path):
        return []
    r = subprocess.run([exe, "-r", "-i", "--no-summary", path], capture_output=True, text=True)
    out = []
    for line in r.stdout.splitlines():
        if line.endswith("FOUND"):
            f, sig = line.rsplit(": ", 1)[0], line.rsplit(": ", 1)[1].replace(" FOUND", "")
            out.append(finding(f"clam:{f}", "antivirus", "high", f"ClamAV found malware: {sig}", f,
                               "ClamAV matched this file against its virus signature database."))
    return out


def check_persistence(procs, notes):
    """Windows services and scheduled tasks that launch programs from risky folders."""
    if not IS_WIN:
        return []
    out = {}
    try:
        for s in psutil.win_service_iter():
            try:
                b = s.binpath()
            except psutil.Error:
                continue
            if _suspicious_path(b.strip('"')):
                out[f"service:{s.name()}"] = finding(f"service:{s.name()}", "persistence", "high",
                                                     f"Service runs from a risky folder: {s.name()}", b,
                                                     "Malware installs itself as a service to survive reboots.")
        r = subprocess.run(["schtasks", "/query", "/fo", "csv", "/v"], capture_output=True, text=True,
                           errors="replace", timeout=90)
        for t in csv.DictReader(io.StringIO(r.stdout)):
            cmd, name = t.get("Task To Run") or "", t.get("TaskName") or ""
            if name and _suspicious_path(cmd.strip('"')):
                out[f"task:{name}"] = finding(f"task:{name}", "persistence", "high",
                                              f"Scheduled task runs from a risky folder: {name}", cmd,
                                              "Malware uses scheduled tasks to come back after you remove it.")
    except (OSError, subprocess.SubprocessError, csv.Error) as e:
        notes.append(f"Services/scheduled tasks could not be fully read ({type(e).__name__}).")
    return list(out.values())


def _entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def _is_trusted(lp):
    if lp[1:2] == ":":
        return any(lp.startswith(t, 2) for t in WIN_TRUSTED)
    return lp.startswith(TRUSTED)


def _py_fastscan(roots, limit_s=600):
    """Same job as fastscan.cpp, in Python (slower). Returns (rows, summary)."""
    t0, rows, files, partial = time.time(), [], 0, False
    for root in roots:
        for dp, dn, fn in os.walk(root):
            if time.time() - t0 > limit_s:
                partial = True
                break
            dn[:] = [d for d in dn if d.lower() != "winsxs" and _norm(os.path.join(dp, d)) not in SKIP_DIRS]
            for name in fn:
                path = os.path.join(dp, name)
                try:
                    st = os.lstat(path)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    stem, ext = os.path.splitext(name.lower())
                    if not (ext in EXEC_EXT or (not IS_WIN and st.st_mode & 0o100)):
                        continue
                    files += 1
                    dbl = ext in DISGUISE_EXT and os.path.splitext(stem)[1] in DISGUISE_AS
                    risky = _suspicious_path(path)
                    if not (dbl or risky or not _is_trusted(_norm(path))):
                        continue
                    with open(path, "rb") as fh:
                        ent = _entropy(fh.read(1 << 20))
                    reason = ("double_extension" if dbl else "risky_folder" if risky else
                              "high_entropy" if ent >= HIGH_ENTROPY and st.st_size >= 20000 else None)
                    if not reason:
                        continue
                    sha = ""
                    if st.st_size <= 64 << 20:
                        h = hashlib.sha256()
                        with open(path, "rb") as fh:
                            for chunk in iter(lambda: fh.read(1 << 20), b""):
                                h.update(chunk)
                        sha = h.hexdigest()
                    rows.append(dict(path=path.replace("\\", "/"), size=st.st_size, mtime=int(st.st_mtime),
                                     sha256=sha, entropy=round(ent, 3), reason=reason))
                except OSError:
                    pass
    return rows[:2000], dict(files=files, partial=partial)


def _run_fastscan(roots):
    """Run the C++ scanner. Returns (rows, summary), or None if it is missing or fails."""
    if not FASTSCAN.exists():
        return None
    try:
        r = subprocess.run([str(FASTSCAN), *roots], capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=3600)
        lines = [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    summary = next((x["summary"] for x in lines if "summary" in x), None)
    return ([x for x in lines if "path" in x], summary) if summary and r.returncode == 0 else None


def scan_roots(quick):
    if quick:
        r = [str(Path.home()), tempfile.gettempdir()]
        if IS_WIN:
            r += [os.environ.get("ProgramData", r"C:\ProgramData"), r"C:\Users\Public"]
        return [x for x in dict.fromkeys(r) if os.path.isdir(x)]
    if IS_WIN:
        return [p.mountpoint for p in psutil.disk_partitions() if "fixed" in p.opts]
    return ["/"]


def check_files(notes, roots):
    """Whole-PC program-file scan: risky folders, disguised names, packed/encrypted programs."""
    t0 = time.time()
    res, engine = _run_fastscan(roots), "C++ scanner"
    if res is None:
        res, engine = _py_fastscan(roots), "Python fallback (slow; build fastscan for speed)"
    rows, summary = res
    if summary.get("partial"):
        notes.append("File scan hit its time limit, so results are partial.")
    notes.append(f"File scan: {summary['files']} program files checked in {time.time() - t0:.0f}s with the "
                 f"{engine}; {len(rows)} flagged. Paste a SHA-256 into virustotal.com to check a file.")
    out, dirs, packed = [], defaultdict(list), []

    def add(f, hashes):
        f["hashes"] = [h for h in hashes if h]  # used by the threat-intel lookups
        out.append(f)

    for r in rows:
        if r["reason"] == "double_extension":
            add(finding(f"file:{r['path']}", "files", "high",
                        f"Program disguised as a document: {Path(r['path']).name}",
                        f"{r['path']}  SHA-256 {r['sha256']}",
                        "A name like invoice.pdf.exe is a classic trick to make malware look harmless."), [r["sha256"]])
        elif r["reason"] == "risky_folder":
            dirs[str(Path(r["path"]).parent)].append(r)
        else:
            packed.append(r)
    for r in sorted(packed, key=lambda r: -r["entropy"])[:15]:
        add(finding(f"file:{r['path']}", "files", "medium",
                    f"Packed or encrypted program: {Path(r['path']).name}",
                    f"{r['path']}  entropy {r['entropy']:.2f}  SHA-256 {r['sha256']}",
                    "Very random contents often mean a program is packed to hide from antivirus; some installers do this too."),
            [r["sha256"]])
    if len(packed) > 15:
        notes.append(f"{len(packed) - 15} more packed programs were found but not listed.")
    for d, rs in sorted(dirs.items(), key=lambda x: -len(x[1]))[:25]:
        names = ", ".join(f"{Path(r['path']).name} ({r['sha256'][:12]})" for r in rs[:5])
        add(finding(f"dir:{d}", "files", "low" if "/downloads/" in _norm(d) + "/" else "medium",
                    f"{len(rs)} program file(s) sitting in {d}", names + (f", +{len(rs) - 5} more" if len(rs) > 5 else ""),
                    "Installers often live here, but malware also drops itself in Temp and Downloads folders."),
            [r["sha256"] for r in rs[:20]])
    if len(dirs) > 25:
        notes.append(f"{len(dirs) - 25} more folders with programs in risky locations were not listed.")
    return out


def scan_all(clam_path=None, quick=False, av_scan=False, roots=None):
    notes = []
    procs = _procs()
    findings = []
    for chk in (check_resources, check_paths, check_network, check_users, check_startup, check_persistence):
        findings += chk(procs, notes)
    findings += check_defender(procs, notes, av_scan)
    findings += check_clamav(clam_path)
    findings += check_files(notes, roots or scan_roots(quick))
    elevated = ctypes_admin() if IS_WIN else os.geteuid() == 0
    if not elevated:
        notes.append("Not running as Administrator/root: some processes and connections may be invisible.")
    return findings, notes


def ctypes_admin():
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())
