# HostGuard

**One command to check your whole PC for signs of compromise, with an AI that judges every finding and a full report at the end.**

No task manager digging, no questions to answer. Run it once, get a score, a list of what looks wrong and why, and what to do about it. It is free to use, and optional paid APIs make it stronger (see [Make it better](#make-it-better-with-paid-apis)).

> **HostGuard looks for suspicious signs. It is not a replacement for a real antivirus.** Use it next to Windows Defender, ClamAV or similar.

## What it does

- **Scans the whole PC** with a fast C++ scanner (`fastscan`) that walks every drive and flags programs hiding in Temp/Downloads/Public folders, files disguised as documents (`invoice.pdf.exe`), and packed or encrypted programs. It records a SHA-256 for every flagged file.
- **Checks the live system:** CPU and RAM hogs, process swarms, programs listening on the network, active remote sessions (RDP, VNC, SSH), remote logins, programs running from risky folders, startup entries, and (Windows) services, scheduled tasks and Defender status.
- **Checks against databases and websites** (optional): a local known-bad hash list, [VirusTotal](https://www.virustotal.com) for file hashes and [AbuseIPDB](https://www.abuseipdb.com) for the IP addresses your PC is talking to. Answers are cached in a local SQLite database.
- **An AI judges every finding** as `normal`, `suspicious` or `malicious`, with a confidence, a plain-English reason and a recommended action. It runs on a free local model ([Ollama](https://ollama.com)), any OpenAI-compatible API, or built-in rules if you have neither.
- **Gives a score out of 100** and writes a full Markdown report (`hostguard_report.md`).
- **Remembers what you approve.** In `--interactive` mode you can mark things as normal (for example 20 Chrome processes) and they are not flagged again, or close processes right from the prompt.

## Quick start

Works on Windows and Linux (macOS is untested). Needs Python 3.9+.

```bash
git clone https://github.com/<your-username>/hostguard.git
cd hostguard
pip install -r requirements.txt
python hostguard.py
```

Run it as Administrator (Windows) or root (Linux) so it can see every process and connection. A full-PC scan can take several minutes; `--quick` only checks your user folders and Temp.

| Option | What it does |
|---|---|
| *(none)* | Full scan, fully automatic, writes `hostguard_report.md` |
| `--quick` | Only user folders and Temp, much faster |
| `--av-scan` | Run a Windows Defender quick scan first (slow) |
| `--clam PATH` | Also scan a folder with ClamAV, if `clamscan` is installed |
| `--hashlist FILE` | Match files against your own list of known-bad SHA-256 hashes |
| `--interactive` | After the verdicts, offer to approve items or close processes |
| `--report FILE` | Where to write the report |

## Free AI setup

**Option A, local and private (recommended):** install [Ollama](https://ollama.com), pull any model (for example `ollama pull llama3.2`) and leave it running. HostGuard finds it automatically and nothing leaves your PC.

**Option B, an online service:** any OpenAI-compatible API works, including providers with a free tier.

```powershell
# Windows PowerShell
$env:HOSTGUARD_API_KEY  = "your-key"
$env:HOSTGUARD_BASE_URL = "https://api.openai.com/v1"   # or your provider's OpenAI-compatible URL
$env:HOSTGUARD_MODEL    = "gpt-4o-mini"                 # any model your provider offers
```
```bash
# Linux
export HOSTGUARD_API_KEY=your-key HOSTGUARD_BASE_URL=https://api.openai.com/v1 HOSTGUARD_MODEL=gpt-4o-mini
```

With neither, HostGuard still works: built-in rules decide the verdicts, and the report says so.

## Threat databases (optional)

| Source | Checks | Setup |
|---|---|---|
| Local list | File hashes, offline | Put SHA-256 hashes (one per line, `#` for comments) in `~/.hostguard/bad_hashes.txt` or pass `--hashlist`. Lists of known malware hashes are published by projects such as MalwareBazaar. |
| VirusTotal | File hashes | Free API key, then set `HOSTGUARD_VT_KEY` |
| AbuseIPDB | Remote IPs your PC is connected to | Free API key, then set `HOSTGUARD_ABUSEIPDB_KEY` |

Only hashes and public IP addresses are sent. **Files are never uploaded.** Free tiers are small (VirusTotal's allows only a few lookups per minute and a daily cap, so HostGuard paces itself and checks up to 20 new hashes per run, and the cache covers repeats). Check each provider's current limits and terms; for example, VirusTotal's free API is intended for personal, non-commercial use.

## Make it better with paid APIs

HostGuard is useful for free, but it gets noticeably stronger with paid services:

- **A stronger AI model.** A paid, larger model judges findings more accurately than a small local one and handles more per request. Point `HOSTGUARD_API_KEY`, `HOSTGUARD_BASE_URL` and `HOSTGUARD_MODEL` at it.
- **VirusTotal premium.** Much higher quotas, so every flagged file can be checked on every run, not just the first 20 (raise `LIMIT` in `intel.py`).
- **AbuseIPDB paid tier.** Higher daily limits, so every connection can be checked.
- **A commercial antivirus or EDR running alongside**, for the system folders HostGuard deliberately leaves to it.

## How it works

```
fastscan (C++)  +  system checks (Python/psutil)
                   |
              findings (processes, network, files, startup, services...)
                   |
        known-bad list / VirusTotal / AbuseIPDB   (cached in SQLite)
                   |
        AI (or rules) verdict: normal / suspicious / malicious
                   |
              score  +  hostguard_report.md
```

Safety rules built in:

- The AI **can never clear** a high-severity finding or anything a threat database flagged, because file and process names are attacker-controlled text and could try to talk the AI into saying "normal".
- Nothing is closed automatically. Processes are only closed in `--interactive` mode after you confirm, and critical system processes are refused.
- The scanner skips Windows, Program Files and `/usr`-style system folders (leave those to your antivirus). It never follows symlinks.

## Building the C++ scanner

Optional but much faster than the built-in Python fallback, which is used automatically if no `fastscan` binary is found.

```bash
g++ -O2 -std=c++17 fastscan.cpp -o fastscan                              # Linux
g++ -O2 -std=c++17 -static fastscan.cpp -o fastscan.exe                  # Windows with MinGW-w64
```

Build with C++17 (`-std=c++17`). Binaries are not committed on purpose: a security tool should be built from source you can read.

## Privacy

- State lives in `~/.hostguard/` (`whitelist.json`, `intel.db`, optional `bad_hashes.txt`).
- Local AI: nothing leaves your PC. Online AI: finding titles and details are sent to your provider, with your home folder path replaced by `~`.
- VirusTotal gets file SHA-256 hashes; AbuseIPDB gets public IP addresses. Nothing else.

## Status and limitations

- The automated tests run on **Linux**. The Windows-only parts (startup registry keys, services, scheduled tasks, Defender, the Windows build of `fastscan`) are written but need more real-world testing. Issues and pull requests are welcome.
- A scan sees only what it has permission to see. Short-lived processes can be missed between checks.
- Heuristics produce false positives (installers in Downloads, packed legitimate software) and cannot catch everything. Small local AI models can misjudge.
- It does not inspect inside system folders or replace signature-based antivirus.

## Tests

```bash
python test_hostguard.py     # Linux only
```

It builds `fastscan`, plants fake attacker behaviour (a program in `/tmp`, a process swarm, CPU burners, an open VNC port with a connection, a disguised `.pdf.exe`, a packed file), then checks detection, the C++/Python scanner agreement, the AI paths and prompt-injection guard (against mock servers), threat-intel lookups, caching and rate limits, the approval memory and the report. Everything it creates is cleaned up.

## Project layout

| File | Purpose |
|---|---|
| `hostguard.py` | Command-line entry point: scan, enrich, AI verdicts, score, report |
| `checks.py` | System and file checks |
| `fastscan.cpp` | C++ whole-PC file scanner (SHA-256, entropy, risky folders) |
| `intel.py` | Hash list, VirusTotal and AbuseIPDB lookups with a SQLite cache |
| `test_hostguard.py` | End-to-end tests |

## Ideas for contributors

Domain and URL reputation checks, Authenticode signature checks, YARA rules, a web dashboard for the report, macOS support, Windows test coverage.

## License

MIT, see [LICENSE](LICENSE).
