# Scan2Secure: Scan · Score · Fix · Verify

[![tests](https://github.com/Abhi65joshi/scan2secure/actions/workflows/ci.yml/badge.svg)](https://github.com/Abhi65joshi/scan2secure/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue) ![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![license](https://img.shields.io/badge/license-MIT-green)

Automated vulnerability assessment and hardening for Windows machines.

Scan2Secure scans a Windows 10/11 machine over the network, audits it from the inside, gives it a
**security score (%)**, lists every vulnerability with a **fix** (mapped to MITRE ATT&CK), applies the
fixes automatically where possible and then **re-scores** it to show the before/after change.
It also checks any **web server** on the target (e.g. Apache/XAMPP or IIS) for TLS and HTTP weaknesses.

```
 Scanner (Kali / Linux / Windows)                     Windows target
 ┌───────────────────────────┐  nmap + NSE scripts   ┌──────────────────────────┐
 │ scan2secure.py scan       │ ────────────────────▶ │ open ports / services    │
 │   + web_probe.py (HTTP)   │ ────────────────────▶ │ web server (Apache/IIS)  │
 │ scan2secure.py receive    │ ◀── audit JSON (HTTP) │ win_audit.ps1  (read)    │
 │   → score + HTML report   │                       │ win_harden.ps1 (fix)     │
 │ scan2secure.py compare    │                       └──────────────────────────┘
 └───────────────────────────┘
```

> **Only assess machines you own or are explicitly authorised to test.**

![Before and after report](docs/compare.png)

*Report made from the bundled sample data. Open [demo/compare.html](demo/compare.html) after downloading the repository to
see all of it.*

## 1. Setup

**Scanner** — any machine with Python 3.10+ and Nmap. No Python packages are needed.
- Kali / Linux: Nmap is preinstalled on Kali (`sudo apt install nmap` elsewhere).
- Windows: install Nmap (with Npcap) from https://nmap.org/download and Python from python.org.

**Target** — a Windows 10/11 machine you own: a physical PC or a virtual machine.
1. Find its IP address: `ipconfig` on the target. If ping fails, that's normal; Scan2Secure uses `-Pn`.
2. Copy the `windows\` folder to the target.
3. Have a way back:
   - `win_harden.ps1 -Apply` **creates a System Restore point** before changing anything. Windows allows one every 24 hours
     by default; if it skips this one, the script says so and asks before it continues.
   - On a virtual machine you can additionally take a snapshot.

**Tip — scan from a second device.** Scanning a machine from itself (`127.0.0.1`) bypasses Windows
Firewall and shows more open ports than a real attacker would see. For accurate results, scan the
target's network IP from another computer or VM on the same network (Scan2Secure warns you if you
scan via loopback).

## 2. Workflow

**(Optional, VM only) Make a lab VM vulnerable for a demo.** A patched Windows with the firewall on shows
very little. `win_lab_weaken.ps1` deliberately misconfigures the system, so it **refuses to run on a
physical computer**:
```powershell
# Inside a Windows virtual machine, Administrator PowerShell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\win_lab_weaken.ps1 -IUnderstandThisIsALab ; Restart-Computer
```

**Step A: BEFORE scan**
```bash
# Scanner: wait for the host audit. This prints the exact command for the target, with a one-time address.
python3 scan2secure.py receive --out audit_before.json
```
```powershell
# Target (Administrator PowerShell): paste the printed command, for example
.\win_audit.ps1 -UploadUrl http://192.168.1.20:8000/1a2b3c4d
```
The audit lists settings and administrator names and travels over plain HTTP, so do this on a network you trust. You can also
run `.\win_audit.ps1` without `-UploadUrl` and copy the JSON file across yourself.
```bash
# Scanner
sudo python3 scan2secure.py scan -t <TARGET-IP> --audit audit_before.json --label before -o results/before
# open results/before/report.html in a browser
```

**Step B: Mitigate.** Copy the "One-shot hardening command" from the report and run it on the target:
```powershell
.\win_harden.ps1 -Only HOST-FW,NET-SMB1,...            # preview first (dry-run, changes nothing)
.\win_harden.ps1 -Only HOST-FW,NET-SMB1,... -Apply     # restore point first, then the fixes
Restart-Computer
```
Then apply the manual fixes listed in the report (Windows Updates, web server configuration, etc.).

**Step C: AFTER scan + comparison**
```bash
python3 scan2secure.py receive --out audit_after.json      # then run win_audit.ps1 again on the target
sudo python3 scan2secure.py scan -t <TARGET-IP> --audit audit_after.json --label after -o results/after
python3 scan2secure.py compare results/before/result.json results/after/result.json -o results/compare.html
```

**Try it without a target** (bundled sample data, includes a weak XAMPP web server):
```bash
python3 scan2secure.py scan -t 192.168.56.101 --xml samples/nmap_before.xml --web samples/web_before.json --audit samples/audit_before.json --label before -o results/sample_before
python3 scan2secure.py scan -t 192.168.56.101 --xml samples/nmap_after.xml  --web samples/web_after.json  --audit samples/audit_after.json  --label after  -o results/sample_after
python3 scan2secure.py compare results/sample_before/result.json results/sample_after/result.json -o results/sample_compare.html
```
Result with this sample data: **20.4% (F) → 95.2% (A), +74.8 points**. The sample files are made up for testing; they do not describe a real machine.

## 3. Scan options
| Flag | Effect |
|---|---|
| `--full` | all 65,535 TCP ports (slower) |
| `--cve` | `vulners` NSE script maps service versions to CVEs (scanner needs internet) |
| `--deep` | adds the NSE `vuln` category, without the scripts that can crash or exploit a service |
| `--assume-up` | counts a target that answers nothing as firewalled instead of N/A |
| `--xml FILE` | analyse an existing nmap XML instead of scanning |
| `--web FILE` | use saved web probe results (`web.json`) instead of probing |
| `--no-web` | skip the HTTP probe (TLS checks still run from nmap data) |
| no `--audit` | network-only score; host checks show N/A |

Run with `sudo` (Linux) or an Administrator terminal (Windows) for a SYN scan + OS detection.
Otherwise it falls back to a TCP connect scan.

## 4. How the score works
41 checks, each weighted by severity: **critical 10 · high 6 · medium 3 · low 1**.
`Score = weight of PASSED checks ÷ weight of all EVALUATED checks × 100`.
Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, F < 60. The report also shows a *projected* score for when the suggested hardening
command has been applied.

**Silence is never a pass.** Checks without data are N/A and left out of the score: no audit file, a web service that does not
answer, or a target that never replies (a firewall that drops everything looks the same as a wrong address). `compare` warns
when one scan has data the other lacks, and then also gives the score over the checks both share.

**Network checks (nmap):** MS17-010 EternalBlue, SMBv1, SMB signing, RDP exposure, RDP without NLA, WinRM HTTP,
FTP/Telnet, anonymous FTP, VNC, NetBIOS, cleartext HTTP, attack surface, known CVEs, other NSE vuln findings.

**Web & TLS checks (nmap NSE + web_probe.py):** outdated SSL/TLS versions, weak cipher suites, weak Diffie-Hellman
(LOGJAM), weak/expired/self-signed certificates, missing security headers, version banners (Server / X-Powered-By),
TRACE / PUT / DELETE methods, exposed sensitive files (phpinfo, server-status, phpMyAdmin, .git, .env), directory listing.
Sensitive paths are only reported when the page *content* matches and a made-up address does not give the same content, so
"soft 404" pages don't cause false positives.

**Host checks (win_audit.ps1):** firewall, Defender + signatures, patch age, SMBv1, SMB signing, UAC, RDP NLA, Guest account,
password length, lockout policy, LLMNR, AutoRun, PowerShell v2, script-block logging, logon auditing, BitLocker, admin count.

## 5. Safety features
- `win_audit.ps1` is read-only.
- `win_harden.ps1` is a dry-run unless `-Apply` is given, checks for Administrator, creates a System Restore point
  first (`-NoRestorePoint` to skip), reports each fix that fails, and never disables RDP unless you ask for `NET-RDP` explicitly.
- `scan` accepts one machine at a time, so a typo cannot scan a whole network.
- `receive` only accepts an audit on the one-time address it prints.
- `win_lab_weaken.ps1` requires `-IUnderstandThisIsALab` **and** refuses to run on physical hardware.

## 6. Project structure
```
scan2secure.py              CLI: scan / receive / compare
nmap_runner.py              builds the nmap command and parses its XML
web_probe.py                HTTP probe: headers, methods, sensitive files, directory listing
checks.py                   41 checks: severity, evidence, fix steps, ATT&CK mapping, scoring
report.py                   self-contained HTML reports
windows/win_audit.ps1       read-only configuration audit → JSON
windows/win_harden.ps1      automated mitigations (dry-run by default, restore point on -Apply)
windows/win_lab_weaken.ps1  optional: lab-only misconfiguration for demos (VMs only)
samples/                    made-up nmap XML, web probe and audit JSON for testing
demo/                       reports made from the sample data
tests/                      automated tests
LICENSE                     MIT License
```

### Tests
```bash
python3 -m unittest discover -s tests
```
On every push, GitHub Actions runs them on Linux and Windows. It also audits a throwaway Windows machine, applies six fixes and
audits it again to confirm that each one worked.

## 7. Known limitations
- `win_audit.ps1` reads password, lockout and logon-auditing settings from English command output; on other display
  languages those three checks show N/A.
- Web-server findings (TLS, headers, files) need manual fixes in the server configuration; the report lists the exact lines.
- Hiding version banners is not a substitute for patching — use `--cve` to match versions to known CVEs.

## 8. Roadmap
- Send results to **Wazuh / Splunk / ELK** and build a dashboard. Show Event IDs 4625/4104 appearing after hardening.
- Add a Linux target (e.g. Metasploitable 2) with SSH/Apache checks.
- Run it on a schedule and alert when the score drops.
- Map each check to **CIS Benchmark** IDs as well as ATT&CK.
- Prove a finding is real: run Metasploit `auxiliary/scanner/smb/smb_ms17_010` before and after the fix.

## Author & License

Created by **Abhishek Joshi**, Master of IT Security student at Ontario Tech University
([LinkedIn](https://www.linkedin.com/in/abhishek-joshi-2a459721a) · [GitHub](https://github.com/Abhi65joshi)).
Licensed under the MIT License, see [LICENSE](LICENSE).
