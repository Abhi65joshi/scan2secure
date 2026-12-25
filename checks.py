"""
Security check knowledge base + evaluators.

Each check has:
  id, severity, title, why (risk), fix (manual steps), auto_fix (True if win_harden.ps1 can fix it),
  attack (MITRE ATT&CK technique the weakness enables),
  source: "network" / "web" = seen from the scanner (nmap + web_probe.py), "host" = seen by win_audit.ps1.

Score = weighted share of evaluated checks that PASS. A check without data is N/A and is left out:
silence is never counted as a pass.

Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
"""
import datetime as dt
import functools
import re

PASS, FAIL, NA = "PASS", "FAIL", "N/A"
SEVERITY_WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# win_harden.ps1 can disable RDP, but that may lock the user out of a remote machine,
# so it is never part of the one-shot command or the projected score.
ASK_FIRST = {"NET-RDP"}


# ---------------------------------------------------------------- helpers
def _open(net, *ports, proto="tcp"):
    return [p for p in net["ports"]
            if p["port"] in ports and p["proto"] == proto and p["state"] == "open"]


def _script(net, sid):
    if sid in net["hostscripts"]:
        return net["hostscripts"][sid]
    for p in net["ports"]:
        if sid in p["scripts"]:
            return p["scripts"][sid]
    return None


def _r(status, evidence, severity=None):
    d = {"status": status, "evidence": evidence}
    if severity:
        d["severity"] = severity
    return d


# ---------------------------------------------------------------- network evaluators
def net_smb1(net):
    if not _open(net, 445, 139):
        return _r(PASS, "SMB (139/445) not reachable from scanner")
    out = _script(net, "smb-protocols")
    if out is None:
        return _r(NA, "smb-protocols script returned no data")
    if "NT LM 0.12" in out or "SMBv1" in out:
        return _r(FAIL, "Server negotiates SMBv1 (NT LM 0.12)")
    return _r(PASS, "SMBv1 dialect not offered")


def net_ms17010(net):
    if not _open(net, 445):
        return _r(PASS, "445/tcp not reachable")
    out = _script(net, "smb-vuln-ms17-010") or ""
    if re.search(r"State:\s*VULNERABLE", out):
        return _r(FAIL, "smb-vuln-ms17-010: State: VULNERABLE (EternalBlue)")
    return _r(PASS, "Not flagged by smb-vuln-ms17-010")


def net_smbsign(net):
    if not _open(net, 445):
        return _r(PASS, "445/tcp not reachable")
    out = _script(net, "smb2-security-mode")
    if out is None:
        return _r(NA, "smb2-security-mode returned no data")
    if "not required" in out.lower():
        return _r(FAIL, "Message signing enabled but not required")
    return _r(PASS, "SMB signing required")


def net_rdp_exposed(net):
    if _open(net, 3389):
        return _r(FAIL, "3389/tcp (RDP) reachable from the network")
    return _r(PASS, "RDP not reachable")


def net_rdp_nla(net):
    if not _open(net, 3389):
        return _r(PASS, "RDP not reachable")
    out = _script(net, "rdp-enum-encryption")
    if out is None:
        return _r(NA, "rdp-enum-encryption returned no data")
    bad = re.findall(r"(Native RDP|SSL)\s*:\s*SUCCESS", out)
    if bad:
        return _r(FAIL, "Accepts non-NLA security layers: " + ", ".join(sorted(set(bad))))
    return _r(PASS, "Only CredSSP (NLA) accepted")


def net_cleartext(net):
    hits = _open(net, 21, 23)
    if hits:
        return _r(FAIL, "Cleartext service open: " + ", ".join(f"{p['port']}/{p['service']}" for p in hits))
    return _r(PASS, "No FTP/Telnet exposed")


def net_ftp_anon(net):
    if not _open(net, 21):
        return _r(PASS, "FTP not reachable")
    out = _script(net, "ftp-anon") or ""
    if "Anonymous FTP login allowed" in out:
        return _r(FAIL, "Anonymous FTP login allowed")
    return _r(PASS, "Anonymous FTP not allowed")


def net_vnc(net):
    hits = _open(net, *range(5900, 5907))
    if hits:
        return _r(FAIL, "VNC open on " + ", ".join(str(p["port"]) for p in hits))
    return _r(PASS, "No VNC exposed")


def net_winrm_http(net):
    if _open(net, 5985):
        return _r(FAIL, "WinRM over HTTP (5985/tcp) reachable")
    return _r(PASS, "WinRM HTTP not reachable")


def net_netbios(net):
    if _open(net, 139):
        return _r(FAIL, "NetBIOS session service (139/tcp) reachable")
    return _r(PASS, "NetBIOS not reachable")


def net_http_cleartext(net):
    http = _open(net, 80, 8080, 8000)
    if http and not _open(net, 443, 8443):
        return _r(FAIL, "HTTP without HTTPS: " + ", ".join(str(p["port"]) for p in http))
    return _r(PASS, "No cleartext-only web service")


def net_attack_surface(net, limit=5):
    tcp = [p for p in net["ports"] if p["state"] == "open" and p["proto"] == "tcp"]
    lst = ", ".join(str(p["port"]) for p in tcp)
    if len(tcp) > limit:
        return _r(FAIL, f"{len(tcp)} open TCP ports (> {limit}): {lst}")
    return _r(PASS, f"{len(tcp)} open TCP port(s){': ' + lst if lst else ''}")


def net_known_cves(net):
    if not net.get("cve_lookup"):
        return _r(NA, "CVE lookup not run (use --cve; the scanner needs internet)")
    if not any("vulners" in p["scripts"] for p in net["ports"]):
        return _r(NA, "vulners returned nothing: no service version matched, or the scanner has no internet")
    found = []
    for p in net["ports"]:
        out = p["scripts"].get("vulners", "")
        for cve, score in re.findall(r"(CVE-\d{4}-\d{4,})\s+(\d+\.\d+)", out):
            if float(score) >= 7.0:
                found.append((float(score), cve, p["port"]))
    if not found:
        return _r(PASS, "No CVSS>=7 CVEs matched to detected service versions")
    found.sort(reverse=True)
    sev = "critical" if found[0][0] >= 9.0 else "high"
    top = "; ".join(f"{c} ({s}) on {pt}" for s, c, pt in found[:6])
    return _r(FAIL, f"{len(found)} CVE(s) CVSS>=7: {top}", sev)


def net_other_vuln_scripts(net):
    if not net.get("deep"):
        return _r(NA, "NSE 'vuln' category not run (use --deep)")
    hits = []
    allscripts = list(net["hostscripts"].items()) + [
        (sid, out) for p in net["ports"] for sid, out in p["scripts"].items()]
    for sid, out in allscripts:
        if sid != "smb-vuln-ms17-010" and re.search(r"State:\s*(LIKELY )?VULNERABLE", out):
            hits.append(sid)
    if hits:
        return _r(FAIL, "NSE scripts report VULNERABLE: " + ", ".join(sorted(set(hits))))
    return _r(PASS, "No other NSE vuln script findings")


# ---------------------------------------------------------------- web / TLS evaluators
# TLS checks read nmap NSE output (ssl-enum-ciphers, ssl-dh-params, ssl-cert).
# HTTP checks read net["web"], filled by web_probe.py.
def _tls_ports(net):
    """Open TLS services. RDP also speaks TLS, but it has its own checks and other fix steps."""
    return [p for p in net["ports"] if p["state"] == "open" and p["proto"] == "tcp"
            and p["port"] != 3389 and p["service"] != "ms-wbt-server"
            and (p.get("tunnel") == "ssl" or "https" in p["service"] or p["port"] in (443, 8443)
                 or any(sid.startswith("ssl-") for sid in p["scripts"]))]


def _tls_check(script):
    """Wrap a TLS evaluator: PASS when there is no TLS service, N/A when the script gave no data."""
    def wrap(fn):
        @functools.wraps(fn)
        def run(net):
            ports = _tls_ports(net)
            if not ports:
                return _r(PASS, "No TLS service found")
            data = [p for p in ports if script in p["scripts"]]
            return fn(data, net) if data else _r(NA, f"{script} returned no data")
        return run
    return wrap


def _web_check(fn):
    """Wrap an HTTP evaluator: PASS when there is no web service, N/A when it could not be read."""
    @functools.wraps(fn)
    def run(net):
        if net.get("web") is None:
            return _r(NA, "Web probe not run")
        eps = net["web"].get("endpoints", [])
        if not eps:
            return _r(PASS, "No web service found")
        up = [ep for ep in eps if ep.get("reachable")]
        if not up:
            return _r(NA, "No HTTP answer from port " + ", ".join(str(ep["port"]) for ep in eps))
        return fn(up)
    return run


@_tls_check("ssl-enum-ciphers")
def web_tls_old(ports, _net):
    bad = []
    for p in ports:
        out = p["scripts"]["ssl-enum-ciphers"]
        old = [v for v in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1") if re.search(r"^\s*" + re.escape(v) + r":", out, re.M)]
        if old:
            bad.append(f"{p['port']}/tcp offers {', '.join(old)}")
    if bad:
        return _r(FAIL, "; ".join(bad))
    return _r(PASS, "Only TLS 1.2 / 1.3 offered")


@_tls_check("ssl-enum-ciphers")
def web_tls_ciphers(ports, _net):
    bad, graded = [], False
    for p in ports:
        out = p["scripts"]["ssl-enum-ciphers"]
        m = re.search(r"least strength:\s*([A-F])\b", out)
        grade = m.group(1) if m else None
        graded = graded or bool(grade)
        warns = sorted(set(w.strip() for w in re.findall(r"(?:64-bit block cipher.*|.*SWEET32.*|.*RC4.*|Broken cipher.*|.*NULL cipher.*)", out)))
        if (grade and grade in "CDEF") or warns:
            bad.append(f"{p['port']}/tcp least strength {grade or '?'}" + (f" ({'; '.join(warns)[:160]})" if warns else ""))
    if bad:
        return _r(FAIL, "; ".join(bad))
    if not graded:
        return _r(NA, "ssl-enum-ciphers did not grade the cipher suites")
    return _r(PASS, "Cipher suites graded A/B")


def web_tls_dh(net):
    ports = _tls_ports(net)
    if not ports:
        return _r(PASS, "No TLS service found")
    # ssl-dh-params only reports weak groups, so another ssl script has to show that TLS was examined
    if not any(sid.startswith("ssl-") for p in ports for sid in p["scripts"]):
        return _r(NA, "No TLS data returned by nmap")
    hits = [p for p in ports if re.search(r"State:\s*VULNERABLE", p["scripts"].get("ssl-dh-params", ""))]
    if hits:
        bits = re.findall(r"Modulus Length:\s*(\d+)", hits[0]["scripts"]["ssl-dh-params"])
        return _r(FAIL, f"Weak Diffie-Hellman group on {', '.join(str(p['port']) for p in hits)}/tcp"
                        + (f" ({min(map(int, bits))}-bit, LOGJAM)" if bits else " (LOGJAM)"))
    return _r(PASS, "No weak DH groups reported by ssl-dh-params")


@_tls_check("ssl-cert")
def web_tls_cert(ports, net):
    # Judge expiry on the day of the scan, so an old scan file always gives the same result
    day = dt.date.fromisoformat(net["scanned_at"][:10]) if net.get("scanned_at") else dt.date.today()
    problems, sev = [], "low"
    for p in ports:
        out = p["scripts"]["ssl-cert"]
        subj = re.search(r"Subject:\s*(.+)", out)
        iss = re.search(r"Issuer:\s*(.+)", out)
        sig = re.search(r"Signature Algorithm:\s*(\S+)", out)
        bits = re.search(r"Public Key bits:\s*(\d+)", out)
        ktype = re.search(r"Public Key type:\s*(\S+)", out)
        nva = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", out)
        pr = []
        if sig and re.search(r"md5|sha1", sig.group(1), re.I):
            pr.append(f"weak signature {sig.group(1)}"); sev = "medium"
        if bits and (not ktype or ktype.group(1).lower() == "rsa") and int(bits.group(1)) < 2048:
            pr.append(f"{bits.group(1)}-bit RSA key"); sev = "medium"
        if nva and dt.date.fromisoformat(nva.group(1)) < day:
            pr.append(f"expired {nva.group(1)}"); sev = "medium"
        if subj and iss and subj.group(1).strip() == iss.group(1).strip():
            pr.append("self-signed")
        if pr:
            problems.append(f"{p['port']}/tcp: " + ", ".join(pr))
    if problems:
        return _r(FAIL, "; ".join(problems), sev)
    return _r(PASS, "Certificate uses a strong key and signature and is in date")


@_web_check
def web_headers(eps):
    bad = []
    for ep in eps:
        if ep.get("redirect_to_https"):
            continue                              # serves no page of its own
        h = ep["headers"]
        csp = h.get("content-security-policy", "")
        miss = []
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            miss.append("X-Frame-Options")
        if h.get("x-content-type-options", "").lower() != "nosniff":
            miss.append("X-Content-Type-Options")
        if not csp:
            miss.append("Content-Security-Policy")
        if ep["scheme"] == "https" and "strict-transport-security" not in h:
            miss.append("Strict-Transport-Security")
        if miss:
            bad.append(f"{ep['scheme']}:{ep['port']} missing {', '.join(miss)}")
    if bad:
        return _r(FAIL, "; ".join(bad))
    return _r(PASS, "Core security headers present")


@_web_check
def web_banner(eps):
    leaks = set()
    for ep in eps:
        srv = ep["headers"].get("server", "")
        pw = ep["headers"].get("x-powered-by", "")
        if re.search(r"\d", srv):
            leaks.add(f"Server: {srv}")
        if pw:
            leaks.add(f"X-Powered-By: {pw}")
    if leaks:
        return _r(FAIL, "; ".join(sorted(leaks)))
    return _r(PASS, "No software versions in HTTP headers")


@_web_check
def web_methods(eps):
    bad, sev = [], "low"
    for ep in eps:
        if ep.get("trace_enabled"):
            bad.append(f"{ep['scheme']}:{ep['port']} answers TRACE")
        allow = [m.strip().upper() for m in (ep.get("allow") or "").split(",")]
        risky = [m for m in ("PUT", "DELETE") if m in allow]
        if risky:
            bad.append(f"{ep['scheme']}:{ep['port']} advertises {', '.join(risky)}"); sev = "high"
    if bad:
        return _r(FAIL, "; ".join(bad), sev)
    return _r(PASS, "TRACE disabled, no PUT/DELETE advertised")


@_web_check
def web_exposed(eps):
    items, sevs = [], []
    for ep in eps:
        for x in ep.get("exposed", []):
            items.append(f"{ep['scheme']}:{ep['port']}{x['path']} ({x['what']})")
            sevs.append(x["severity"])
    if items:
        return _r(FAIL, "; ".join(items), min(sevs, key=SEVERITY_ORDER.get))
    return _r(PASS, "No sensitive files or admin pages found")


@_web_check
def web_listing(eps):
    hits = [f"{ep['scheme']}:{ep['port']}{p}" for ep in eps for p in ep.get("listings", [])]
    if hits:
        return _r(FAIL, "Directory listing enabled: " + ", ".join(hits))
    return _r(PASS, "No directory listings found")


# ---------------------------------------------------------------- host evaluators
def _flag(key, good, bad_msg, good_msg):
    def fn(a):
        v = a.get(key)
        if v is None:
            return _r(NA, f"'{key}' not collected (run audit as Administrator)")
        return _r(PASS, good_msg) if v == good else _r(FAIL, bad_msg)
    return fn


def host_fw(a):
    fw = a.get("Firewall")
    if not fw:
        return _r(NA, "Firewall profiles not collected")
    off = [p["Name"] for p in fw if not p.get("Enabled")]
    return _r(FAIL, "Firewall OFF for: " + ", ".join(off)) if off else _r(PASS, "Firewall on for all profiles")


def host_av(a):
    d = a.get("Defender")
    if not d:
        return _r(NA, "Defender status unavailable (third-party AV?)")
    if not d.get("RealTimeProtectionEnabled") or not d.get("AntivirusEnabled"):
        return _r(FAIL, "Defender real-time protection is OFF")
    return _r(PASS, "Defender real-time protection on")


def host_avsig(a):
    d = a.get("Defender")
    if not d or d.get("SignatureAgeDays") is None:
        return _r(NA, "Signature age unavailable")
    age = d["SignatureAgeDays"]
    return _r(FAIL, f"Signatures are {age} days old") if age > 7 else _r(PASS, f"Signatures {age} day(s) old")


def host_updates(a):
    days = a.get("LastHotfixDays")
    if days is None:
        return _r(NA, "Hotfix history unavailable")
    hid = a.get("LastHotfixId") or "?"
    if days > 30:
        return _r(FAIL, f"Last update ({hid}) installed {days} days ago")
    return _r(PASS, f"Last update ({hid}) {days} day(s) ago")


def host_rdp_nla(a):
    if a.get("RDPEnabled") is False:
        return _r(PASS, "RDP disabled")
    if a.get("RDPEnabled") is None or a.get("RDPNLA") is None:
        return _r(NA, "RDP settings not collected")
    return _r(PASS, "RDP requires NLA") if a["RDPNLA"] else _r(FAIL, "RDP enabled WITHOUT NLA")


def host_pwlen(a):
    v = a.get("MinPasswordLength")
    if v is None:
        return _r(NA, "Password policy not collected")
    return _r(FAIL, f"Minimum password length is {v}") if v < 12 else _r(PASS, f"Minimum length {v}")


def host_lockout(a):
    v = a.get("LockoutThreshold")
    if v is None:
        return _r(NA, "Lockout policy not collected")
    return _r(FAIL, "No account lockout (unlimited guesses)") if v == 0 else _r(PASS, f"Lockout after {v} attempts")


def host_admins(a):
    v = a.get("LocalAdminCount")
    if v is None:
        return _r(NA, "Admin group not collected")
    names = ", ".join(a.get("LocalAdmins") or [])
    return _r(FAIL, f"{v} local admins: {names}") if v > 2 else _r(PASS, f"{v} local admin(s): {names}")


# ---------------------------------------------------------------- check catalogue
CHECKS = [
    # ---- network (what an attacker on the LAN sees)
    dict(id="NET-MS17010", source="network", severity="critical", fn=net_ms17010, auto_fix=True,
         title="SMB remote code execution (MS17-010 / EternalBlue)", attack="T1210",
         why="Unauthenticated remote code execution as SYSTEM; used by WannaCry and NotPetya.",
         fix=["Install the latest cumulative update (Settings > Windows Update).",
              "Disable SMBv1 (win_harden.ps1 does this) to remove the vulnerable code path."]),
    dict(id="NET-SMB1", source="network", severity="high", fn=net_smb1, auto_fix=True,
         title="SMBv1 offered to the network", attack="T1210",
         why="SMBv1 is obsolete, has no modern protections and is the target of several wormable exploits.",
         fix=["PowerShell (admin): Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
              "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart, then reboot."]),
    dict(id="NET-SMBSIGN", source="network", severity="medium", fn=net_smbsign, auto_fix=True,
         title="SMB signing not required", attack="T1557.001",
         why="Allows NTLM relay / man-in-the-middle attacks against SMB sessions (e.g. ntlmrelayx).",
         fix=["Set-SmbServerConfiguration -RequireSecuritySignature $true -Force"]),
    dict(id="NET-RDP-NLA", source="network", severity="high", fn=net_rdp_nla, auto_fix=True,
         title="RDP accepts connections without NLA", attack="T1021.001",
         why="Without Network Level Authentication the login screen is exposed pre-auth (BlueKeep-class bugs, easier brute force).",
         fix=["System Properties > Remote > tick 'Allow connections only from computers running Remote Desktop with NLA'.",
              "Or registry: ...\\WinStations\\RDP-Tcp UserAuthentication = 1"]),
    dict(id="NET-RDP", source="network", severity="medium", fn=net_rdp_exposed, auto_fix=True,
         title="RDP exposed to the network", attack="T1021.001",
         why="RDP is a top initial-access vector for ransomware via password spraying.",
         fix=["Disable RDP if unused, or restrict the 'Remote Desktop' firewall rule to a single admin IP.",
              "win_harden.ps1 -Only NET-RDP disables it (not included in -All)."]),
    dict(id="NET-WINRM-HTTP", source="network", severity="medium", fn=net_winrm_http, auto_fix=True,
         title="WinRM over HTTP reachable", attack="T1021.006",
         why="Remote PowerShell endpoint usable for lateral movement once any credential is stolen.",
         fix=["Disable-PSRemoting -Force; Stop-Service WinRM; Set-Service WinRM -StartupType Disabled",
              "If needed, use HTTPS (5986) and restrict by firewall."]),
    dict(id="NET-CLEARTEXT", source="network", severity="high", fn=net_cleartext, auto_fix=False,
         title="Cleartext remote services (FTP/Telnet)", attack="T1040",
         why="Credentials travel unencrypted and can be sniffed on the network.",
         fix=["Uninstall Telnet Server / IIS FTP (Windows Features) or the third-party server.",
              "Use SSH/SFTP instead."]),
    dict(id="NET-FTP-ANON", source="network", severity="critical", fn=net_ftp_anon, auto_fix=False,
         title="Anonymous FTP login allowed", attack="T1078",
         why="Anyone can read (and possibly write) files without a password.",
         fix=["Disable anonymous authentication in the FTP server, or remove the FTP service."]),
    dict(id="NET-VNC", source="network", severity="high", fn=net_vnc, auto_fix=False,
         title="VNC remote desktop exposed", attack="T1021.005",
         why="VNC often uses weak/no passwords and unencrypted sessions.",
         fix=["Uninstall or stop the VNC server, or tunnel it through SSH/VPN only."]),
    dict(id="NET-NETBIOS", source="network", severity="low", fn=net_netbios, auto_fix=True,
         title="NetBIOS over TCP/IP enabled", attack="T1557.001",
         why="Leaks host/user info and enables NBT-NS poisoning (Responder).",
         fix=["Adapter > IPv4 > Advanced > WINS > Disable NetBIOS over TCP/IP."]),
    dict(id="NET-HTTP", source="network", severity="low", fn=net_http_cleartext, auto_fix=False,
         title="Web service without HTTPS", attack="T1040",
         why="Traffic and any logins can be intercepted.",
         fix=["Enable TLS on the web server or stop the service if not needed."]),
    dict(id="NET-SURFACE", source="network", severity="low", fn=net_attack_surface, auto_fix=False,
         title="Large network attack surface", attack="T1046",
         why="Every listening service is something an attacker can probe.",
         fix=["Review open ports (netstat -ano) and stop/uninstall services you don't need.",
              "Keep the Windows Firewall on (HOST-FW)."]),
    dict(id="NET-CVE", source="network", severity="high", fn=net_known_cves, auto_fix=False,
         title="Services with known high-severity CVEs", attack="T1190",
         why="Detected software versions match public vulnerabilities.",
         fix=["Update or remove the listed software; re-scan to confirm."]),
    dict(id="NET-VULNSCRIPTS", source="network", severity="high", fn=net_other_vuln_scripts, auto_fix=False,
         title="Other NSE vulnerability findings", attack="T1210",
         why="Nmap vuln scripts confirmed an additional weakness.",
         fix=["Look up each script name on nmap.org/nsedoc and apply the vendor patch."]),

    # ---- web / TLS (web servers such as Apache/XAMPP or IIS)
    dict(id="WEB-TLS-OLD", source="web", severity="high", fn=web_tls_old, auto_fix=False,
         title="Outdated SSL/TLS versions enabled", attack="T1557",
         why="SSLv3 / TLS 1.0 / TLS 1.1 have known weaknesses (POODLE, BEAST) and allow downgrade attacks.",
         fix=["Apache (XAMPP: C:\\xampp\\apache\\conf\\extra\\httpd-ssl.conf): SSLProtocol -all +TLSv1.2 +TLSv1.3",
              "IIS: disable SSL 3.0 / TLS 1.0 / TLS 1.1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols (or use IIS Crypto).",
              "Restart the web server and re-scan."]),
    dict(id="WEB-TLS-CIPHERS", source="web", severity="medium", fn=web_tls_ciphers, auto_fix=False,
         title="Weak TLS cipher suites", attack="T1557",
         why="Weak or legacy ciphers (64-bit block ciphers, RC4, CBC with SHA1) let attackers decrypt or tamper with traffic.",
         fix=["Apache: SSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!IDEA:!SEED:!CAMELLIA:!RC4 and SSLHonorCipherOrder on",
              "Prefer ECDHE + AES-GCM / CHACHA20 suites; re-scan until 'least strength' is A."]),
    dict(id="WEB-TLS-DH", source="web", severity="high", fn=web_tls_dh, auto_fix=False,
         title="Weak Diffie-Hellman key exchange (LOGJAM)", attack="T1557",
         why="1024-bit DH groups can be broken by well-resourced attackers, allowing TLS downgrade and decryption.",
         fix=["Generate a strong group: openssl dhparam -out dh2048.pem 2048",
              "Apache: SSLOpenSSLConfCmd DHParameters \"conf/ssl.crt/dh2048.pem\" (or remove DHE suites and use ECDHE only)."]),
    dict(id="WEB-TLS-CERT", source="web", severity="medium", fn=web_tls_cert, auto_fix=False,
         title="Weak or untrusted TLS certificate", attack="T1557",
         why="SHA1 signatures, short RSA keys and expired certificates weaken TLS; self-signed certificates train users to ignore warnings.",
         fix=["Create a new certificate: openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes -keyout server.key -out server.crt",
              "Point SSLCertificateFile / SSLCertificateKeyFile at the new files and restart Apache.",
              "For a real site use a CA-signed certificate (e.g. Let's Encrypt). Self-signed alone is reported as low."]),
    dict(id="WEB-HEADERS", source="web", severity="medium", fn=web_headers, auto_fix=False,
         title="Missing HTTP security headers", attack="T1189",
         why="Without these headers browsers allow clickjacking, MIME sniffing and injected scripts.",
         fix=["Apache httpd.conf (mod_headers enabled):",
              "Header always set X-Frame-Options \"SAMEORIGIN\"",
              "Header always set X-Content-Type-Options \"nosniff\"",
              "Header always set Content-Security-Policy \"default-src 'self'\"",
              "On HTTPS: Header always set Strict-Transport-Security \"max-age=31536000\""]),
    dict(id="WEB-BANNER", source="web", severity="low", fn=web_banner, auto_fix=False,
         title="Web server reveals software versions", attack="T1592.002",
         why="Exact versions (Apache/PHP/OpenSSL) let attackers look up matching exploits instantly.",
         fix=["Apache httpd.conf: ServerTokens Prod and ServerSignature Off",
              "php.ini: expose_php = Off",
              "Keep the software itself updated; hiding versions is not a substitute for patching."]),
    dict(id="WEB-METHODS", source="web", severity="low", fn=web_methods, auto_fix=False,
         title="Risky HTTP methods enabled (TRACE / PUT / DELETE)", attack="T1505.003",
         why="TRACE enables cross-site tracing; PUT/DELETE can let attackers upload a web shell or delete files.",
         fix=["Apache httpd.conf: TraceEnable Off",
              "Restrict methods: <LimitExcept GET POST HEAD> Require all denied </LimitExcept>"]),
    dict(id="WEB-EXPOSED", source="web", severity="medium", fn=web_exposed, auto_fix=False,
         title="Sensitive files or admin pages exposed", attack="T1592",
         why="phpinfo(), server-status, .git, .env and admin panels hand attackers configuration details, source code or credentials.",
         fix=["Delete test/debug files (e.g. phpinfo.php) from the web root.",
              "Restrict server-status / server-info / phpMyAdmin to localhost (Require local).",
              "Never deploy .git or .env inside the web root."]),
    dict(id="WEB-DIRLIST", source="web", severity="medium", fn=web_listing, auto_fix=False,
         title="Directory listing enabled", attack="T1083",
         why="Anyone can browse folder contents and find backups, uploads or scripts.",
         fix=["Apache: in the <Directory> block change 'Options Indexes ...' to 'Options -Indexes'."]),

    # ---- host (configuration seen from inside Windows)
    dict(id="HOST-FW", source="host", severity="high", fn=host_fw, auto_fix=True,
         title="Windows Firewall disabled", attack="T1562.004",
         why="All listening services are exposed to the network.",
         fix=["Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"]),
    dict(id="HOST-AV", source="host", severity="high", fn=host_av, auto_fix=True,
         title="Antivirus real-time protection off", attack="T1562.001",
         why="Malware runs without being blocked or detected.",
         fix=["Windows Security > Virus & threat protection > turn Real-time protection on.",
              "Set-MpPreference -DisableRealtimeMonitoring $false"]),
    dict(id="HOST-AVSIG", source="host", severity="medium", fn=host_avsig, auto_fix=True,
         title="Antivirus signatures out of date", attack="T1562.001",
         why="New malware families are not recognised.",
         fix=["Update-MpSignature"]),
    dict(id="HOST-UPDATES", source="host", severity="high", fn=host_updates, auto_fix=False,
         title="Windows updates missing (>30 days)", attack="T1068",
         why="Unpatched systems carry known, publicly exploited bugs.",
         fix=["Settings > Windows Update > Check for updates; install all and reboot."]),
    dict(id="HOST-SMB1", source="host", severity="high", fn=_flag("SMB1Enabled", False, "SMBv1 server enabled", "SMBv1 disabled"),
         auto_fix=True, title="SMBv1 enabled on host", attack="T1210",
         why="Same as NET-SMB1, confirmed from inside the OS.",
         fix=["Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"]),
    dict(id="HOST-SMBSIGN", source="host", severity="medium",
         fn=_flag("SMBSigningRequired", True, "SMB server does not require signing", "SMB signing required"),
         auto_fix=True, title="SMB signing not required (host config)", attack="T1557.001",
         why="Same as NET-SMBSIGN, confirmed from inside the OS.",
         fix=["Set-SmbServerConfiguration -RequireSecuritySignature $true -Force"]),
    dict(id="HOST-UAC", source="host", severity="high", fn=_flag("UACEnabled", True, "UAC disabled (EnableLUA=0)", "UAC enabled"),
         auto_fix=True, title="User Account Control disabled", attack="T1548.002",
         why="Every program runs with full admin rights; malware gets instant privilege.",
         fix=["Registry HKLM\\...\\Policies\\System EnableLUA = 1, then reboot."]),
    dict(id="HOST-RDP-NLA", source="host", severity="high", fn=host_rdp_nla, auto_fix=True,
         title="RDP enabled without NLA (host config)", attack="T1021.001",
         why="Same as NET-RDP-NLA, confirmed in registry.",
         fix=["Registry ...\\WinStations\\RDP-Tcp UserAuthentication = 1"]),
    dict(id="HOST-GUEST", source="host", severity="medium", fn=_flag("GuestEnabled", False, "Guest account enabled", "Guest disabled"),
         auto_fix=True, title="Guest account enabled", attack="T1078.001",
         why="Default account usable without a real identity.",
         fix=["Disable-LocalUser -Name Guest"]),
    dict(id="HOST-PWLEN", source="host", severity="medium", fn=host_pwlen, auto_fix=True,
         title="Weak password length policy", attack="T1110",
         why="Short passwords are cracked or guessed quickly.",
         fix=["net accounts /minpwlen:12"]),
    dict(id="HOST-LOCKOUT", source="host", severity="medium", fn=host_lockout, auto_fix=True,
         title="No account lockout policy", attack="T1110",
         why="Attackers can brute-force passwords (e.g. over SMB/RDP) forever.",
         fix=["net accounts /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15"]),
    dict(id="HOST-LLMNR", source="host", severity="medium", fn=_flag("LLMNRDisabled", True, "LLMNR enabled", "LLMNR disabled by policy"),
         auto_fix=True, title="LLMNR name resolution enabled", attack="T1557.001",
         why="Responder can poison LLMNR replies and capture NTLMv2 hashes.",
         fix=["Policy: HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient EnableMulticast = 0"]),
    dict(id="HOST-AUTORUN", source="host", severity="low", fn=_flag("AutoRunDisabled", True, "AutoRun not fully disabled", "AutoRun disabled"),
         auto_fix=True, title="AutoRun not disabled for all drives", attack="T1091",
         why="Removable media can launch code automatically.",
         fix=["Registry ...\\Policies\\Explorer NoDriveTypeAutoRun = 255"]),
    dict(id="HOST-PS2", source="host", severity="low", fn=_flag("PSv2Enabled", False, "PowerShell v2 engine installed", "PowerShell v2 removed"),
         auto_fix=True, title="PowerShell v2 enabled (logging bypass)", attack="T1059.001",
         why="Attackers downgrade to v2 to evade AMSI and script logging.",
         fix=["Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart"]),
    dict(id="HOST-PSLOG", source="host", severity="low", fn=_flag("ScriptBlockLogging", True, "Script block logging off", "Script block logging on"),
         auto_fix=True, title="PowerShell script block logging off", attack="T1059.001",
         why="SOC loses visibility of malicious PowerShell (Event ID 4104).",
         fix=["Policy: ...\\PowerShell\\ScriptBlockLogging EnableScriptBlockLogging = 1"]),
    dict(id="HOST-AUDIT", source="host", severity="low", fn=_flag("LogonAuditing", True, "Logon success/failure not both audited", "Logon auditing on"),
         auto_fix=True, title="Logon auditing incomplete", attack="T1110",
         why="Brute-force and suspicious logons (Event 4624/4625) aren't recorded for the SOC.",
         fix=['auditpol /set /subcategory:"Logon" /success:enable /failure:enable']),
    dict(id="HOST-BITLOCKER", source="host", severity="medium", fn=_flag("BitLockerOn", True, "System drive not encrypted", "BitLocker on"),
         auto_fix=False, title="System drive not encrypted", attack="T1005",
         why="Disk contents are readable if the device (or VM disk file) is stolen.",
         fix=["Enable BitLocker (Control Panel > BitLocker Drive Encryption). Needs a TPM; VMs need a virtual TPM added in the hypervisor settings."]),
    dict(id="HOST-ADMINS", source="host", severity="low", fn=host_admins, auto_fix=False,
         title="Too many local administrators", attack="T1078.003",
         why="More admin accounts = more credentials that give full control.",
         fix=["Remove unneeded users from the local Administrators group (lusrmgr.msc)."]),
]


def evaluate(net, audit):
    """Run every check. net/audit may be None (=> that source is N/A)."""
    silent = bool(net) and not net.get("answered", True)
    results = []
    for c in CHECKS:
        if c["source"] == "host":
            res = c["fn"](audit) if audit else _r(NA, "No host audit supplied (run win_audit.ps1)")
        elif not net:
            res = _r(NA, "No network scan data")
        elif silent:
            res = _r(NA, "Target never answered: firewalled, switched off or wrong address")
        else:
            res = c["fn"](net)
        row = {k: v for k, v in c.items() if k != "fn"}
        row.update(res)
        results.append(row)
    results.sort(key=lambda r: (r["status"] != FAIL, SEVERITY_ORDER[r["severity"]], r["id"]))
    return results


def auto_ids(results):
    """IDs of the failed checks that the one-shot hardening command fixes."""
    return [r["id"] for r in results if r["status"] == FAIL and r["auto_fix"] and r["id"] not in ASK_FIRST]


def score(results, assume_fixed=False):
    fixed = auto_ids(results) if assume_fixed else ()
    total = lost = 0
    for r in results:
        if r["status"] == NA:
            continue
        w = SEVERITY_WEIGHT[r["severity"]]
        total += w
        if r["status"] == FAIL and r["id"] not in fixed:
            lost += w
    return round(100 * (total - lost) / total, 1) if total else None


def common_scores(before, after):
    """Score both scans over the checks they share. Returns (before, after, IDs only one of them evaluated)."""
    done_b, done_a = ({r["id"] for r in res if r["status"] != NA} for res in (before, after))
    shared = done_b & done_a
    return (score([r for r in before if r["id"] in shared]),
            score([r for r in after if r["id"] in shared]), sorted(done_b ^ done_a))


def grade(s):
    if s is None:
        return "?"
    for g, t in (("A", 90), ("B", 80), ("C", 70), ("D", 60)):
        if s >= t:
            return g
    return "F"
