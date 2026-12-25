"""Build/run nmap and parse its XML into a simple dict.

Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
"""
import datetime as dt
import ipaddress
import os
import re
import shlex
import shutil
import subprocess
import xml.etree.ElementTree as ET

SCRIPTS = [
    "smb-protocols", "smb2-security-mode", "smb-security-mode", "smb-vuln-ms17-010",
    "smb-os-discovery", "rdp-enum-encryption", "ftp-anon", "http-title", "ssl-cert",
    "ssl-enum-ciphers", "ssl-dh-params",          # TLS versions, cipher grades, weak DH (LOGJAM)
]
# --deep: the NSE "vuln" category, minus the scripts that can crash or exploit a service
DEEP_SCRIPTS = "vuln and not dos and not exploit"

_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*\.?")


def _ip(text):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def check_target(target):
    """Return target if it is exactly one IP address or hostname, otherwise stop.

    Ranges and lists are refused on purpose: a report describes one machine, and a typo such as
    192.168.1.0/24 would scan computers the user may not be allowed to test.
    """
    if _ip(target) or (_HOSTNAME.fullmatch(target) and not re.fullmatch(r"[\d.-]+", target)):
        return target
    raise SystemExit(f"'{target}' is not a single IP address or hostname. Scan one machine at a time.")


def is_admin():
    """True if running as root (Linux/macOS) or as Administrator (Windows)."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def build_cmd(target, xml_out, full=False, cve=False, deep=False):
    root = is_admin()
    scripts = list(SCRIPTS)
    if cve:
        scripts.append("vulners")
    if deep:
        scripts.append(DEEP_SCRIPTS)
    # Do not add --open here: nmap then leaves a machine without open ports out of the XML,
    # so a fully hardened target (the goal) could not be scored.
    cmd = ["nmap", "-Pn", "-sV", "--version-light", "-T4",
           "-sS" if root else "-sT",
           "-p-" if full else "--top-ports=1000",
           "--script", ",".join(scripts),
           "-oX", xml_out, target]
    if root:
        cmd.insert(1, "-O")
    ip = _ip(target)
    if ip and ip.version == 6:
        cmd.insert(1, "-6")
    return cmd


def run(target, xml_out, **kw):
    if not shutil.which("nmap"):
        raise SystemExit("nmap not found. Kali/Linux: sudo apt install nmap | Windows: install from https://nmap.org/download")
    cmd = build_cmd(target, xml_out, **kw)
    print("[*] Running:", shlex.join(cmd))
    if not is_admin():
        print("[!] Not root/Administrator: using TCP connect scan and no OS detection. "
              "Use sudo (Linux) or an Administrator terminal (Windows) for best results.")
    if subprocess.run(cmd).returncode != 0:
        raise SystemExit("nmap stopped with an error (see its message above).")
    return cmd


def _norm(name):
    """Comparable form of an address or hostname."""
    ip = _ip(name.split("%")[0])
    return str(ip) if ip else name.lower().rstrip(".")


def _names(host):
    """Every address and hostname nmap recorded for a host."""
    return {_norm(a.get("addr", "")) for a in host.findall("address")} | {
        _norm(n.get("name", "")) for n in host.findall("hostnames/hostname")}


def _answered(host):
    """True if the machine gave any sign of life: a reply on a port, to ARP or to ping.

    With -Pn nmap calls every address "up", so a wrong IP looks the same as a machine whose
    firewall drops everything. Callers must not count that silence as a pass.
    """
    if host.find("address[@addrtype='mac']") is not None:
        return True
    states = {s.get("state") for s in host.findall("ports/port/state") + host.findall("ports/extraports")}
    if states & {"open", "closed", "unfiltered"}:
        return True
    status = host.find("status")
    return status is not None and status.get("state") == "up" and \
        status.get("reason") not in (None, "user-set", "unknown-response", "no-response")


def parse(xml_path, target=None):
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as err:
        raise SystemExit(f"Could not read the nmap XML {xml_path}: {err}")
    hosts = root.findall("host")
    h = next((x for x in hosts if target is None or _norm(target) in _names(x)), None)
    if h is None:
        if hosts:
            raise SystemExit(f"{target} is not in {xml_path}, which covers: {', '.join(sorted(_names(hosts[0])))}")
        raise SystemExit(f"{target} did not answer. It may be switched off, or the address may be wrong.")
    started = root.get("start", "")
    net = {
        "target": next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), target),
        "answered": _answered(h),
        "scanned_at": dt.datetime.fromtimestamp(int(started)).strftime("%Y-%m-%d %H:%M:%S") if started.isdigit() else None,
        "os": None, "ports": [], "hostscripts": {},
    }
    om = h.find("os/osmatch")
    if om is not None:
        net["os"] = f"{om.get('name')} ({om.get('accuracy')}%)"
    for p in h.findall("ports/port"):
        svc = p.find("service")
        state = p.find("state")
        net["ports"].append({
            "port": int(p.get("portid")), "proto": p.get("protocol"),
            "state": state.get("state") if state is not None else "unknown",
            "service": svc.get("name", "") if svc is not None else "",
            "tunnel": svc.get("tunnel", "") if svc is not None else "",
            "product": " ".join(filter(None, [svc.get("product"), svc.get("version")])) if svc is not None else "",
            "scripts": {s.get("id"): s.get("output", "") for s in p.findall("script")},
        })
    for s in h.findall("hostscript/script"):
        net["hostscripts"][s.get("id")] = s.get("output", "")
    if not net["os"] and "smb-os-discovery" in net["hostscripts"]:
        for line in net["hostscripts"]["smb-os-discovery"].splitlines():
            if "OS:" in line:
                net["os"] = line.split("OS:", 1)[1].strip()
    return net
