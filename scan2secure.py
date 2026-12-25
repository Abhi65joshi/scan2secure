#!/usr/bin/env python3
"""
Scan2Secure - automated vulnerability assessment and hardening for Windows machines.

  python3 scan2secure.py receive --out audit_before.json          # receive win_audit.ps1 upload
  sudo python3 scan2secure.py scan -t 192.168.1.50 --audit audit_before.json --label before -o results/before
  python3 scan2secure.py compare results/before/result.json results/after/result.json

Only scan machines you own or are authorised to test.

Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
"""
import argparse
import datetime as dt
import ipaddress
import json
import os
import secrets
import shlex
import socket
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks
import nmap_runner
import report
import web_probe

__version__ = "1.0.0"


def _use_colour():
    """Colours only in a real terminal, not in files or pipes."""
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")                 # switches on colour support in older Windows consoles
    return True


C = {"critical": "\033[1;41m", "high": "\033[1;31m", "medium": "\033[1;33m", "low": "\033[1;34m",
     "ok": "\033[1;32m", "end": "\033[0m"}
if not _use_colour():
    C = dict.fromkeys(C, "")


def load_json(path, what):
    """Read a JSON object, or stop with a message that says which file is the problem."""
    try:
        with open(path, encoding="utf-8-sig") as f:
            data = json.load(f)
    except (OSError, ValueError) as err:
        raise SystemExit(f"Could not read the {what} {path}: {err}")
    if not isinstance(data, dict):
        raise SystemExit(f"{path} is not a {what}.")
    return data


def _is_loopback(target):
    try:
        return ipaddress.ip_address(target).is_loopback
    except ValueError:
        return target.lower() == "localhost"


def cmd_scan(a):
    nmap_runner.check_target(a.target)
    audit = load_json(a.audit, "audit file") if a.audit else None      # fail before a long scan, not after it
    web = load_json(a.web, "web probe file") if a.web else None
    now = dt.datetime.now()
    out = a.out or os.path.join("results", f"{a.label}_{now:%Y%m%d_%H%M%S}")
    os.makedirs(out, exist_ok=True)
    xml = a.xml
    nmap_cmd = None
    if not xml:
        xml = os.path.join(out, "nmap.xml")
        nmap_cmd = shlex.join(nmap_runner.run(a.target, xml, full=a.full, cve=a.cve, deep=a.deep))
    net = nmap_runner.parse(xml, a.target)
    net["cve_lookup"], net["deep"] = a.cve, a.deep
    net["answered"] = net["answered"] or a.assume_up
    if not net["answered"]:
        print("[!] The target did not answer on any port. Its firewall may drop everything, or it may be off or have\n"
              "    another address. Network and web checks are N/A. If you are sure it is on, add --assume-up.")
    if _is_loopback(a.target):
        print("[!] Scanning this machine via loopback: Windows Firewall does not filter 127.0.0.1, so more ports will\n"
              "    look open than an attacker on the network would see. For accurate results scan the target's\n"
              "    network IP from another device.")

    # web / TLS probe (headers, methods, sensitive files)
    if web is not None:
        net["web"] = web
    elif a.no_web or a.xml:
        net["web"] = None            # web checks become N/A (offline analysis or disabled)
    else:
        eps = web_probe.web_endpoints(net)
        if eps:
            print(f"[*] Probing {len(eps)} web service(s): " + ", ".join(f"{s}:{p}" for p, s in eps))
        net["web"] = web_probe.probe(a.target, net)
    if net["web"] is not None:
        with open(os.path.join(out, "web.json"), "w", encoding="utf-8") as f:
            json.dump(net["web"], f, indent=2)

    results = checks.evaluate(net, audit)
    res = {"target": a.target, "label": a.label, "timestamp": net["scanned_at"] or f"{now:%Y-%m-%d %H:%M:%S}",
           "score": checks.score(results), "projected_score": checks.score(results, assume_fixed=True),
           "results": results, "network": net, "audit": audit, "nmap_cmd": nmap_cmd}
    res["grade"] = checks.grade(res["score"])

    with open(os.path.join(out, "result.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write(report.scan_report(res))

    fails = [r for r in results if r["status"] == checks.FAIL]
    print(f"\n=== {res['target']} [{a.label}] ===")
    for r in fails:
        print(f"  {C[r['severity']]}{r['severity'].upper():8}{C['end']} {r['id']:15} {r['title']}\n"
              f"           -> {r['evidence']}")
    print(f"\n  Security score: {C['ok']}{report.percent(res['score'])}  (grade {res['grade']}){C['end']}")
    fixable = checks.auto_ids(results)
    if fixable:
        print(f"  Projected after auto-fix: {report.percent(res['projected_score'])}")
    if not audit:
        print("  [i] No --audit file: host checks are N/A. Run windows/win_audit.ps1 for a full score.")
    if net["web"] is None:
        print("  [i] Web probe not run: HTTP header/method/file checks are N/A (TLS checks still use nmap data).")
    if fixable:
        print(f"\n  Fix on Windows (admin PowerShell):\n    .\\win_harden.ps1 -Only {','.join(fixable)} -Apply")
    print(f"\n  Report: {os.path.join(out, 'report.html')}")


def cmd_compare(a):
    b, c = load_json(a.before, "result file"), load_json(a.after, "result file")
    for path, data in ((a.before, b), (a.after, c)):
        if "results" not in data or "score" not in data:
            raise SystemExit(f"{path} is not a Scan2Secure result.json file.")
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(report.compare_report(b, c))
    print(f"Before {report.percent(b['score'])} ({b['grade']})  ->  After {report.percent(c['score'])} ({c['grade']})"
          f"   change {report.change(b['score'], c['score'])}")
    for note in report.compare_notes(b, c):
        print("[!]", note)
    print("Report:", a.out)


def _lan_ip():
    """This computer's address on the local network (opens a socket but sends nothing)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
        except OSError:
            return "<SCANNER-IP>"


def make_receiver(bind, port, out, path):
    """HTTP server that accepts one audit file on a secret path."""
    class Handler(BaseHTTPRequestHandler):
        timeout = 15                  # a stalled client must not block the server

        def _reply(self, code, text):
            self.send_response(code)
            self.end_headers()
            self.wfile.write(text.encode() + b"\n")

        def do_POST(self):
            # Only someone who can read this terminal knows the path, so others on the network cannot send a fake audit
            if not secrets.compare_digest(self.path.encode(), path.encode()):
                return self._reply(404, "not found")
            length = self.headers.get("Content-Length", "")
            if not length.isdigit() or not 0 < int(length) <= 2_000_000:
                return self._reply(413, "bad size")
            data = self.rfile.read(int(length))
            try:
                audit = json.loads(data.decode("utf-8-sig"))
            except ValueError:
                return self._reply(400, "not JSON")
            if not isinstance(audit, dict) or "Firewall" not in audit:
                return self._reply(400, "not an audit file")
            with open(out, "wb") as f:
                f.write(data)
            self._reply(200, "saved")
            print(f"[+] Audit of {audit.get('ComputerName')} from {self.client_address[0]} saved to {out}")
            self.server.done = True

        def log_message(self, *_):
            pass

    server = HTTPServer((bind, port), Handler)
    server.done = False
    return server


def cmd_receive(a):
    path = "/" + secrets.token_hex(4)
    with make_receiver(a.bind, a.port, a.out, path) as server:
        ip = _lan_ip() if a.bind == "0.0.0.0" else a.bind
        print("[*] Waiting for the audit (Ctrl+C to stop). On the Windows target, in an Administrator PowerShell, run:\n"
              f"    .\\win_audit.ps1 -UploadUrl http://{ip}:{a.port}{path}")
        try:
            while not server.done:
                server.handle_request()
        except KeyboardInterrupt:
            print("\nStopped. No audit received.")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"Scan2Secure {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a target and build report")
    s.add_argument("-t", "--target", required=True, help="IP address or hostname of the Windows machine to assess")
    s.add_argument("--audit", help="JSON produced by windows/win_audit.ps1")
    s.add_argument("--label", default="scan", help="e.g. before / after")
    s.add_argument("-o", "--out", help="output folder")
    s.add_argument("--full", action="store_true", help="scan all 65535 ports (slower)")
    s.add_argument("--cve", action="store_true", help="vulners CVE lookup (needs internet)")
    s.add_argument("--deep", action="store_true", help="add the NSE 'vuln' category, without DoS and exploit scripts")
    s.add_argument("--assume-up", action="store_true", help="count a target that answers nothing as firewalled, not as N/A")
    s.add_argument("--xml", help="use an existing nmap XML instead of scanning")
    s.add_argument("--web", help="use saved web probe results (web.json) instead of probing")
    s.add_argument("--no-web", action="store_true", help="skip the web/TLS HTTP probe")
    s.set_defaults(func=cmd_scan)

    c = sub.add_parser("compare", help="before/after comparison report")
    c.add_argument("before"); c.add_argument("after")
    c.add_argument("-o", "--out", default="compare.html")
    c.set_defaults(func=cmd_compare)

    r = sub.add_parser("receive", help="receive audit JSON uploaded from Windows")
    r.add_argument("--out", default="audit.json")
    r.add_argument("--bind", default="0.0.0.0")
    r.add_argument("--port", type=int, default=8000)
    r.set_defaults(func=cmd_receive)

    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
