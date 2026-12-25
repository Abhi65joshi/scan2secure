"""Tests for Scan2Secure. Run with: python -m unittest discover -s tests

Everything runs offline against sample data and small local web servers; nothing is scanned.

Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
"""
import contextlib
import http.client
import http.server
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import checks
import nmap_runner
import report
import scan2secure
import web_probe
from checks import FAIL, NA, PASS


def sample(name):
    return os.path.join(ROOT, "samples", name)


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def port(number, service="", tunnel="", state="open", **scripts):
    return {"port": number, "proto": "tcp", "state": state, "service": service, "tunnel": tunnel, "product": "",
            "scripts": {k.replace("_", "-"): v for k, v in scripts.items()}}


def network(*ports, **extra):
    return {"target": "10.0.0.5", "answered": True, "ports": list(ports), "hostscripts": {}, "web": {"endpoints": []}, **extra}


def status(net, check_id, audit=None):
    row = next(r for r in checks.evaluate(net, audit) if r["id"] == check_id)
    return row["status"], row["evidence"]


def parse_xml(text, target=None):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "nmap.xml")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return nmap_runner.parse(path, target)


def host_xml(ports, status_reason="user-set", extra=""):
    return (f'<nmaprun start="1764000000"><host><status state="up" reason="{status_reason}"/>'
            f'<address addr="10.0.0.5" addrtype="ipv4"/>{extra}'
            f'<hostnames><hostname name="win10-lab" type="user"/></hostnames><ports>{ports}</ports></host></nmaprun>')


CLOSED = '<extraports state="closed" count="1000"/>'
FILTERED = '<extraports state="filtered" count="1000"/>'


class CommandLine(unittest.TestCase):
    """The whole tool, run the way a user runs it."""

    def run_tool(self, *args, ok=True):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "scan2secure.py"), *args], cwd=self.dir,
                           capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode == 0, ok, p.stdout + p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        return p.stdout + p.stderr

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def scan(self, label, *more):
        return self.run_tool("scan", "-t", "192.168.56.101", "--xml", sample(f"nmap_{label}.xml"),
                             "--label", label, "-o", label, *more)

    def full(self, label):
        return self.scan(label, "--web", sample(f"web_{label}.json"), "--audit", sample(f"audit_{label}.json"))

    def test_before_after_and_compare(self):
        self.assertIn("20.4%  (grade F)", self.full("before"))
        self.assertIn("95.2%  (grade A)", self.full("after"))
        out = self.run_tool("compare", "before/result.json", "after/result.json")
        self.assertIn("change +74.8 points", out)
        self.assertNotIn("[!]", out)
        self.assertTrue(os.path.getsize(os.path.join(self.dir, "compare.html")) > 1000)

    def test_compare_warns_when_an_audit_is_missing(self):
        self.full("before")
        self.scan("after")
        self.assertIn("data in only one of the two scans", self.run_tool("compare", "before/result.json", "after/result.json"))

    def test_bad_input_gives_a_message_not_a_traceback(self):
        self.assertIn("Could not read the audit file", self.scan_fails("--audit", "missing.json"))
        self.assertIn("is not in", self.run_tool("scan", "-t", "10.9.9.9", "--xml", sample("nmap_after.xml"), ok=False))
        self.assertIn("not a Scan2Secure result", self.run_tool("compare", sample("audit_after.json"), sample("audit_after.json"), ok=False))

    def scan_fails(self, *more):
        return self.run_tool("scan", "-t", "192.168.56.101", "--xml", sample("nmap_after.xml"), *more, ok=False)

    def test_output_has_no_colour_codes_in_a_pipe(self):
        self.assertNotIn("\033[", self.full("before"))


class Target(unittest.TestCase):
    def test_accepts_one_machine(self):
        for t in ("192.168.1.50", "::1", "localhost", "win10-lab", "pc.example.org"):
            self.assertEqual(nmap_runner.check_target(t), t)

    def test_refuses_ranges_lists_and_options(self):
        for t in ("192.168.1.0/24", "192.168.1.1-50", "192.168.1.*", "10.0.0.1,2", "10.0.0.1 10.0.0.2", "-iL", "", "a b"):
            with self.assertRaises(SystemExit, msg=t):
                nmap_runner.check_target(t)


class NmapCommand(unittest.TestCase):
    def test_hosts_without_open_ports_stay_in_the_result(self):
        self.assertNotIn("--open", nmap_runner.build_cmd("10.0.0.5", "x.xml"))

    def test_ipv6(self):
        self.assertIn("-6", nmap_runner.build_cmd("fe80::1", "x.xml"))
        self.assertNotIn("-6", nmap_runner.build_cmd("10.0.0.5", "x.xml"))

    def test_deep_scan_leaves_out_harmful_scripts(self):
        cmd = nmap_runner.build_cmd("10.0.0.5", "x.xml", deep=True)
        self.assertIn("vuln and not dos and not exploit", cmd[cmd.index("--script") + 1])


class NmapResult(unittest.TestCase):
    def test_find_by_address_or_hostname(self):
        for t in ("10.0.0.5", "win10-lab", "WIN10-LAB", None):
            self.assertEqual(parse_xml(host_xml(CLOSED), t)["target"], "10.0.0.5")

    def test_hardened_machine_without_open_ports_gets_a_score(self):
        results = checks.evaluate(parse_xml(host_xml(CLOSED), "10.0.0.5"), None)
        self.assertEqual(checks.score(results), 100.0)

    def test_silence_is_not_a_pass(self):
        net = parse_xml(host_xml(FILTERED), "10.0.0.5")
        self.assertFalse(net["answered"])
        results = checks.evaluate(net, None)
        self.assertEqual({r["status"] for r in results}, {NA})
        self.assertIsNone(checks.score(results))

    def test_other_signs_of_life(self):
        mac = '<address addr="08:00:27:00:00:01" addrtype="mac"/>'
        self.assertTrue(parse_xml(host_xml(FILTERED, extra=mac))["answered"])
        self.assertTrue(parse_xml(host_xml(FILTERED, status_reason="arp-response"))["answered"])

    def test_machine_that_is_down(self):
        with self.assertRaisesRegex(SystemExit, "did not answer"):
            parse_xml("<nmaprun><runstats/></nmaprun>", "10.0.0.5")


class Catalogue(unittest.TestCase):
    """The Python checks and the PowerShell scripts have to agree with each other."""

    def test_every_check_is_complete(self):
        ids = [c["id"] for c in checks.CHECKS]
        self.assertEqual(len(ids), len(set(ids)))
        for c in checks.CHECKS:
            self.assertIn(c["severity"], checks.SEVERITY_WEIGHT, c["id"])
            self.assertRegex(c["attack"], r"^T\d{4}(\.\d{3})?$", c["id"])
            self.assertTrue(c["title"] and c["why"] and c["fix"], c["id"])

    def test_readme_states_the_right_number_of_checks(self):
        self.assertIn(f"{len(checks.CHECKS)} checks", read("README.md"))

    def test_every_automatic_fix_exists_in_the_hardening_script(self):
        in_script = set(re.findall(r"^  '((?:NET|HOST)-[A-Z0-9-]+)'\s*= @\{", read("windows", "win_harden.ps1"), re.M))
        self.assertEqual(in_script, {c["id"] for c in checks.CHECKS if c["auto_fix"]})

    def test_audit_script_collects_every_value_the_checks_read(self):
        collected = set(re.findall(r"'(\w+)'", re.search(r"\$keys = (.*?)\n\$r =", read("windows", "win_audit.ps1"), re.S).group(1)))
        with open(sample("audit_after.json"), encoding="utf-8") as f:
            in_sample = set(json.load(f)) - {"ComputerName", "OSCaption", "OSBuild", "CollectedAt", "IsAdmin"}
        self.assertEqual(collected, in_sample)
        host = [r for r in checks.evaluate(None, dict.fromkeys(collected)) if r["source"] == "host"]
        self.assertEqual({r["status"] for r in host}, {NA})

    def test_disabling_rdp_is_never_automatic(self):
        results = checks.evaluate(network(port(3389, "ms-wbt-server")), None)
        self.assertEqual(status(network(port(3389, "ms-wbt-server")), "NET-RDP")[0], FAIL)
        self.assertNotIn("NET-RDP", checks.auto_ids(results))
        self.assertLess(checks.score(results, assume_fixed=True), 100)


class NetworkChecks(unittest.TestCase):
    def test_cve_lookup_without_an_answer_is_not_a_pass(self):
        self.assertEqual(status(network(port(445), cve_lookup=True), "NET-CVE")[0], NA)

    def test_cve_severity_follows_the_highest_score(self):
        net = network(port(80, "http", vulners="CVE-2021-44790 9.8 https://x\n CVE-2022-0001 5.0 https://x"), cve_lookup=True)
        row = next(r for r in checks.evaluate(net, None) if r["id"] == "NET-CVE")
        self.assertEqual((row["status"], row["severity"]), (FAIL, "critical"))
        self.assertIn("1 CVE(s)", row["evidence"])


class TlsChecks(unittest.TestCase):
    CERT = ("Subject: commonName=pc\nIssuer: commonName=CA\nPublic Key type: rsa\nPublic Key bits: 2048\n"
            "Signature Algorithm: sha256WithRSAEncryption\nNot valid after:  2026-06-01T00:00:00")

    def test_remote_desktop_is_not_a_web_server(self):
        rdp = port(3389, "ms-wbt-server", "ssl", ssl_cert=self.CERT.replace("=CA", "=pc"), ssl_enum_ciphers="  TLSv1.0:\n  least strength: C")
        for check in ("WEB-TLS-OLD", "WEB-TLS-CIPHERS", "WEB-TLS-CERT"):
            self.assertEqual(status(network(rdp), check), (PASS, "No TLS service found"))

    def test_tls_without_data_is_not_a_pass(self):
        for check in ("WEB-TLS-OLD", "WEB-TLS-CIPHERS", "WEB-TLS-DH", "WEB-TLS-CERT"):
            self.assertEqual(status(network(port(443, "http", "ssl")), check)[0], NA, check)
        self.assertEqual(status(network(port(443, "http", "ssl", ssl_enum_ciphers="  least strength: unknown")), "WEB-TLS-CIPHERS")[0], NA)

    def test_expiry_is_judged_on_the_day_of_the_scan(self):
        p = port(443, "http", "ssl", ssl_cert=self.CERT)
        self.assertEqual(status(network(p, scanned_at="2026-05-31 10:00:00"), "WEB-TLS-CERT")[0], PASS)
        self.assertEqual(status(network(p, scanned_at="2026-06-02 10:00:00"), "WEB-TLS-CERT")[0], FAIL)


class Site(http.server.BaseHTTPRequestHandler):
    """Small web server whose behaviour each test chooses through `pages`."""
    protocol_version = "HTTP/1.0"

    def do_GET(self):
        code, headers, body = self.server.pages.get(self.path, self.server.pages.get("*", (404, {}, "")))
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k, v.replace("{host}", self.headers.get("Host", "")))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *_):
        pass


class WebProbe(unittest.TestCase):
    SAFE = {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'self'"}

    def probe(self, pages):
        site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
        site.pages = pages
        threading.Thread(target=site.serve_forever, daemon=True).start()
        self.addCleanup(site.server_close)
        self.addCleanup(site.shutdown)
        net = network(port(site.server_port, "http"))
        net["web"] = web_probe.probe("127.0.0.1", net)
        return net

    def test_page_that_answers_everything_is_not_an_exposed_file(self):
        net = self.probe({"*": (200, {}, "<html>\nclient_secret = 'example'\nphpMyAdmin <title>Index of /</title></html>")})
        self.assertEqual(status(net, "WEB-EXPOSED")[0], PASS)
        self.assertEqual(status(net, "WEB-DIRLIST")[0], PASS)

    def test_real_exposed_files_are_found(self):
        net = self.probe({"/": (200, {}, "home"), "/.env": (200, {}, "APP_ENV=prod\nDB_PASSWORD=example\n"),
                          "/uploads/": (200, {}, "<title>Index of /uploads</title>"),
                          "/files/": (200, {}, '<A HREF="/">[To Parent Directory]</A>')})
        self.assertIn("/.env", status(net, "WEB-EXPOSED")[1])
        self.assertIn("/uploads/", status(net, "WEB-DIRLIST")[1])
        self.assertIn("/files/", status(net, "WEB-DIRLIST")[1])

    def test_headers_are_read_after_a_redirect_on_the_same_server(self):
        for location in ("/dashboard/", "dashboard/", "http://{host}/dashboard/"):
            net = self.probe({"/": (302, {"Location": location}, ""), "/dashboard/": (200, self.SAFE, "ok")})
            self.assertEqual(status(net, "WEB-HEADERS")[0], PASS, location)

    def test_redirects_to_other_servers_are_not_followed(self):
        for location in ("http://example.org/", "//example.org/", "http://127.0.0.1:1/"):
            self.assertIsNone(web_probe._local_redirect("http://127.0.0.1:8080/", location))

    def test_service_that_cannot_be_read_is_not_a_pass(self):
        with mock.patch.object(web_probe, "_request", return_value=None):
            net = network(port(8443, "https"))
            net["web"] = web_probe.probe("127.0.0.1", net)
        for check in ("WEB-HEADERS", "WEB-BANNER", "WEB-METHODS", "WEB-EXPOSED", "WEB-DIRLIST"):
            self.assertEqual(status(net, check)[0], NA, check)

    def test_windows_services_are_not_probed(self):
        net = network(port(593, "ncacn_http"), port(5985, "http"), port(445, "microsoft-ds"), port(80, "http"), port(443, "http", "ssl"))
        self.assertEqual(web_probe.web_endpoints(net), [(80, "http"), (443, "https")])


class Reports(unittest.TestCase):
    def result(self, net, audit=None, **extra):
        results = checks.evaluate(net, audit)
        s = checks.score(results)
        return {"target": "10.0.0.5", "label": "t", "timestamp": "now", "score": s, "grade": checks.grade(s), "results": results,
                "projected_score": checks.score(results, assume_fixed=True), "network": net, "audit": audit, **extra}

    def test_text_from_the_target_cannot_inject_html(self):
        ep = {"port": 80, "scheme": "http", "reachable": True, "headers": {"server": "<script>alert(1)</script>"}}
        html = report.scan_report(self.result(network(port(80, "http"), web={"endpoints": [ep]})))
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>", html)

    def test_no_data_is_shown_as_na(self):
        res = self.result(network(answered=False))
        html = report.scan_report(res)
        self.assertIn("N/A", html)
        self.assertNotIn("None%", html + report.compare_report(res, res))

    def test_compare_flags_different_targets(self):
        a = self.result(network())
        self.assertIn("different targets", report.compare_notes(a, {**a, "target": "10.0.0.6"})[0])


class Receiver(unittest.TestCase):
    def test_only_accepts_an_audit_on_the_secret_path(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            out = os.path.join(d, "audit.json")
            server = scan2secure.make_receiver("127.0.0.1", 0, out, "/secret")
            self.addCleanup(server.server_close)
            good = json.dumps({"ComputerName": "PC", "Firewall": []})
            for path, body, expected in (("/", good, 404), ("/secret", "not json", 400), ("/secret", "[]", 400), ("/secret", good, 200)):
                self.assertFalse(server.done)
                t = threading.Thread(target=server.handle_request)
                t.start()
                c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
                c.request("POST", path, body)
                self.assertEqual(c.getresponse().status, expected, (path, body))
                c.close()
                t.join()
            self.assertTrue(server.done)
            with open(out, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["ComputerName"], "PC")


if __name__ == "__main__":
    unittest.main()
