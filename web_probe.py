"""Lightweight web probe (Python standard library only).

For every web service nmap found, this collects:
  - the response headers of "/"           -> security headers, version banners
  - whether the TRACE method is answered  -> cross-site tracing
  - the Allow header from OPTIONS         -> PUT / DELETE advertised
  - a short list of sensitive paths       -> phpinfo, server-status, phpMyAdmin, .git, .env, directory listings

A path is only reported if the response *content* matches a signature that the server's answer to a
made-up address does not match. "Soft 404" pages that return 200 for everything are therefore ignored.

Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
"""
import http.client
import re
import ssl
import uuid
from urllib.parse import urljoin, urlsplit

WEB_PORTS = {80, 443, 8000, 8008, 8080, 8443, 8888}
TLS_PORTS = {443, 8443}
# WinRM / WSD (Microsoft HTTPAPI) are covered by other checks
SKIP_PORTS = {5357, 5985, 5986, 47001}
NOT_WEB = {"msrpc", "ncacn_http", "microsoft-ds", "netbios-ssn", "ms-wbt-server"}

# (path, description, regex that must appear in the body, severity)
SENSITIVE_PATHS = [
    ("/phpinfo.php", "phpinfo() page (full server/PHP configuration)", r"PHP Version|phpinfo\(\)", "medium"),
    ("/info.php", "phpinfo() page (full server/PHP configuration)", r"PHP Version|phpinfo\(\)", "medium"),
    ("/dashboard/phpinfo.php", "phpinfo() page (full server/PHP configuration)", r"PHP Version|phpinfo\(\)", "medium"),
    ("/server-status", "Apache server-status (live requests, client IPs)", r"Apache Server Status", "medium"),
    ("/server-info", "Apache server-info (full module configuration)", r"Apache Server Information", "medium"),
    ("/phpmyadmin/", "phpMyAdmin database admin panel reachable", r"phpMyAdmin", "high"),
    ("/.git/HEAD", "Git repository exposed (source code download)", r"^ref: refs/", "high"),
    ("/.env", "Environment file exposed (credentials/keys)",
     r"^\s*(?:export\s+)?\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|APP_KEY)\w*\s*=", "high"),
    ("/webalizer/", "Webalizer statistics exposed", r"Webalizer", "low"),
]
LISTING_PATHS = ["/", "/img/", "/images/", "/uploads/", "/backup/", "/files/"]
# Apache / nginx, Python, IIS sub-folder, IIS root
LISTING_RE = (r"<title>\s*Index of /|<title>\s*Directory listing for /"
              r"|\[To Parent Directory\]|<h1>[^<]* - /[^<]*</h1>\s*<hr>")

REDIRECTS = (301, 302, 303, 307, 308)
TIMEOUT = 6
MAX_BODY = 200_000


def web_endpoints(net):
    """Pick (port, scheme) pairs for every open web service in the parsed nmap data."""
    eps = []
    for p in net.get("ports", []):
        svc = (p.get("service") or "").lower()
        if p["state"] != "open" or p["proto"] != "tcp" or p["port"] in SKIP_PORTS or svc in NOT_WEB:
            continue
        if "http" in svc or p["port"] in WEB_PORTS:
            https = (p.get("tunnel") or "").lower() == "ssl" or "https" in svc or "ssl" in svc or p["port"] in TLS_PORTS
            eps.append((p["port"], "https" if https else "http"))
    return eps


def _tls_context():
    """Accept any certificate and old TLS versions: weak servers are the ones worth looking at."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE              # lab servers use self-signed certificates
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass                                     # TLS library without security levels
    return ctx


def _request(host, port, scheme, method, path):
    """Return (status, headers{lowercase: value}, body_text) or None on network error."""
    try:
        if scheme == "https":
            c = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=_tls_context())
        else:
            c = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
        try:
            c.request(method, path, headers={"User-Agent": "Scan2Secure", "Connection": "close"})
            r = c.getresponse()
            body = r.read(MAX_BODY).decode("utf-8", "ignore")
            return r.status, {k.lower(): v for k, v in r.getheaders()}, body
        finally:
            c.close()
    except (OSError, ValueError, http.client.HTTPException):
        return None


def _local_redirect(base, location):
    """Path of a redirect that stays on the same server (absolute or relative URL), else None."""
    try:
        here, there = urlsplit(base), urlsplit(urljoin(base, location))
        port = there.port or (443 if there.scheme == "https" else 80)
        if (there.scheme, there.hostname, port) != (here.scheme, here.hostname, here.port):
            return None
    except ValueError:
        return None
    return (there.path or "/") + (f"?{there.query}" if there.query else "")


def probe(host, net):
    """Probe every web endpoint. Returns a JSON-serialisable dict stored in result.json."""
    out = {"endpoints": []}
    for port, scheme in web_endpoints(net):
        base = f"{scheme}://{f'[{host}]' if ':' in host else host}:{port}/"
        ep = {"port": port, "scheme": scheme, "url": base,
              "reachable": False, "status": None, "headers": {}, "redirect_to_https": False,
              "trace_enabled": False, "allow": "", "exposed": [], "listings": []}
        out["endpoints"].append(ep)

        def get(path, method="GET"):
            return _request(host, port, scheme, method, path)

        first = get("/")
        if first is None:
            continue
        status, hdrs, _ = first
        ep.update(reachable=True, status=status, headers=hdrs)
        if status in REDIRECTS:
            loc = hdrs.get("location", "")
            ep["redirect_to_https"] = scheme == "http" and loc.lower().startswith("https://")
            # follow one redirect on the same server (XAMPP: "/" -> "http://host/dashboard/") for the header checks
            path = _local_redirect(base, loc)
            page = get(path) if path else None
            if page and page[0] == 200:
                ep["headers"] = page[1]

        tr = get("/", "TRACE")
        ep["trace_enabled"] = bool(tr and tr[0] == 200 and "TRACE / HTTP" in tr[2])
        op = get("/", "OPTIONS")
        if op:
            ep["allow"] = op[1].get("allow", "")

        # What does this server say about an address that cannot exist?
        missing = get(f"/scan2secure-{uuid.uuid4().hex}")
        catch_all = missing[2] if missing and missing[0] == 200 else ""

        def shows(path, signature):
            r = get(path)
            return bool(r and r[0] == 200 and re.search(signature, r[2], re.I | re.M)
                        and not re.search(signature, catch_all, re.I | re.M))

        ep["exposed"] = [{"path": path, "what": what, "severity": sev}
                         for path, what, sig, sev in SENSITIVE_PATHS if shows(path, sig)]
        ep["listings"] = [path for path in LISTING_PATHS if shows(path, LISTING_RE)]
    return out
