"""Self-contained HTML reports (single scan + before/after comparison).

Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
"""
from html import escape as e

from checks import FAIL, NA, PASS, SEVERITY_ORDER, auto_ids, common_scores

SEV_COLOR = {"critical": "#b3261e", "high": "#d9480f", "medium": "#c28a00", "low": "#3b6fb6"}

CSS = """
*{box-sizing:border-box}body{font-family:Segoe UI,Roboto,Arial,sans-serif;margin:0;background:#f4f5f7;color:#1d2330}
.wrap{max-width:1100px;margin:auto;padding:28px}h1{margin:0 0 4px}h2{margin-top:34px;border-bottom:2px solid #dde1e8;padding-bottom:6px}
.muted{color:#667085}.cards{display:flex;gap:16px;flex-wrap:wrap;margin-top:20px}
.card{background:#fff;border-radius:12px;padding:18px 20px;box-shadow:0 1px 3px #0001;flex:1;min-width:150px}
.big{font-size:40px;font-weight:700}.gauge{width:150px;height:150px;border-radius:50%;display:grid;place-items:center;margin:auto}
.gauge div{width:120px;height:120px;border-radius:50%;background:#fff;display:grid;place-content:center;text-align:center;line-height:1.3}
.gauge b{font-size:28px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;box-shadow:0 1px 3px #0001}
th,td{padding:9px 12px;text-align:left;border-bottom:1px solid #eef0f3;vertical-align:top;font-size:14px}th{background:#f0f2f5}
.sev{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;text-transform:uppercase}
.st-PASS{color:#1a7f37;font-weight:700}.st-FAIL{color:#b3261e;font-weight:700}.st-NA{color:#888}
details{background:#fff;border-radius:10px;margin:10px 0;box-shadow:0 1px 3px #0001;border-left:6px solid #ccc}
summary{padding:12px 16px;cursor:pointer;font-weight:600}details .body{padding:0 18px 14px}
code,pre{background:#1d2330;color:#e8eaf0;border-radius:6px;font-size:13px}code{padding:1px 5px}pre{padding:12px;overflow:auto;white-space:pre-wrap}
.up{color:#1a7f37;font-weight:700}.down{color:#b3261e;font-weight:700}
.note{background:#fff7e0;border-left:6px solid #c28a00;border-radius:10px;padding:12px 16px;margin-top:20px}
"""


def percent(s):
    return "N/A" if s is None else f"{s}%"


def change(before, after):
    return "N/A" if before is None or after is None else f"{round(after - before, 1):+} points"


def _gauge(s, label):
    v = s or 0
    col = "#1a7f37" if v >= 80 else "#c28a00" if v >= 60 else "#b3261e"
    return (f'<div class="gauge" style="background:conic-gradient({col} {v*3.6}deg,#e4e7ec 0)">'
            f'<div><b>{percent(s)}</b><span class="muted">{e(label)}</span></div></div>')


def _sev(sev):
    return f'<span class="sev" style="background:{SEV_COLOR[sev]}">{sev}</span>'


def _page(title, body):
    return f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>{e(title)}</title><style>{CSS}</style></head><body><div class='wrap'>{body}</div></body></html>"


def scan_report(res):
    R = res["results"]
    fails = [r for r in R if r["status"] == FAIL]
    counts = {s: sum(1 for r in fails if r["severity"] == s) for s in SEVERITY_ORDER}
    autofix = auto_ids(R)
    net = res.get("network") or {}
    h = [f"<h1>Scan2Secure Report &mdash; {e(res['target'])}</h1>",
         f"<div class='muted'>Label: <b>{e(res['label'])}</b> &middot; {e(res['timestamp'])} &middot; "
         f"OS: {e(str(net.get('os') or (res.get('audit') or {}).get('OSCaption') or 'unknown'))}</div>",
         "<div class='cards'>",
         f"<div class='card'>{_gauge(res['score'], 'Grade ' + res['grade'])}</div>",
         f"<div class='card'>{_gauge(res['projected_score'], 'after auto-fix')}</div>",
         "<div class='card'><div class='muted'>Open findings</div>"
         f"<div class='big'>{len(fails)}</div>" +
         "".join(f"<div>{_sev(s)} {counts[s]}</div>" for s in SEVERITY_ORDER) + "</div>",
         "<div class='card'><div class='muted'>Checks</div>"
         f"<div class='big'>{sum(r['status'] != NA for r in R)}</div>"
         f"<div class='muted'>evaluated &middot; {sum(r['status'] == NA for r in R)} N/A</div>"
         f"<div class='muted'>{len([p for p in net.get('ports', []) if p['state']=='open'])} open ports</div></div>",
         "</div>"]
    if not net.get("answered", True):
        h.append("<p class='note'>The target did not answer the network scan. Its firewall may drop everything, or it may "
                 "be off or have another address, so network and web checks are N/A and not counted.</p>")

    h.append("<h2>Findings &amp; mitigation</h2>")
    if not fails:
        h.append("<p>No failed checks. 🎉</p>")
    for r in fails:
        h.append(f"<details open style='border-left-color:{SEV_COLOR[r['severity']]}'><summary>{_sev(r['severity'])} "
                 f"&nbsp;{e(r['id'])} &mdash; {e(r['title'])}</summary><div class='body'>"
                 f"<p><b>Evidence:</b> {e(r['evidence'])}</p><p><b>Risk:</b> {e(r['why'])} "
                 f"<span class='muted'>(MITRE ATT&amp;CK {e(r['attack'])})</span></p><b>How to fix:</b><ol>" +
                 "".join(f"<li>{e(s)}</li>" for s in r["fix"]) + "</ol>" +
                 (f"<p>Automated: <code>.\\win_harden.ps1 -Only {e(r['id'])} -Apply</code></p>" if r["auto_fix"] else
                  "<p class='muted'>Manual fix required (steps above).</p>") + "</div></details>")

    if autofix:
        h.append("<h2>One-shot hardening command</h2><p>Run on the Windows machine in an <b>Administrator</b> PowerShell "
                 "(a System Restore point is created automatically; on a VM you can also take a snapshot). "
                 "Drop <code>-Apply</code> to preview.</p>"
                 f"<pre>Set-ExecutionPolicy -Scope Process Bypass -Force\n.\\win_harden.ps1 -Only {','.join(autofix)} -Apply</pre>")

    h.append("<h2>All checks</h2><table><tr><th>Status</th><th>ID</th><th>Check</th><th>Severity</th><th>Source</th><th>Evidence</th></tr>")
    for r in R:
        st = r["status"].replace("/", "")
        h.append(f"<tr><td class='st-{st}'>{r['status']}</td><td>{e(r['id'])}</td><td>{e(r['title'])}</td>"
                 f"<td>{_sev(r['severity'])}</td><td>{r['source']}</td><td>{e(r['evidence'])}</td></tr>")
    h.append("</table>")

    if net.get("ports"):
        h.append("<h2>Open ports</h2><table><tr><th>Port</th><th>Service</th><th>Product / version</th></tr>")
        for p in net["ports"]:
            if p["state"] == "open":
                h.append(f"<tr><td>{p['port']}/{p['proto']}</td><td>{e(p['service'])}</td><td>{e(p['product'])}</td></tr>")
        h.append("</table>")
    h.append("<h2>How the score works</h2><p class='muted'>Each evaluated check is weighted by severity "
             "(critical 10, high 6, medium 3, low 1). Score = weight of passed checks ÷ weight of all evaluated checks. "
             "N/A checks (data not collected) are excluded. 'After auto-fix' assumes the one-shot command above has been applied.</p>")
    if res.get("nmap_cmd"):
        h.append(f"<p class='muted'>Scan command: <code>{e(res['nmap_cmd'])}</code></p>")
    return _page(f"Scan {res['target']} {res['label']}", "".join(h))


def compare_notes(a, b):
    """Reasons why two scores cannot simply be compared."""
    notes = []
    if a["target"] != b["target"]:
        notes.append(f"The scans cover different targets: {a['target']} and {b['target']}.")
    before, after, only_one = common_scores(a["results"], b["results"])
    if only_one:
        notes.append(f"{len(only_one)} checks have data in only one of the two scans (for example, an audit file is missing). "
                     f"Over the checks both scans share, the score went from {percent(before)} to {percent(after)}.")
    return notes


def compare_report(a, b):
    ra = {r["id"]: r for r in a["results"]}
    rb = {r["id"]: r for r in b["results"]}
    cls = "up" if (b["score"] or 0) >= (a["score"] or 0) else "down"
    fixed = [i for i in ra if ra[i]["status"] == FAIL and rb.get(i, {}).get("status") == PASS]
    new = [i for i in rb if rb[i]["status"] == FAIL and ra.get(i, {}).get("status") != FAIL]
    still = [i for i in rb if rb[i]["status"] == FAIL and ra.get(i, {}).get("status") == FAIL]
    h = [f"<h1>Scan2Secure: Before vs After &mdash; {e(b['target'])}</h1>",
         f"<div class='muted'>{e(a['label'])} ({e(a['timestamp'])}) &rarr; {e(b['label'])} ({e(b['timestamp'])})</div>",
         "<div class='cards'>",
         f"<div class='card'>{_gauge(a['score'], 'Before · ' + a['grade'])}</div>",
         f"<div class='card'>{_gauge(b['score'], 'After · ' + b['grade'])}</div>",
         f"<div class='card'><div class='muted'>Improvement</div><div class='big {cls}' style='font-size:32px'>{change(a['score'], b['score'])}</div>"
         f"<div>✅ {len(fixed)} fixed</div><div>⚠️ {len(still)} still open</div><div>🆕 {len(new)} new</div></div></div>",
         *(f"<p class='note'>{e(n)}</p>" for n in compare_notes(a, b)),
         "<h2>Check-by-check</h2><table><tr><th>ID</th><th>Check</th><th>Severity</th><th>Before</th><th>After</th><th>After evidence</th></tr>"]
    for i in sorted(set(ra) | set(rb), key=lambda x: (SEVERITY_ORDER[(rb.get(x) or ra[x])["severity"]], x)):
        x, y = ra.get(i, {}), rb.get(i, {})
        base = y or x
        sx, sy = x.get("status", "-"), y.get("status", "-")
        h.append(f"<tr><td>{e(i)}</td><td>{e(base['title'])}</td><td>{_sev(base['severity'])}</td>"
                 f"<td class='st-{sx.replace('/','')}'>{sx}</td><td class='st-{sy.replace('/','')}'>{sy}</td>"
                 f"<td>{e(y.get('evidence',''))}</td></tr>")
    h.append("</table>")
    if still:
        h.append("<h2>Still to fix</h2><ul>" + "".join(f"<li><b>{e(i)}</b> — {e(rb[i]['title'])}: {e(rb[i]['fix'][0])}</li>" for i in still) + "</ul>")
    return _page(f"Compare {b['target']}", "".join(h))
