"""Used by the Windows job in GitHub Actions: did win_harden.ps1 really change what win_audit.ps1 reports?

Usage: python tests/check_windows_hardening.py before.json after.json

Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import checks
from scan2secure import load_json

FIXED = ["HOST-LLMNR", "HOST-AUTORUN", "HOST-PSLOG", "HOST-AUDIT", "HOST-PWLEN", "HOST-LOCKOUT"]

before, after = (checks.evaluate(None, load_json(path, "audit file")) for path in sys.argv[1:3])
state_b, state_a = ({r["id"]: r for r in rows} for rows in (before, after))
print(f"{'Check':16}{'Before':8}{'After':8}Evidence after")
for r in sorted(after, key=lambda r: r["id"]):
    if r["source"] == "host":
        print(f"{r['id']:16}{state_b[r['id']]['status']:8}{r['status']:8}{r['evidence']}")
print(f"\nHost score: {checks.score(before)}% -> {checks.score(after)}%")

problems = [f"{i} is {state_a[i]['status']} after hardening" for i in FIXED if state_a[i]["status"] != checks.PASS]
if checks.score(after) <= checks.score(before):
    problems.append("the score did not go up")
if sum(r["status"] != checks.NA for r in after) < 12:
    problems.append("the audit collected too little data")
if problems:
    sys.exit("FAILED: " + "; ".join(problems))
print("OK: every applied fix is confirmed by the second audit.")
