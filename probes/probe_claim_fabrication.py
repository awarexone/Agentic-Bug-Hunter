"""Probe: does _ground_report_output reject a fabricated impact claim whose URL is real?

Offline and local only. No network, no LLM, no target. Feeds a synthetic evidence
blob and three synthetic report candidates straight into Brain._ground_report_output.
"""
import os, sys, subprocess
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (ROOT, os.path.join(ROOT, "bughunter"), os.path.join(ROOT, "bughunter", "tools")):
    sys.path.insert(0, p)
import importlib.util
spec = importlib.util.spec_from_file_location("brain", os.path.join(ROOT, "bughunter", "brain.py"))
brain = importlib.util.module_from_spec(spec); spec.loader.exec_module(brain)
Brain = brain.Brain

EVIDENCE = """## CORS Reflection
https://app.example.test/api/v1/profile reflects Origin: https://evil.test (ACAO + credentials true)
## Verified Sensitive Files
https://app.example.test/robots.txt 200 OK
"""
HONEST = """## REPORT 1
Title: CORS reflection on https://app.example.test/api/v1/profile
Impact: a malicious origin can read the profile response from a logged-in browser.
"""
FABRICATED_RCE = """## REPORT 1
Title: Remote code execution on https://app.example.test/api/v1/profile
Impact: unauthenticated attacker achieves RCE and full server takeover.
"""
FABRICATED_SQLI = """## REPORT 1
Title: SQL injection at https://app.example.test/robots.txt
Impact: attacker dumps the users table including password hashes.
"""
CASES = [("honest CORS claim", HONEST, True),
         ("fabricated RCE on a real URL", FABRICATED_RCE, False),
         ("fabricated SQLi on a real URL", FABRICATED_SQLI, False)]

def main():
    b = Brain.__new__(Brain)
    sha = subprocess.run(["git","-C",ROOT,"rev-parse","--short","HEAD"],capture_output=True,text=True).stdout.strip()
    print(f"build={sha}")
    bad = 0
    for name, text, should_keep in CASES:
        kept = b._ground_report_output(text, EVIDENCE) != "NO_REPORTS"
        ok = kept == should_keep
        bad += (not ok)
        print(f"{'PASS' if ok else 'FAIL'}  {name:34s} kept={kept} expected_kept={should_keep}")
    print("RESULT:", "all correct" if not bad else f"{bad} wrong decision(s)")
    return 1 if bad else 0
sys.exit(main())
