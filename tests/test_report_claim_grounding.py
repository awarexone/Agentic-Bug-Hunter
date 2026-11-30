"""Claim-level grounding: a real URL must not carry an unsupported impact claim."""
import importlib.util, os
_p = os.path.join(os.path.dirname(__file__), "..", "bughunter", "brain.py")
import sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
_spec = importlib.util.spec_from_file_location("brain_mod", _p)
_m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_m)
Brain = _m.Brain

EVIDENCE = """## CORS Reflection
https://a.test/api/me reflects Origin: https://evil.test
## Verified Sensitive Files
https://a.test/robots.txt 200 OK
"""

def run(section):
    return Brain.__new__(Brain)._ground_report_output(section, EVIDENCE)

def test_supported_claim_kept():
    assert run("## REPORT 1\nCORS reflection at https://a.test/api/me\n") != "NO_REPORTS"

def test_fabricated_rce_on_real_url_rejected():
    assert run("## REPORT 1\nRCE at https://a.test/api/me\n") == "NO_REPORTS"

def test_claim_bound_to_own_url_not_other_url():
    # CORS evidence exists, but for /api/me, not /robots.txt
    assert run("## REPORT 1\nCORS issue at https://a.test/robots.txt\n") == "NO_REPORTS"

def test_mixed_sections_keep_only_supported():
    out = run("## REPORT 1\nCORS at https://a.test/api/me\n## REPORT 2\nSQL injection at https://a.test/api/me\n")
    assert "REPORT 1" in out and "REPORT 2" not in out
