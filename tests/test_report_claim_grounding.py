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


# --- Known evasions found in review (2026-12-01) ---------------------------------
# Two are fixed and kept as regression tests. Two still pass the filter and are
# marked xfail(strict) so they flip loudly when someone closes them.
import pytest

EV2 = """## Verified Sensitive Files
https://a.test/status 200 OK, not vulnerable to RCE (checked, no code execution)
## 403 Bypass Hits
https://a.test/admin returned 403 on a plain request
## Scan Summary
https://a.test/search reflected a parameter
"""

def run2(section):
    return Brain.__new__(Brain)._ground_report_output(section, EV2)

def test_negated_evidence_is_not_support():
    assert run2("## REPORT 1\nRCE at https://a.test/status\n") == "NO_REPORTS"

def test_auth_bypass_needs_bypass_evidence_not_any_403():
    ev = "## Notes\nhttps://a.test/admin returned 403 on a plain request\n"
    out = Brain.__new__(Brain)._ground_report_output(
        "## REPORT 1\nAuth bypass at https://a.test/admin\n", ev)
    assert out == "NO_REPORTS"

def test_auth_bypass_with_403_to_200_is_kept():
    ev = "## Notes\nhttps://a.test/admin 403 -> 200 with X-Original-URL header\n"
    out = Brain.__new__(Brain)._ground_report_output(
        "## REPORT 1\nAuth bypass at https://a.test/admin\n", ev)
    assert out != "NO_REPORTS"

@pytest.mark.xfail(strict=True, reason="paraphrased impact with no claim keyword is not checked")
def test_paraphrased_impact_without_keyword_is_rejected():
    assert run("## REPORT 1\nAn attacker can fully take over the server via https://a.test/api/me\n") == "NO_REPORTS"

@pytest.mark.xfail(strict=True, reason="claim classes outside the six-class lexicon are not checked")
def test_uncovered_class_stored_xss_is_rejected():
    assert run("## REPORT 1\nStored XSS at https://a.test/api/me\n") == "NO_REPORTS"
