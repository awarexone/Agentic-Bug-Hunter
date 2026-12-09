"""Tests for tools/eol_check.py release matching (no network)."""

import eol_check


def _cycles(*names):
    return [{"cycle": n} for n in names]


def test_find_release_exact_and_prefix():
    cycles = _cycles("8.4", "8.3", "7.4", "7")
    assert eol_check.find_release(cycles, "7.4")["cycle"] == "7.4"
    assert eol_check.find_release(cycles, "7.4.33")["cycle"] == "7.4"
    assert eol_check.find_release(_cycles("8", "7"), "7.4")["cycle"] == "7"


def test_find_release_prefix_respects_dot_boundary():
    # "17.2" is not release cycle "1"
    assert eol_check.find_release(_cycles("3", "2", "1"), "17.2") is None


def test_find_release_major_fallback_stays_in_major():
    cycles = _cycles("19", "18", "17", "10", "2")
    # 1.x must not fall back to the 19 cycle just because "19" starts with "1"
    assert eol_check.find_release(cycles, "1.8.2") is None
    assert eol_check.find_release(_cycles("3.13", "3.12", "2.7"), "3.1")["cycle"] == "3.13"


def test_find_release_non_dot_suffixes():
    # Fingerprints like "7.3-fpm" or "8u292" still end on a component boundary
    assert eol_check.find_release(_cycles("7.4", "7.3"), "7.3-fpm")["cycle"] == "7.3"
    assert eol_check.find_release(_cycles("17", "11", "8"), "8u292")["cycle"] == "8"
    assert eol_check.find_release(_cycles("18", "16"), "16-alpine")["cycle"] == "16"
    assert eol_check.find_release(_cycles("7.4", "7.3"), "7-fpm")["cycle"] == "7.4"
