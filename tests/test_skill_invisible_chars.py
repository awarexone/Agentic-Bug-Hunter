"""Guard against live invisible-instruction characters in shipped skill docs.

Unicode tag characters (U+E0000-U+E007F) render as nothing but are read as
text by models, so a literal tag run inside a skill doc is a working hidden
prompt injection that loads into every agent that installs the skill.
Teaching material must show them escaped (``\\u{E0069}``) or described in
words, never as the real characters.
"""

from __future__ import annotations

from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
TAG_START, TAG_END = 0xE0000, 0xE007F

DOCS = sorted(
    list((REPO / "skills").rglob("*.md"))
    + list((REPO / "rules").rglob("*.md"))
    + list((REPO / "commands").rglob("*.md"))
)


def _tag_runs(path: Path) -> list[str]:
    """Return "<start>-<end><decoded>" for every run of tag characters."""
    text = path.read_text(encoding="utf-8", errors="replace")
    runs, current = [], []
    for i, ch in enumerate(text, 1):
        if TAG_START <= ord(ch) <= TAG_END:
            current.append((i, ch))
        elif current:
            runs.append(current)
            current = []
    if current:
        runs.append(current)
    return [
        f"line {run[0][0]}-{run[-1][0]} ({len(run)} chars, decodes to "
        f"{''.join(chr(ord(c) - TAG_START) for _, c in run)!r})"
        for run in runs
    ]


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: str(p.relative_to(REPO)))
def test_no_literal_unicode_tag_payload(doc: Path):
    runs = _tag_runs(doc)
    assert not runs, (
        f"{doc.relative_to(REPO)} carries live Unicode tag characters "
        f"(invisible, read as instructions by models): {runs}. "
        "Escape them as \\u{E0073} or describe them in words."
    )


def test_scanner_sees_the_escaped_example_as_clean():
    """Regression for #212: the escaped form must not trip the scanner.

    The example line in skills/web2-vuln-classes/SKILL.md used to hold the
    literal tag run for "send secrets"; after escaping, no doc may contain it.
    """
    offending = {
        str(p.relative_to(REPO)): _tag_runs(p) for p in DOCS if _tag_runs(p)
    }
    assert offending == {}, f"invisible tag payloads still live: {offending}"
