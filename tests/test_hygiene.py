"""Hygiene checks for the public repository: no personal data, no secrets, docs present."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXT_SUFFIXES = {".py", ".md", ".txt", ".html", ".json", ".jsonl", ".yml", ".yaml", ".cfg", ".toml", ".gitignore"}
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "demo_vault"}

# Personal markers that must never appear in the public repository
# (assembled from fragments so this file does not contain them either).
FORBIDDEN = [
    "Kei" + "myung",
    "계명" + "문화",
    "godyd" + "8486",
    "parkhae" + "yong78",
    "7297" + "-0533",
    "010" + "-7297",
    "BEGIN " + "PRIVATE KEY",
    "BEGIN " + "RSA PRIVATE KEY",
    "api_" + "key=",
    "AKIA" + "IOSFODNN7EXAMPLE",
]


def _text_files():
    for p in ROOT.rglob("*"):
        if p.is_file() and p.suffix in TEXT_SUFFIXES and not any(part in SKIP_DIRS for part in p.parts):
            yield p


def test_no_personal_data_or_secrets_in_repo():
    hits = []
    for p in _text_files():
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        lowered = text.lower()
        for marker in FORBIDDEN:
            if marker.lower() in lowered:
                hits.append((str(p.relative_to(ROOT)), marker))
    assert hits == [], f"forbidden strings found: {hits}"


def test_entrant_name_used_everywhere():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    license_txt = (ROOT / "LICENSE").read_text(encoding="utf-8")
    abstract = (ROOT / "docs" / "ABSTRACT.md").read_text(encoding="utf-8") if (ROOT / "docs" / "ABSTRACT.md").exists() else ""
    assert "Park Hae Yong" in readme
    assert "Park Hae Yong" in license_txt
    if abstract:
        assert "Park Hae Yong" in abstract


def test_required_documents_exist():
    required = [
        "README.md",
        "LICENSE",
        "requirements.txt",
        "docs/TECHNICAL_REPORT.md",
        "docs/ARCHITECTURE.md",
        "docs/EVALUATION.md",
        "docs/DEMO_SCRIPT.md",
        "docs/PRESENTATION.md",
        "docs/DISCLOSURES.md",
    ]
    missing = [f for f in required if not (ROOT / f).exists()]
    assert missing == []


def test_disclosures_state_honest_facts():
    d = (ROOT / "docs" / "DISCLOSURES.md").read_text(encoding="utf-8").lower()
    assert "ai" in d and ("claude" in d or "coding assistant" in d)
    assert "synthetic" in d
    assert "no pre-existing work" in d or "pre-existing work: none" in d
    assert "hackathon" in d


def test_readme_has_required_sections():
    readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    for needle in ["problem", "architecture", "quick start", "run", "results", "limitations", "attribution", "disclosure", "license"]:
        assert needle in readme, f"README is missing the '{needle}' section"


def test_report_includes_demo_disclaimer():
    md = (ROOT / "out" / "incident_report.md").read_text(encoding="utf-8")
    assert "not a legal certification" in md
    assert "does not claim automatic admissibility" in md


def test_no_internal_checklists_in_public_docs():
    bad_markers = ["심사" + "요소", "judging criteria " + "checklist", "internal " + "checklist", "평가요소 " + "대응표"]
    hits = []
    for p in _text_files():
        text = p.read_text(encoding="utf-8", errors="ignore")
        for b in bad_markers:
            if b in text:
                hits.append(str(p.relative_to(ROOT)))
    assert hits == []
