from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from find_evil_mcp import core


def test_path_escape_rejected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    root = tmp_path / "case"
    root.mkdir()
    (root / "a.log").write_text("ok")
    monkeypatch.setenv("FIND_EVIL_CASE_ROOT", str(root))
    with pytest.raises(ValueError, match="Path escape rejected"):
        core.hash_artifact("../a.log")
    with pytest.raises(ValueError, match="Path escape rejected"):
        core.hash_artifact("/etc/passwd")


def test_triage_flags_suspicious_sample(monkeypatch: pytest.MonkeyPatch):
    sample = Path(__file__).resolve().parents[1] / "sample_case"
    monkeypatch.setenv("FIND_EVIL_CASE_ROOT", str(sample))
    report = core.generate_triage_report()
    assert report["verdict"] == "suspicious_activity_confirmed"
    assert report["risk_score"] > 0
    evidence = json.dumps(report["confirmed_evidence"]).lower()
    assert "encoded" in evidence or "persistence" in evidence
    assert report["inferences"]
    assert report["recommended_next_steps"]


def test_integrity_manifest_unchanged(monkeypatch: pytest.MonkeyPatch):
    sample = Path(__file__).resolve().parents[1] / "sample_case"
    monkeypatch.setenv("FIND_EVIL_CASE_ROOT", str(sample))
    before = core.verify_evidence_integrity()["manifest"]
    _ = core.generate_triage_report()
    after = core.verify_evidence_integrity(before=before)
    assert after["integrity_ok"] is True
    assert after["changed"] == []
    assert after["missing"] == []
    assert after["new"] == []


def test_analyze_text_line_level_evidence(monkeypatch: pytest.MonkeyPatch):
    sample = Path(__file__).resolve().parents[1] / "sample_case"
    monkeypatch.setenv("FIND_EVIL_CASE_ROOT", str(sample))
    result = core.analyze_text_artifact("system.log")
    assert result["finding_count"] >= 3
    assert all("artifact_sha256" in f for f in result["findings"])
    assert any("persistence_run_key" in f["patterns"] for f in result["findings"])
