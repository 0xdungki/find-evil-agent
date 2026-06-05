"""Read-only DFIR primitives for FIND EVIL MCP server."""
from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SUSPICIOUS_PATTERNS = {
    "encoded_powershell": re.compile(r"powershell.*encodedcommand|encodedcommand.*powershell", re.I),
    "hidden_powershell": re.compile(r"powershell.*(-w\s+hidden|windowstyle\s+hidden)", re.I),
    "office_to_shell": re.compile(r"parent=winword\.exe|parent=excel\.exe|parent=powerpnt\.exe", re.I),
    "persistence_run_key": re.compile(r"CurrentVersion\\\\Run|CurrentVersion\\Run|Run key added", re.I),
    "rundll32": re.compile(r"\brundll32\.exe\b", re.I),
    "external_ip": re.compile(r"\b(?:[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])(?:\.(?:\d{1,3})){3}:\d{2,5}\b"),
}

TEXT_EXTENSIONS = {".txt", ".log", ".csv", ".json", ".xml", ".evtx", ".pf"}

@dataclass(frozen=True)
class CaseRoot:
    root: Path

    @classmethod
    def from_env(cls) -> "CaseRoot":
        root = Path(os.environ.get("FIND_EVIL_CASE_ROOT", os.getcwd())).expanduser().resolve()
        return cls(root=root)

    def resolve(self, user_path: str | None = None) -> Path:
        candidate = self.root if not user_path else (self.root / user_path).resolve() if not Path(user_path).is_absolute() else Path(user_path).resolve()
        if candidate != self.root and self.root not in candidate.parents:
            raise ValueError(f"Path escape rejected: {user_path!r} is outside case root {self.root}")
        return candidate


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def list_case_files(case_root: str | None = None, max_files: int = 200) -> dict[str, Any]:
    cr = CaseRoot(Path(case_root).expanduser().resolve()) if case_root else CaseRoot.from_env()
    root = cr.resolve()
    files = []
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(root))
            st = p.stat()
            files.append({
                "path": rel,
                "size": st.st_size,
                "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                "mime_guess": mimetypes.guess_type(str(p))[0],
                "sha256": sha256_file(p),
            })
            if len(files) >= max_files:
                break
    return {"case_root": str(root), "count": len(files), "files": files, "generated_at": now_iso()}


def hash_artifact(path: str, algorithm: str = "sha256") -> dict[str, Any]:
    cr = CaseRoot.from_env()
    p = cr.resolve(path)
    if not p.is_file():
        raise ValueError(f"Not a file: {path}")
    algo = algorithm.lower()
    if algo not in {"sha256", "sha1", "md5"}:
        raise ValueError("algorithm must be sha256, sha1, or md5")
    h = hashlib.new(algo)
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    st = p.stat()
    return {"path": str(p.relative_to(cr.root)), "algorithm": algo, "digest": h.hexdigest(), "size": st.st_size, "mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()}


def extract_strings(path: str, min_length: int = 4, limit: int = 200) -> dict[str, Any]:
    cr = CaseRoot.from_env()
    p = cr.resolve(path)
    if not p.is_file():
        raise ValueError(f"Not a file: {path}")
    data = p.read_bytes()[:5_000_000]
    pattern = rb"[ -~]{%d,}" % max(3, min(32, int(min_length)))
    strings = [m.group(0).decode("utf-8", errors="replace") for m in re.finditer(pattern, data)]
    return {"path": str(p.relative_to(cr.root)), "count_total_seen": len(strings), "strings": strings[: max(1, min(int(limit), 1000))]}


def build_timeline(case_root: str | None = None) -> dict[str, Any]:
    listing = list_case_files(case_root=case_root, max_files=1000)
    events = []
    for f in listing["files"]:
        events.append({"timestamp_utc": f["mtime_utc"], "type": "file_mtime", "path": f["path"], "detail": f"size={f['size']} sha256={f['sha256'][:16]}..."})
    events.sort(key=lambda x: x["timestamp_utc"])
    return {"case_root": listing["case_root"], "events": events, "count": len(events)}


def analyze_text_artifact(path: str, context_lines: int = 0) -> dict[str, Any]:
    cr = CaseRoot.from_env()
    p = cr.resolve(path)
    if not p.is_file():
        raise ValueError(f"Not a file: {path}")
    text = p.read_text(errors="replace")
    lines = text.splitlines()
    findings = []
    for i, line in enumerate(lines, start=1):
        matched = [name for name, rx in SUSPICIOUS_PATTERNS.items() if rx.search(line)]
        if matched:
            start = max(1, i - context_lines)
            end = min(len(lines), i + context_lines)
            findings.append({
                "line": i,
                "patterns": matched,
                "evidence": line,
                "context": lines[start-1:end] if context_lines else [],
                "artifact_sha256": sha256_file(p),
            })
    return {"path": str(p.relative_to(cr.root)), "finding_count": len(findings), "findings": findings}


def correlate_indicators(case_root: str | None = None) -> dict[str, Any]:
    cr = CaseRoot(Path(case_root).expanduser().resolve()) if case_root else CaseRoot.from_env()
    root = cr.resolve()
    artifact_results = []
    pattern_counts: dict[str, int] = {}
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if p.suffix.lower() not in TEXT_EXTENSIONS and p.stat().st_size > 2_000_000:
            continue
        try:
            result = analyze_text_artifact(str(p.relative_to(root)))
        except Exception:
            continue
        if result["finding_count"]:
            artifact_results.append(result)
            for finding in result["findings"]:
                for pat in finding["patterns"]:
                    pattern_counts[pat] = pattern_counts.get(pat, 0) + 1
    score = min(100, sum(pattern_counts.values()) * 15 + (25 if "encoded_powershell" in pattern_counts else 0) + (20 if "persistence_run_key" in pattern_counts else 0))
    return {"case_root": str(root), "risk_score": score, "pattern_counts": pattern_counts, "artifacts_with_findings": artifact_results}


def generate_triage_report(case_root: str | None = None) -> dict[str, Any]:
    correlation = correlate_indicators(case_root)
    confirmed = []
    inferences = []
    for artifact in correlation["artifacts_with_findings"]:
        for finding in artifact["findings"]:
            confirmed.append({
                "artifact": artifact["path"],
                "line": finding["line"],
                "patterns": finding["patterns"],
                "evidence": finding["evidence"],
                "artifact_sha256": finding["artifact_sha256"],
            })
    counts = correlation["pattern_counts"]
    if counts.get("encoded_powershell") or counts.get("hidden_powershell"):
        inferences.append("PowerShell abuse likely; encoded/hidden invocation observed in logs.")
    if counts.get("office_to_shell"):
        inferences.append("Potential malicious document execution chain; Office parent process spawned suspicious activity.")
    if counts.get("persistence_run_key"):
        inferences.append("User-level persistence suspected via Run key evidence.")
    if counts.get("external_ip"):
        inferences.append("Possible command-and-control or external callback; validate destination reputation and process lineage.")
    next_steps = [
        "Acquire memory image and correlate process tree around flagged timestamps.",
        "Parse Amcache/Shimcache/Prefetch for first-run and execution count validation.",
        "Validate external IP/domain reputation using threat intel; do not overclaim without corroboration.",
        "Preserve original artifacts; rerun hashes before and after every analysis step.",
    ]
    verdict = "suspicious_activity_confirmed" if confirmed else "no_suspicious_indicators_found"
    return {
        "generated_at": now_iso(),
        "verdict": verdict,
        "risk_score": correlation["risk_score"],
        "confirmed_evidence": confirmed,
        "inferences": inferences,
        "recommended_next_steps": next_steps,
        "safety_model": "read-only: tools resolve paths inside case root and do not write evidence artifacts",
    }


def verify_evidence_integrity(before: dict[str, str] | None = None, case_root: str | None = None) -> dict[str, Any]:
    listing = list_case_files(case_root=case_root, max_files=1000)
    current = {f["path"]: f["sha256"] for f in listing["files"]}
    if before is None:
        return {"case_root": listing["case_root"], "manifest": current, "changed": [], "missing": [], "new": []}
    changed = [p for p, digest in before.items() if p in current and current[p] != digest]
    missing = [p for p in before if p not in current]
    new = [p for p in current if p not in before]
    return {"case_root": listing["case_root"], "manifest": current, "changed": changed, "missing": missing, "new": new, "integrity_ok": not changed and not missing and not new}
