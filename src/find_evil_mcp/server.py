"""MCP server exposing read-only FIND EVIL DFIR tools."""
from __future__ import annotations

import json
from typing import Any

from mcp.server.fastmcp import FastMCP

from . import core

mcp = FastMCP("find-evil-readonly-dfir")

@mcp.tool()
def list_case_files(case_root: str | None = None, max_files: int = 200) -> dict[str, Any]:
    """List evidence files under the configured case root with hashes and mtimes."""
    return core.list_case_files(case_root=case_root, max_files=max_files)

@mcp.tool()
def hash_artifact(path: str, algorithm: str = "sha256") -> dict[str, Any]:
    """Hash one evidence artifact. Path must stay inside FIND_EVIL_CASE_ROOT."""
    return core.hash_artifact(path=path, algorithm=algorithm)

@mcp.tool()
def extract_strings(path: str, min_length: int = 4, limit: int = 200) -> dict[str, Any]:
    """Extract printable strings from an artifact without modifying it."""
    return core.extract_strings(path=path, min_length=min_length, limit=limit)

@mcp.tool()
def build_timeline(case_root: str | None = None) -> dict[str, Any]:
    """Build a simple file-metadata timeline for triage."""
    return core.build_timeline(case_root=case_root)

@mcp.tool()
def analyze_text_artifact(path: str, context_lines: int = 0) -> dict[str, Any]:
    """Scan a text/log artifact for suspicious DFIR patterns with line-level evidence."""
    return core.analyze_text_artifact(path=path, context_lines=context_lines)

@mcp.tool()
def correlate_indicators(case_root: str | None = None) -> dict[str, Any]:
    """Correlate suspicious indicators across all readable text artifacts in the case root."""
    return core.correlate_indicators(case_root=case_root)

@mcp.tool()
def generate_triage_report(case_root: str | None = None) -> dict[str, Any]:
    """Generate a structured triage report separating evidence, inference, and next steps."""
    return core.generate_triage_report(case_root=case_root)

@mcp.tool()
def verify_evidence_integrity(before_manifest_json: str | None = None, case_root: str | None = None) -> dict[str, Any]:
    """Create or compare a hash manifest to prove tools did not modify evidence."""
    before = json.loads(before_manifest_json) if before_manifest_json else None
    return core.verify_evidence_integrity(before=before, case_root=case_root)


def main() -> None:
    mcp.run()

if __name__ == "__main__":
    main()
