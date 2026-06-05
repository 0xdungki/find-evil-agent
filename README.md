# FIND EVIL Agent — Read-Only DFIR MCP Server

Hackathon target: [FIND EVIL! SANS AI Hackathon](https://findevil.devpost.com/)

This project is a submission scaffold for an autonomous incident-response agent that can safely inspect evidence through typed, read-only MCP tools instead of letting an LLM run arbitrary shell commands.

## Why this fits FIND EVIL

The hackathon rewards autonomous execution quality, IR accuracy, constraint implementation, audit trails, and usability. This MVP focuses on the highest-signal architecture: a purpose-built MCP server exposing structured DFIR functions with path sandboxing and hash-based evidence integrity.

## Current tools

- `list_case_files` — enumerate evidence files with size, mtime, MIME guess, SHA-256
- `hash_artifact` — hash one artifact using SHA-256/SHA-1/MD5
- `extract_strings` — bounded printable string extraction
- `build_timeline` — simple file metadata timeline
- `analyze_text_artifact` — line-level suspicious pattern scan
- `correlate_indicators` — cross-artifact indicator correlation
- `generate_triage_report` — structured report with evidence vs inference separation
- `verify_evidence_integrity` — create/compare hash manifest to prove no evidence modification

## Safety model

- Set `FIND_EVIL_CASE_ROOT=/path/to/case`.
- All paths are resolved inside that root.
- Absolute paths or `../` escapes are rejected.
- Tools do not write to evidence artifacts.
- Integrity manifests prove original files did not change across analysis.

## Quick start

```bash
cd /home/celeng/find-evil-agent
python3 -m venv .venv
. .venv/bin/activate
pip install -e . pytest
pytest -q
FIND_EVIL_CASE_ROOT=$PWD/sample_case find-evil-smoke sample_case
```

## Run MCP server

```bash
cd /home/celeng/find-evil-agent
. .venv/bin/activate
export FIND_EVIL_CASE_ROOT=$PWD/sample_case
python -m find_evil_mcp.server
```

For an MCP client, use stdio command:

```json
{
  "command": "/home/celeng/find-evil-agent/.venv/bin/python",
  "args": ["-m", "find_evil_mcp.server"],
  "env": {
    "FIND_EVIL_CASE_ROOT": "/home/celeng/find-evil-agent/sample_case"
  }
}
```

## Demo narrative

1. Agent creates an integrity manifest for the case.
2. Agent lists files and hashes.
3. Agent scans `system.log` and `prefetch.txt` for suspicious patterns.
4. Agent correlates encoded PowerShell, Office parent process, external callback, and Run key persistence.
5. Agent generates a triage report that separates confirmed evidence from inference.
6. Agent reruns integrity check to prove evidence was not modified.

## Submission artifacts still needed

- 5-minute demo video
- Real SIFT/Protocol SIFT sample dataset run
- Architecture diagram image
- Public GitHub repo URL
- Devpost project story
