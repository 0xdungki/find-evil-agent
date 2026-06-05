# Devpost Submission Draft — FIND EVIL Agent

## Project title

FIND EVIL Agent: Read-Only DFIR MCP Triage

## Short description

A custom Model Context Protocol server that lets AI incident-response agents triage forensic evidence through typed, read-only DFIR tools with hash-based evidence integrity and line-level audit trails.

## What it does

FIND EVIL Agent replaces risky generic shell access with a purpose-built MCP server for digital forensics. The agent can list evidence files, hash artifacts, extract bounded strings, build a timeline, scan text/log artifacts for suspicious patterns, correlate indicators, and generate a triage report that separates confirmed evidence from analyst inference.

The important part is the safety boundary: every artifact path is sandboxed under `FIND_EVIL_CASE_ROOT`, path escapes are rejected, and integrity manifests prove evidence did not change across analysis.

## How it is built

- Python 3.12
- Official `mcp` package / FastMCP
- Pytest eval harness
- GitHub Actions CI
- Synthetic mini DFIR sample case for deterministic tests

Architecture pattern: **Custom MCP Server**. The agent never receives a generic destructive shell tool; it only receives typed read-only DFIR functions.

## Why it matters

AI attackers move at machine speed; defenders need agents too. But an incident-response agent that can run arbitrary commands over evidence is dangerous. This project makes autonomous triage safer by constraining the action space and forcing every claim to cite artifact hash + line-level evidence.

## Demo flow

1. Start MCP server with `FIND_EVIL_CASE_ROOT=sample_case`.
2. Client lists available MCP tools.
3. Client calls `list_case_files` and records hashes.
4. Client calls `analyze_text_artifact(system.log)`.
5. Client calls `generate_triage_report`.
6. Client calls `verify_evidence_integrity` to prove evidence was not modified.

## Challenges

- Designing the tool surface so it is useful enough for triage but narrow enough to prevent evidence spoliation.
- Avoiding overclaiming: pattern matches are not attribution, so the report separates evidence from inference.
- Keeping MCP outputs bounded and structured so an LLM can reason without context overload.

## What I learned

The best defensive-agent architecture is not "give the model a shell and ask it to be careful." It is to expose high-value forensic operations as typed, auditable, read-only functions, then require the agent to cite those outputs.

## What's next

- Add real SIFT wrappers: Plaso, Sleuth Kit, Volatility 3, EZ Tools, YARA.
- Run against official starter disk/memory samples.
- Add a ground-truth scoring harness for false positives, missed artifacts, and hallucinated findings.
- Produce final 5-minute demo video and architecture diagram.

## Repository

https://github.com/0xdungki/find-evil-agent
