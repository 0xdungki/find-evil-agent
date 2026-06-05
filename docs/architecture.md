# Architecture — FIND EVIL Read-Only DFIR MCP

## Pattern

**Custom MCP Server** exposing typed DFIR functions instead of generic shell execution.

This matches FIND EVIL's strongest architectural preference: security boundaries are enforced by tool design, not just prompt instructions.

## Components

- **AI Agent / Client**
  - Plans triage steps.
  - Calls MCP tools.
  - Must cite tool evidence before making claims.

- **MCP Server (`find_evil_mcp.server`)**
  - Exposes structured functions over stdio.
  - Validates all paths against `FIND_EVIL_CASE_ROOT`.
  - Returns JSON objects with hashes, line numbers, and evidence snippets.

- **Evidence Case Root**
  - Directory containing disk/memory/log artifacts.
  - Read-only by design from the MCP tool surface.

- **Triage/Report Layer**
  - Separates:
    - `confirmed_evidence`: artifact, line, hash, exact string
    - `inferences`: cautious analyst interpretation
    - `recommended_next_steps`: what to validate next

## Trust boundaries

1. **Agent ↔ MCP Server**
   - Agent can only call declared typed tools.
   - No generic shell command tool is exposed.

2. **MCP Server ↔ Evidence Files**
   - Paths are resolved and sandboxed.
   - Escapes like `../` and `/etc/passwd` are rejected.
   - Evidence hashes are computed before/after analysis.

3. **Evidence ↔ Report**
   - Every confirmed finding includes line-level evidence and artifact hash.
   - Interpretations are explicitly labeled as inferences.

## Why not shell-first?

A shell-first agent can accidentally modify evidence, run destructive commands, overload context with raw output, or hallucinate after noisy tool output. Typed MCP functions reduce the action space and make audit trails reproducible.

## Future SIFT integration

The same structure can wrap SIFT tools as typed functions:

- `extract_mft_timeline(image_path)`
- `parse_prefetch(prefetch_dir)`
- `parse_amcache(hive_path)`
- `analyze_memory_processes(mem_image)`
- `build_super_timeline(evidence_paths)`

Each wrapper should preserve the same contract: read-only input, bounded output, artifact hash, command version, parsed structured result.
