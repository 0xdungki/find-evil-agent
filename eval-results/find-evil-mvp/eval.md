# Eval Criteria: FIND EVIL MVP
**Domain:** build / security / MCP
**Date:** 2026-06-06

## Pass criteria (ALL must be true)

1. **Read-only evidence safety**
   - [ ] Tools reject paths outside configured case root.
   - [ ] No MCP tool writes/modifies evidence files.
   - [ ] Hash before/after triage is identical for sample evidence.

2. **MCP functionality**
   - [ ] Server starts over stdio.
   - [ ] `list_tools()` exposes typed DFIR tools.
   - [ ] At least 3 tools can be called successfully via MCP client.

3. **Autonomous triage usefulness**
   - [ ] Sample case contains suspicious artifacts.
   - [ ] `generate_triage_report` flags at least one malicious/persistence/network indicator.
   - [ ] Report separates `confirmed_evidence`, `inferences`, and `recommended_next_steps`.

4. **Hackathon submission scaffold**
   - [ ] README includes install/run/demo steps.
   - [ ] Architecture doc explains trust boundaries and read-only design.
   - [ ] Accuracy report documents limitations and false-positive controls.

## Fail criteria (ANY = no-go)

- Tool accepts `../` or absolute path escape outside case root.
- Tool runs destructive shell commands.
- MCP smoke test only imports code but does not call tools.
- Report claims compromise without evidence line/hash reference.

## Output location

- `eval-results/find-evil-mvp/run-*.json`
- `docs/architecture.md`
- `docs/accuracy-report.md`
