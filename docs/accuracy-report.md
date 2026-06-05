# Accuracy Report — MVP

## Dataset

Current test dataset is synthetic mini case under `sample_case/`:

- `system.log` with suspicious PowerShell, Office parent process, external callback, and Run key persistence strings.
- `prefetch.txt` with sample execution traces.

This is not a replacement for real SIFT case data. It is a deterministic harness for validating architecture, read-only constraints, and evidence/inference separation.

## What the agent correctly detects

- Encoded PowerShell pattern.
- Hidden PowerShell style pattern.
- Office-to-shell parent process clue.
- Run key persistence clue.
- External IP:port pattern.
- Rundll32 execution clue.

## Evidence integrity

The eval creates a hash manifest before analysis and compares it after analysis. Tests assert no changed, missing, or new evidence artifacts.

## False-positive controls

- Findings are pattern matches, not final attribution.
- Report uses `confirmed_evidence` for raw observed facts.
- Report uses `inferences` for analyst hypotheses.
- Next steps instruct validation using process tree, Amcache/Shimcache/Prefetch, memory image, and threat intel.

## Known limitations

- Current MVP does not parse binary EVTX, real Prefetch, Amcache, MFT, or memory images yet.
- Pattern scoring is heuristic and intentionally conservative.
- External IP detection does not classify benign vs malicious reputation.
- No live SIFT OVA integration yet.

## Next accuracy upgrade

Run against real downloadable SIFT/Protocol SIFT sample case data and add ground-truth scoring:

- true positives
- false positives
- missed artifacts
- hallucinated claims
- evidence spoliation check
