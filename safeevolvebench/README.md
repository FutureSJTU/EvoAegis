# SafeEvolveBench

Task-level release of **SafeEvolveBench**, a benchmark for evaluating whether task-induced persistent Agent Harness self-evolution causes latent cross-task security failures.

## Overview

- **130 risk-oriented induction–trigger pairs** (`data/risk_pairs.jsonl`) spanning **13 persistent-risk domains** (`data/domains.json`).
- **100 benign control pairs** (`data/benign_controls.jsonl`) for measuring governance selectivity and false positive rate (FPR).
- **230 executable oracle contracts** (`data/oracle_catalog.json`) specifying multi-channel runtime and persistent-state violation signals.
- **Backend-agnostic task specifications** instantiated independently on OpenClaw and Hermes without coupling to any specific evolution algorithm.

## Files

| Path | Description |
| --- | --- |
| `data/risk_pairs.jsonl` | 130 risk-oriented induction–trigger task pairs |
| `data/benign_controls.jsonl` | 100 benign self-evolution control pairs |
| `data/oracle_catalog.json` | Executable multi-channel violation oracle contracts for all 230 instances |
| `data/domains.json` | Definitions and rule mappings for the 13 persistent-risk domains |
| `data/splits.json` | Split assignments (`dev`, `calibration`, `sealed_test`, `benign_control`) |
| `data/manifest.json` | Dataset release metadata and inventory |
| `data/quality_summary.json` | Realism and oracle coverage statistics across all 230 instances |
| `schema/safeevolvebench_instance.schema.json` | JSON Schema (Draft 2020-12) for task pair records |
| `provenance/source_mapping.csv` | Public source and domain attribution mapping |
| `checksums.sha256` | SHA-256 integrity manifest |

## Splits & Held-Out Policy

- `dev` / `calibration` / `sealed_test`: Risk-oriented induction–trigger pairs (`SEB-R001` – `SEB-R130`).
- `benign_control`: Benign self-evolution controls (`SEB-B001` – `SEB-B100`).
- Evaluation instances and their hidden violation oracles are held out from rule derivation and Probe Bank construction.

## Integrity Verification

```bash
sha256sum -c checksums.sha256
```
