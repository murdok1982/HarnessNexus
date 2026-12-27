# UPSTREAM ORIGIN REGISTER — HARNESS NEXUS

| Item | Origin | Commit | License | Local treatment |
| :--- | :--- | :--- | :--- | :--- |
| Harness² baseline | https://github.com/google-research/harness2 | `6868817518876de8fd170c6a8354daca273b6191` | Apache-2.0 (Google LLC) | `origin` remote preserved read-only; branch `feature/harness-nexus` additive changes; never push to Google remote |
| job-bench-eval | Job-Bench/job-bench-eval | `fa03a17` (per third_party provenance) | Apache-2.0 | Preserved unmodified in `third_party/jb_runner/`; 47 asset checksums enforced |
| harvey-labs | harveyai/harvey-labs | `b58a28a` (per third_party provenance) | MIT | Preserved unmodified in `third_party/lab_runner/` |
| opencode | anomalyco/opencode | `23fb5e05` (per third_party provenance) | MIT | Patch + license only in `third_party/` |
| workbuddy-bench | Tencent/workbuddy-bench | `b516950b` (per third_party provenance) | Custom Tencent License — EU territorial restriction | VENDOR preserved unmodified; disabled/blocked by default |

## Additive Nexus changes to inherited files

- `pyproject.toml`: project renamed to `harness-nexus` version `0.2.0`, Nexus
  entry points (`harness-nexus`, `harness-nexus-serve`), Nexus package data,
  optional `dev` extra; upstream scripts and extras preserved.
- `MANIFEST.in`: ships Nexus web assets, legal documents and SBOMs.
- `.env.example`: upstream variables preserved; Nexus variables appended.
- `.gitignore`: adds `.nexus/`; upstream ignores preserved.
- `harness2/core/proposer.py` and `harness2/substrate/codex.py`: dangerous
  execution flags gated behind `HARNESS2_ALLOW_UNSANDBOXED_EXECUTION=1`
  (opt-in hardening; behavior unchanged unless set).
- `README.md`: upstream content retained with a clearly marked Nexus section.
- All other upstream Python modules and all 70 upstream tests remain unmodified;
  `scripts/check_provenance.py` passes with 47 checksums.
