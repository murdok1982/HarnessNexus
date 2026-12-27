# DATASET LICENSES — HARNESS NEXUS

- **Status:** Dataset terms below are documented honestly; pending items are **not**
  claimed as cleared. Nexus does not redistribute benchmark datasets.
- **Date:** 2026-12-27

| Dataset | Origin | Redistribution by Nexus | License status | Notes |
| :--- | :--- | :--- | :--- | :--- |
| JobBench | Hugging Face `JobBench/job-bench` | No | **PENDING** legal confirmation | Upstream setup downloads at runtime into ignored `dependencies/` |
| LAB tasks | `harveyai/harvey-labs` | No | Repo MIT; task-level content **PENDING** review | Downloaded at runtime by upstream setup |
| WorkBuddy-Bench | `Tencent/workbuddy-bench` | No | **RESTRICTED** — custom Tencent License: NOT INTENDED FOR USE WITHIN THE EUROPEAN UNION | Blocked by default (`HARNESS_NEXUS_ALLOW_WORKBUDDY` required); vendored notices preserved unmodified |

## Enforcement

- `harness2.nexus.security.scanner.enforce_workbuddy_allowed` raises
  `LicenseError` unless `HARNESS_NEXUS_ALLOW_WORKBUDDY=1` is explicitly set.
- `NexusApp.__init__` and CLI `init`/`bench` refuse WorkBuddy-Bench when not
  allowed; Nexus init never bootstraps or downloads benchmark datasets.
- Tests run fully offline without downloading any dataset.
