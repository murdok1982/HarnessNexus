# ADR-007: WorkBuddy-Bench restricted and opt-in only

- **Status:** Accepted
- **Date:** 2026-12-27
- **Context:** WorkBuddy-Bench license states `WorkBuddy Bench IS NOT INTENDED FOR USE WITHIN THE EUROPEAN UNION`. Upstream Harness² bundles derived runners under `third_party/wb_runner` and setup downloads datasets.
- **Decision:** Preserve existing third_party assets/provenance unchanged (license compliance requires retaining notices). Nexus does not bundle WorkBuddy code into its runtime/default flows, does not auto-install/download it at init, blocks WorkBuddy benchmark requests in Nexus unless operator explicitly configures `HARNESS_NEXUS_ALLOW_WORKBUDDY=1` outside the EU, and surfaces the territorial warning in legal docs/UI/scanner. Licensing tests enforce default block and file presence.
- **Consequences:** EU users protected by default; upstream benchmark setup remains available explicitly as upstream functionality (unchanged) with clear documentation; legal review still required for any use/redistribution.
