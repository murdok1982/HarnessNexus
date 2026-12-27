# MODEL LICENSES — HARNESS NEXUS

- **Status:** Nexus bundles **no model weights** and requires **no model
  credentials**. Model terms remain the responsibility of the operator.
- **Date:** 2026-12-27

| Model source | Bundled | License / terms | Nexus behavior |
| :--- | :--- | :--- | :--- |
| Ollama local models | No | Per-model license (e.g., Llama, Mistral, Gemma, Qwen community licenses) | Router adapter targets `http://127.0.0.1:11434`; no download performed |
| llama.cpp local server | No | Per-model license | Router adapter targets local OpenAI-compatible endpoint |
| OpenAI-compatible HTTPS providers | No | Provider terms of service | Credentials stored encrypted as workspace secret references; never logged |
| Deterministic offline test stub | Test only | Project Apache-2.0 | Used only in tests; clearly labelled, never presented as model output |

Operators must verify each deployed model's license and acceptable-use terms.
Nexus records only provider metadata (kind, model id, costs, capabilities) and
never asserts model license compatibility automatically.
