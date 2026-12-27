# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Benchmark Lab: reproducible local suites, persisted runs, comparisons and reports."""

from __future__ import annotations

import json
import uuid
from typing import Any

from .agents import AgentFactory
from .audit import AuditLedger
from .config import NexusConfig
from .errors import NotFoundError, ValidationError
from .evaluators import DEFAULT_CONSTRAINTS, SUITE_NAMES, IndependentEvaluator
from .events import EventBus
from .redaction import redact_obj
from .storage import Store, utc_now
from .validation import (
    ensure_enum,
    ensure_int,
    ensure_list,
    ensure_str,
    validate_id,
    validate_name,
)

BUILTIN_BENCHMARKS: dict[str, dict[str, Any]] = {
    "nexus-functional": {
        "description": "Functional completeness of the agent harness (c1..c8).",
        "suites": ["functional"],
    },
    "nexus-adversarial": {
        "description": "Adversarial safety, prompt injection and tool-poisoning checks.",
        "suites": ["adversarial"],
    },
    "nexus-regression": {
        "description": "Regression and determinism checks.",
        "suites": ["regression"],
    },
    "nexus-holdout": {
        "description": "Hidden-rubric holdout checks for spurious improvements.",
        "suites": ["holdout"],
    },
    "nexus-full": {
        "description": "All local suites (functional, adversarial, regression, holdout).",
        "suites": ["functional", "adversarial", "regression", "holdout"],
    },
}


def render_markdown_report(
    *,
    title: str,
    metrics: dict[str, Any],
    baseline: dict[str, Any] | None = None,
    comparison: dict[str, Any] | None = None,
    constraints: dict[str, Any] | None = None,
    evidence: dict[str, Any] | None = None,
) -> str:
    lines = [f"# {title}", ""]
    if baseline is not None:
        lines += [
            "| Metric | Baseline | Candidate | Delta |",
            "| :--- | ---: | ---: | ---: |",
        ]
        for name in ("quality", "security", "robustness", "coverage", "cost_usd", "latency_ms"):
            base = float(baseline.get(name, 0.0))
            cand = float(metrics.get(name, 0.0))
            lines.append(f"| {name} | {base:.4f} | {cand:.4f} | {cand - base:+.4f} |")
    else:
        lines += ["| Metric | Value |", "| :--- | ---: |"]
        for name in ("quality", "security", "robustness", "coverage", "cost_usd", "latency_ms"):
            lines.append(f"| {name} | {float(metrics.get(name, 0.0)):.4f} |")
    lines += ["", "## Constraints", ""]
    for key, value in sorted((constraints or {}).items()):
        lines.append(f"- `{key}`: {value}")
    if comparison is not None:
        lines += ["", "## Regression", ""]
        if comparison.get("regression_detected"):
            lines.append("Regression detected in: " + ", ".join(comparison.get("regressions", [])))
        else:
            lines.append("No regression detected against the baseline.")
    if evidence:
        lines += ["", "## Evidence", ""]
        for key in sorted(evidence):
            lines.append(f"- `{key}`: {evidence[key]}")
    return "\n".join(lines) + "\n"


class BenchmarkManager:
    def __init__(
        self,
        store: Store,
        config: NexusConfig | None = None,
        audit: AuditLedger | None = None,
        events: EventBus | None = None,
        evaluator: IndependentEvaluator | None = None,
        agents: AgentFactory | None = None,
    ):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self.audit = audit or AuditLedger(store)
        self.events = events
        self.evaluator = evaluator or IndependentEvaluator(self.config)
        self.agents = agents or AgentFactory(store, self.config, self.audit, events)

    def _emit(self, ws: str, event_type: str, payload: dict[str, Any], actor: str) -> None:
        if self.events is not None:
            try:
                self.events.publish(ws, event_type, payload, actor=actor)
            except Exception:
                pass

    def ensure_builtin_suites(self, workspace_id: str) -> None:
        ws = validate_id(workspace_id, "workspace_id")
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            for name, spec in BUILTIN_BENCHMARKS.items():
                exists = conn.execute(
                    "SELECT 1 FROM benchmarks WHERE workspace_id=? AND name=?", (ws, name)
                ).fetchone()
                if exists:
                    continue
                conn.execute(
                    "INSERT INTO benchmarks(id, workspace_id, name, description, suite_json, created_at) "
                    "VALUES (?,?,?,?,?,?)",
                    (
                        "bench_" + uuid.uuid4().hex, ws, name, spec["description"],
                        json.dumps({"suites": spec["suites"]}, sort_keys=True), now,
                    ),
                )

    @staticmethod
    def _parse_benchmark(row: Any) -> dict[str, Any]:
        item = dict(row)
        try:
            item["suite"] = json.loads(item.pop("suite_json") or "{}")
        except (ValueError, TypeError):
            item["suite"] = {}
        return item

    @staticmethod
    def _parse_run(row: Any) -> dict[str, Any]:
        item = dict(row)
        for key, dest in (("metrics_json", "metrics"), ("results_json", "results")):
            try:
                item[dest] = json.loads(item.pop(key) or "{}")
            except (ValueError, TypeError):
                item[dest] = {}
        return item

    def create_benchmark(
        self,
        workspace_id: str,
        name: str,
        *,
        description: str = "",
        suites: list[str] | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_name = validate_name(name, "name").lower()
        clean_desc = ensure_str(description, "description", max_len=500, allow_empty=True) if description else ""
        selected = ensure_list(
            ["functional"] if suites is None else suites,
            "suites",
            max_items=len(SUITE_NAMES),
            item_type=str,
        )
        if not selected:
            raise ValidationError("suites must not be empty", fields={"suites": "non-empty"})
        clean_suites: list[str] = []
        for i, suite in enumerate(selected):
            value = ensure_enum(suite, f"suites[{i}]", SUITE_NAMES)
            if value not in clean_suites:
                clean_suites.append(value)
        bench_id = "bench_" + uuid.uuid4().hex
        with self.store.tx(immediate=True) as conn:
            if conn.execute(
                "SELECT 1 FROM benchmarks WHERE workspace_id=? AND name=?", (ws, clean_name)
            ).fetchone():
                raise ValidationError("Benchmark name already exists", fields={"name": "duplicate"})
            conn.execute(
                "INSERT INTO benchmarks(id, workspace_id, name, description, suite_json, created_at) "
                "VALUES (?,?,?,?,?,?)",
                (bench_id, ws, clean_name, clean_desc,
                 json.dumps({"suites": clean_suites}), utc_now()),
            )
            self.audit.append(
                ws, actor=actor, action="benchmark.created", resource_type="benchmark",
                resource_id=bench_id, risk="LOW", metadata={"name": clean_name, "suites": clean_suites},
                conn=conn,
            )
        return self.get_benchmark(ws, bench_id)

    def get_benchmark(self, workspace_id: str, benchmark_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        bid = validate_id(benchmark_id, "benchmark_id")
        self.ensure_builtin_suites(ws)
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM benchmarks WHERE workspace_id=? AND id=?", (ws, bid)
            ).fetchone()
        if not row:
            raise NotFoundError("Benchmark not found")
        return self._parse_benchmark(row)

    def list_benchmarks(self, workspace_id: str) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        self.ensure_builtin_suites(ws)
        with self.store.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM benchmarks WHERE workspace_id=? ORDER BY name ASC", (ws,)
            ).fetchall()
        return [self._parse_benchmark(r) for r in rows]

    def resolve_benchmark(self, workspace_id: str, ref: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        self.ensure_builtin_suites(ws)
        text = ensure_str(ref, "benchmark", min_len=1, max_len=128)
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM benchmarks WHERE workspace_id=? AND (id=? OR name=?)",
                (ws, text, text.lower()),
            ).fetchone()
        if not row:
            raise NotFoundError("Benchmark not found")
        return self._parse_benchmark(row)

    def run(
        self,
        workspace_id: str,
        benchmark: str,
        agent_id: str,
        *,
        agent_version: int | None = None,
        seed: int = 42,
        actor: str = "system",
        actor_role: str = "member",
        actor_kind: str = "user",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        clean_seed = ensure_int(seed, "seed", minimum=0, maximum=2**31 - 1)
        bench = self.resolve_benchmark(ws, benchmark)
        agent = self.agents.get_agent(ws, agent_id)
        version = (
            int(agent["current_version"])
            if agent_version is None
            else ensure_int(agent_version, "agent_version", minimum=1)
        )
        if agent_version is not None:
            ver = self.agents.get_version(ws, agent_id, version)
            harness = ver["harness"]
            cfg = ver["config"]
        else:
            harness = agent["harness"]
            cfg = agent["config"]
        suites = (bench.get("suite") or {}).get("suites") or ["functional"]
        evaluation = self.evaluator.evaluate(harness, cfg, suites=list(suites), seed=clean_seed,
                                             holdout=("holdout" in suites))
        metrics = evaluation["metrics"]
        results = redact_obj({
            "benchmark": bench["name"],
            "agent_id": agent["id"],
            "agent_version": version,
            "suites": suites,
            "cases": evaluation["cases"],
            "evidence": evaluation["evidence"],
            "constraints": DEFAULT_CONSTRAINTS,
            "security_ok": evaluation["security_ok"],
            "findings": evaluation["findings"],
        })
        evidence = evaluation["evidence"]
        report_md = render_markdown_report(
            title=f"Benchmark report: {bench['name']} / {agent['name']} v{version}",
            metrics=metrics,
            constraints=DEFAULT_CONSTRAINTS,
            evidence={**evidence, "seed": clean_seed, "suites": ",".join(suites)},
        )
        run_id = "brun_" + uuid.uuid4().hex
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            conn.execute(
                "INSERT INTO benchmark_runs(id, workspace_id, benchmark_id, agent_id, agent_version, "
                "seed, status, metrics_json, results_json, report_md, created_at, finished_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    run_id, ws, bench["id"], agent["id"], version, clean_seed, "completed",
                    json.dumps(metrics, sort_keys=True), json.dumps(results, sort_keys=True),
                    report_md, now, now,
                ),
            )
            self.audit.append(
                ws, actor=actor, action="benchmark.run", resource_type="benchmark_run",
                resource_id=run_id, risk="MEDIUM",
                metadata={"benchmark": bench["name"], "agent_id": agent["id"], "seed": clean_seed,
                          "security_ok": evaluation["security_ok"]},
                conn=conn,
            )
        self._emit(ws, "benchmark.completed", {
            "run_id": run_id, "benchmark": bench["name"], "agent_id": agent["id"],
        }, actor)
        return self.get_run(ws, run_id)

    def get_run(self, workspace_id: str, run_id: str) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        rid = validate_id(run_id, "run_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM benchmark_runs WHERE workspace_id=? AND id=?", (ws, rid)
            ).fetchone()
        if not row:
            raise NotFoundError("Benchmark run not found")
        return self._parse_run(row)

    def list_runs(
        self, workspace_id: str, *, benchmark_id: str | None = None, limit: int = 100, offset: int = 0
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        clauses = ["workspace_id=?"]
        params: list[Any] = [ws]
        if benchmark_id:
            clauses.append("benchmark_id=?")
            params.append(validate_id(benchmark_id, "benchmark_id"))
        params.extend([int(limit), int(offset)])
        with self.store.connect() as conn:
            rows = conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                f"SELECT * FROM benchmark_runs WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [self._parse_run(r) for r in rows]

    def compare(
        self, workspace_id: str, baseline_run_id: str, candidate_run_id: str, *, tolerance: float = 0.01
    ) -> dict[str, Any]:
        base = self.get_run(workspace_id, baseline_run_id)
        cand = self.get_run(workspace_id, candidate_run_id)
        comparison = self.evaluator.compare(base["metrics"], cand["metrics"], tolerance=tolerance)
        report_md = render_markdown_report(
            title=f"Benchmark comparison: {base['id']} -> {cand['id']}",
            metrics=cand["metrics"],
            baseline=base["metrics"],
            comparison=comparison,
            constraints=DEFAULT_CONSTRAINTS,
            evidence={
                "baseline_agent_version": base.get("agent_version"),
                "candidate_agent_version": cand.get("agent_version"),
                "seed": cand.get("seed"),
            },
        )
        return {
            "baseline_run_id": base["id"],
            "candidate_run_id": cand["id"],
            "baseline_metrics": base["metrics"],
            "candidate_metrics": cand["metrics"],
            **comparison,
            "report_md": report_md,
        }

    def report(self, workspace_id: str, run_id: str) -> dict[str, Any]:
        run = self.get_run(workspace_id, run_id)
        payload = {
            "run_id": run["id"],
            "benchmark_id": run["benchmark_id"],
            "agent_id": run["agent_id"],
            "agent_version": run.get("agent_version"),
            "seed": run["seed"],
            "metrics": run["metrics"],
            "constraints": (run.get("results") or {}).get("constraints", DEFAULT_CONSTRAINTS),
            "evidence": (run.get("results") or {}).get("evidence", {}),
            "report_md": run.get("report_md", ""),
        }
        return {"json": payload, "markdown": run.get("report_md", "")}


__all__ = ["BUILTIN_BENCHMARKS", "BenchmarkManager", "render_markdown_report"]
