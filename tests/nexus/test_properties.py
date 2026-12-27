"""Property-based tests (Hypothesis) for validation, redaction, paths, DAGs, audit and evaluator (AC-38)."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from harness2.nexus.audit import AuditLedger
from harness2.nexus.errors import NexusError, SandboxError, ValidationError
from harness2.nexus.evaluators import IndependentEvaluator
from harness2.nexus.harness import NexusSurface
from harness2.nexus.mesh import validate_dag
from harness2.nexus.redaction import clear_registered_secrets, redact, register_secret
from harness2.nexus.security.sandbox import safe_read_text, safe_write_text
from harness2.nexus.storage import Store
from harness2.nexus.validation import parse_json_bytes, validate_name, validate_slug
from harness2.nexus.workflows import topological_order

SETTINGS = settings(
    max_examples=40,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)


@SETTINGS
@given(text=st.text(max_size=160))
def test_validators_never_raise_unexpected_exceptions(text: str):
    for fn in (validate_name, validate_slug):
        try:
            result = fn(text)
        except ValidationError:
            pass
        else:
            assert isinstance(result, str) and len(result) <= 100
    # parse_json_bytes handles arbitrary bytes without executing anything.
    raw = text.encode("utf-8", errors="ignore")
    try:
        parsed = parse_json_bytes(raw, max_bytes=4096)
    except NexusError:
        pass
    else:
        assert parsed is not None


def test_parse_json_bytes_never_evaluates_code():
    for payload in (
        b"__import__('os').system('echo pwn')",
        b"eval('1+1')",
        b"\x80\x04\x95\x00\x00\x00\x00\x00\x00\x00\x00.",
        b"{\"a\": 1} trailing",
        b"NaN",
    ):
        with pytest.raises(Exception):
            parse_json_bytes(payload, max_bytes=1024)


@SETTINGS
@given(
    token_hex=st.text(alphabet="0123456789abcdef", min_size=16, max_size=40),
    prefix=st.text(alphabet="abc XYZ._-", max_size=40),
    suffix=st.text(alphabet="abc XYZ._-", max_size=40),
)
def test_redaction_removes_registered_secret_and_is_idempotent(token_hex: str, prefix: str, suffix: str):
    secret = f"secret-{token_hex}"
    clear_registered_secrets()
    register_secret(secret)
    try:
        text = f"{prefix}{secret}{suffix}"
        redacted = redact(text)
        assert secret not in redacted
        assert redact(redacted) == redacted
    finally:
        clear_registered_secrets()


@SETTINGS
@given(
    parts=st.lists(
        st.sampled_from(["a", "b", "..", ".", "", "file.txt", "sub", "/", "\\", " ", "c"]),
        min_size=1,
        max_size=6,
    )
)
def test_safe_path_io_stays_inside_jail(parts: list[str]):
    with tempfile.TemporaryDirectory(prefix="nexus-prop-") as tmp:
        root = Path(tmp) / "root"
        root.mkdir()
        rel = "/".join(parts)
        try:
            result = safe_write_text(root, rel, "payload")
        except SandboxError:
            pass
        else:
            resolved = result.resolve()
            assert resolved == root.resolve() or root.resolve() in resolved.parents
            assert safe_read_text(root, rel) == "payload"


@SETTINGS
@given(
    edges=st.lists(
        st.tuples(st.integers(min_value=0, max_value=5), st.integers(min_value=0, max_value=5)),
        max_size=12,
    )
)
def test_topological_order_and_cycle_detection_properties(edges: list[tuple[int, int]]):
    n = 6
    nodes = [f"n{i}" for i in range(n)]
    # Build a guaranteed DAG: only earlier -> later dependency edges.
    deps: dict[str, list[str]] = {nodes[i]: [] for i in range(n)}
    for a, b in edges:
        low, high = (a, b) if a <= b else (b, a)
        if low != high and nodes[low] not in deps[nodes[high]]:
            deps[nodes[high]].append(nodes[low])
    order = validate_dag(deps)
    assert sorted(order) == sorted(nodes)
    for i, node in enumerate(order):
        for dep in deps[node]:
            assert order.index(dep) < i
    # Adding a back-edge from first to last always creates a cycle when n >= 2.
    cyclic = {k: list(v) for k, v in deps.items()}
    cyclic[nodes[0]].append(nodes[-1])
    cyclic[nodes[-1]].append(nodes[0])
    with pytest.raises(ValidationError):
        validate_dag(cyclic)
    # Task-level topological_order mirrors DAG validation.
    tasks = [{"id": node, "deps": deps[node]} for node in nodes]
    task_order = topological_order(tasks)
    assert sorted(task_order) == sorted(nodes)


@SETTINGS
@given(
    actions=st.lists(
        st.sampled_from(["agent.created", "memory.created", "tool.invoke", "forge.completed", "mesh.run"]),
        min_size=1,
        max_size=8,
    )
)
def test_audit_hash_chain_property(actions: list[str]):
    with tempfile.TemporaryDirectory(prefix="nexus-audit-") as tmp:
        store = Store(Path(tmp) / "audit.sqlite3")
        store.init()
        ledger = AuditLedger(store)
        previous = ledger.head()["head"]
        for index, action in enumerate(actions):
            entry = ledger.append(
                "ws_prop",
                actor="hypothesis",
                action=action,
                resource_type="prop",
                resource_id=str(index),
                risk="LOW",
                metadata={"index": index},
            )
            assert entry["prev_hash"] == previous
            previous = entry["entry_hash"]
            verification = ledger.verify()
            assert verification["ok"] is True
            assert verification["head"] == previous
            assert verification["checked"] == index + 1
        assert ledger.head()["entries"] == len(actions)


@SETTINGS
@given(
    extra=st.text(alphabet="abcdefghijklmnopqrstuvwxyz ,.", min_size=1, max_size=120),
    max_steps=st.integers(min_value=1, max_value=100),
    seed=st.integers(min_value=0, max_value=10_000),
)
def test_evaluator_metrics_bounded_and_deterministic(extra: str, max_steps: int, seed: int):
    surface = NexusSurface()
    harness = surface.template("general")
    harness["AGENTS.md"] = harness["AGENTS.md"].rstrip() + "\n" + extra
    config = {
        "allowed_tools": ["text_stats"],
        "permissions": ["tool:use"],
        "budget_usd": 1.0,
        "max_steps": max_steps,
        "temperature": 0.2,
    }
    evaluator = IndependentEvaluator()
    first = evaluator.evaluate(harness, config, seed=seed)
    second = evaluator.evaluate(harness, config, seed=seed)
    assert first["metrics"] == second["metrics"]
    for name in ("quality", "security", "robustness", "coverage"):
        assert 0.0 <= first["metrics"][name] <= 1.0
    assert first["metrics"]["cost_usd"] >= 0.0
    assert first["metrics"]["latency_ms"] >= 0.0
    expected_hash = first["evidence"]["content_hash"]
    assert second["evidence"]["content_hash"] == expected_hash
    assert len(expected_hash) == 64
