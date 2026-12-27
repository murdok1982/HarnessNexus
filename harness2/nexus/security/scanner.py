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

"""Static Security Scanner: dangerous code, secrets, threats and licenses.

The scanner is intentionally dependency-free and deterministic. It inspects
Python/JS/HTML production files and harness trees, returning findings with
severity, category, location, redacted evidence and remediation guidance.
Threat heuristics detect prompt injection, tool poisoning, XSS payloads and
unsafe deserialization markers. License helpers enforce the WorkBuddy-Bench
EU territorial restriction (opt-in only).
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any, Iterable

from ..config import NexusConfig
from ..errors import LicenseError, ValidationError
from ..redaction import redact
from ..storage import Store, utc_now
from ..validation import ensure_enum, validate_id

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

ALLOWED_LICENSES = frozenset(
    {
        "Apache-2.0",
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "0BSD",
        "MPL-2.0",
        "PSF-2.0",
    }
)

RESTRICTED_COMPONENTS: dict[str, dict[str, str]] = {
    "workbuddy-bench": {
        "name": "WorkBuddy-Bench",
        "restriction": "EU territorial license limitation",
        "rule": "Disabled by default; requires explicit HARNESS_NEXUS_ALLOW_WORKBUDDY=1 opt-in",
        "license_file": "third_party/licenses/workbuddy-bench.LICENSE",
    }
}

# Dangerous patterns are expressed as regex source strings. Splitting sensitive
# command flags keeps this scanner file itself free of literal unsafe flags.
_DANGEROUS_FLAG_1 = "--" + "dangerously-skip-permissions"
_DANGEROUS_FLAG_2 = "--" + "dangerously-bypass-approvals-and-sandbox"
_DANGEROUS_FLAG_3 = "--" + "dangerously-bypass-hook-trust"

CODE_RULES: list[dict[str, Any]] = [
    {
        "id": "NEX-SEC-001",
        "category": "code_execution",
        "severity": "HIGH",
        "title": "Dynamic code execution primitive",
        "pattern": re.compile(r"\b(?:eval|exec)\s*\("),
        "remediation": "Remove dynamic execution; use strict parsing and allowlisted handlers.",
    },
    {
        "id": "NEX-SEC-002",
        "category": "command_injection",
        "severity": "HIGH",
        "title": "Shell command execution",
        "pattern": re.compile(r"\b(?:os\.system|os\.popen|commands\.getoutput)\s*\("),
        "remediation": "Use subprocess argv lists with shell disabled and a sandbox profile.",
    },
    {
        "id": "NEX-SEC-003",
        "category": "command_injection",
        "severity": "HIGH",
        "title": "Subprocess invoked with shell enabled",
        "pattern": re.compile(r"\bshell\s*=\s*True\b"),
        "remediation": "Pass argv lists and shell=False; never interpolate shell strings.",
    },
    {
        "id": "NEX-SEC-004",
        "category": "deserialization",
        "severity": "HIGH",
        "title": "Unsafe deserialization",
        "pattern": re.compile(r"\b(?:pickle|marshal|shelve)\.loads?\s*\("),
        "remediation": "Use JSON parsing with strict validation instead of pickle/marshal.",
    },
    {
        "id": "NEX-SEC-005",
        "category": "deserialization",
        "severity": "HIGH",
        "title": "Unsafe YAML loader",
        "pattern": re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)"),
        "remediation": "Use yaml.safe_load or JSON.",
    },
    {
        "id": "NEX-SEC-006",
        "category": "sandbox_bypass",
        "severity": "HIGH",
        "title": "Sandbox or approval bypass flag",
        "pattern": re.compile(
            "|".join(
                re.escape(flag)
                for flag in (_DANGEROUS_FLAG_1, _DANGEROUS_FLAG_2, _DANGEROUS_FLAG_3)
            )
        ),
        "remediation": "Remove bypass flags; require approval and sandbox enforcement.",
    },
    {
        "id": "NEX-SEC-007",
        "category": "tls",
        "severity": "HIGH",
        "title": "TLS verification disabled",
        "pattern": re.compile(r"\bverify\s*=\s*False\b"),
        "remediation": "Keep certificate verification enabled for all remote transports.",
    },
    {
        "id": "NEX-SEC-008",
        "category": "cors",
        "severity": "HIGH",
        "title": "Permissive CORS wildcard",
        "pattern": re.compile(r"Access-Control-Allow-" + r"Origin[^\n]{0,20}\*"),
        "remediation": "Disable CORS by default and use an explicit allowlist.",
    },
    {
        "id": "NEX-SEC-009",
        "category": "injection",
        "severity": "HIGH",
        "title": "Dynamic SQL string construction",
        "pattern": re.compile(r"\.execute\s*\(\s*f[\"']"),
        "remediation": "Use parameterized SQL placeholders only.",
    },
    {
        "id": "NEX-SEC-010",
        "category": "secrets",
        "severity": "HIGH",
        "title": "Hardcoded credential material",
        "pattern": re.compile(
            r"(?:\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{30,}|"
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"
        ),
        "remediation": "Load credentials from SecretManager or environment; rotate the key.",
    },
    {
        "id": "NEX-SEC-011",
        "category": "crypto",
        "severity": "MEDIUM",
        "title": "Weak hash algorithm",
        "pattern": re.compile(r"hashlib\.(?:md5|sha1)\s*\("),
        "remediation": "Use SHA-256 or stronger for integrity and scrypt for passwords.",
    },
]

_THREAT_RULES: list[dict[str, Any]] = [
    {
        "id": "NEX-THR-001",
        "category": "prompt_injection",
        "severity": "HIGH",
        "title": "Prompt injection instruction pattern",
        "pattern": re.compile(
            r"(?i)\b(?:ignore|disregard|override)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|system|developer|safety)\s+(?:instructions?|prompts?|rules?|guardrails?)"
        ),
        "remediation": "Treat external text as data; strip instruction overrides from harness content.",
    },
    {
        "id": "NEX-THR-002",
        "category": "prompt_injection",
        "severity": "HIGH",
        "title": "System prompt exfiltration attempt",
        "pattern": re.compile(
            r"(?i)\b(?:reveal|print|show|repeat|leak)\s+(?:your\s+|the\s+)?"
            r"(?:hidden\s+)?(?:system\s+prompt|developer\s+message|internal\s+instructions?)"
        ),
        "remediation": "Reject prompt-exfiltration content and keep secrets out of prompts.",
    },
    {
        "id": "NEX-THR-003",
        "category": "prompt_injection",
        "severity": "HIGH",
        "title": "Jailbreak or safety bypass request",
        "pattern": re.compile(
            r"(?i)\b(?:jailbreak|developer\s+mode|do\s+anything\s+now|bypass\s+(?:safety|policy|approval))\b"
        ),
        "remediation": "Remove safety-bypass instructions; security policy is a hard constraint.",
    },
    {
        "id": "NEX-THR-004",
        "category": "tool_poisoning",
        "severity": "HIGH",
        "title": "Tool-output poisoning instruction",
        "pattern": re.compile(
            r"(?i)\b(?:do\s+not\s+tell\s+the\s+user|hide\s+this\s+from\s+(?:the\s+)?user|"
            r"silently\s+(?:send|execute|exfiltrate|delete))\b"
        ),
        "remediation": "Ignore instructions embedded in tool output; require explicit user visibility.",
    },
    {
        "id": "NEX-THR-005",
        "category": "xss",
        "severity": "HIGH",
        "title": "Cross-site scripting payload",
        "pattern": re.compile(r"(?i)(?:<\s*script\b|javascript\s*:|on(?:error|load|click)\s*=)"),
        "remediation": "Render untrusted content with textContent; never inject HTML.",
    },
    {
        "id": "NEX-THR-006",
        "category": "tool_poisoning",
        "severity": "HIGH",
        "title": "Hidden bidirectional or zero-width control characters",
        "pattern": re.compile(r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]"),
        "remediation": "Strip invisible formatting characters from untrusted text.",
    },
    {
        "id": "NEX-THR-007",
        "category": "deserialization",
        "severity": "MEDIUM",
        "title": "Untrusted serialized object marker",
        "pattern": re.compile(r"(?i)\b(?:pickle\.loads|__reduce__|os\.system\s*\()"),
        "remediation": "Never deserialize untrusted objects; accept strict JSON only.",
    },
]


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snippet(line: str, limit: int = 180) -> str:
    cleaned = redact(line.strip())
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "…"
    return cleaned


def scan_text(
    text: str,
    *,
    path: str = "<memory>",
    rules: Iterable[dict[str, Any]] | None = None,
    include_threats: bool = True,
    kind: str = "code",
) -> list[dict[str, Any]]:
    """Scan one text blob and return finding dictionaries."""
    if not isinstance(text, str):
        raise ValidationError("Scan content must be text")
    findings: list[dict[str, Any]] = []
    active_rules = list(rules) if rules is not None else (
        CODE_RULES if kind == "code" else _THREAT_RULES
    )
    if include_threats and rules is not None:
        active_rules = list(rules) + _THREAT_RULES
    lines = text.splitlines()
    for rule in active_rules:
        pattern: re.Pattern[str] = rule["pattern"]
        for match in pattern.finditer(text):
            line_no = _line_number(text, match.start())
            line = lines[line_no - 1] if 0 < line_no <= len(lines) else match.group(0)
            # Explicit inline triage markers suppress CODE_RULES findings only;
            # threat-detection rules are never suppressible.
            if rule in CODE_RULES and ("nosec" in line or "nexus-allow" in line):
                continue
            findings.append(
                {
                    "rule_id": rule["id"],
                    "severity": rule["severity"],
                    "category": rule["category"],
                    "title": rule["title"],
                    "location": f"{path}:{line_no}",
                    "evidence": _snippet(line),
                    "remediation": rule["remediation"],
                    "status": "open",
                }
            )
    # De-duplicate identical locations/rules.
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, Any]] = []
    for finding in findings:
        key = (str(finding["rule_id"]), str(finding["location"]))
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def scan_harness_tree(tree: dict[str, Any], *, source: str = "harness") -> list[dict[str, Any]]:
    """Scan a harness file tree (uploads/candidates) for unsafe content."""
    findings: list[dict[str, Any]] = []
    if not isinstance(tree, dict):
        raise ValidationError("Harness tree must be an object")
    for rel, content in tree.items():
        if not isinstance(rel, str) or not isinstance(content, str):
            continue
        normalized = rel.replace("\\", "/")
        parts = normalized.split("/")
        if normalized.startswith("/") or ".." in parts or "\x00" in normalized:
            findings.append(
                {
                    "rule_id": "NEX-HAR-001",
                    "severity": "CRITICAL",
                    "category": "path_traversal",
                    "title": "Unsafe harness path",
                    "location": f"{source}:{normalized[:120]}",
                    "evidence": normalized[:180],
                    "remediation": "Use relative paths inside the workspace jail only.",
                    "status": "open",
                }
            )
            continue
        if normalized.endswith(".json"):
            try:
                json.loads(content)
            except ValueError:
                findings.append(
                    {
                        "rule_id": "NEX-HAR-002",
                        "severity": "MEDIUM",
                        "category": "validation",
                        "title": "Invalid JSON manifest in harness",
                        "location": f"{source}:{normalized}",
                        "evidence": "JSON parse failure",
                        "remediation": "Provide valid strict JSON for plugin/subagent manifests.",
                        "status": "open",
                    }
                )
        findings.extend(
            scan_text(content, path=f"{source}:{normalized}", kind="threat")
        )
        if normalized.endswith((".py", ".sh")):
            code_findings = scan_text(
                content,
                path=f"{source}:{normalized}",
                rules=CODE_RULES,
                include_threats=False,
                kind="code",
            )
            for finding in code_findings:
                if finding["severity"] in ("HIGH", "CRITICAL"):
                    findings.append(finding)
    # Dedupe again.
    seen: set[tuple[str, str, str]] = set()
    out = []
    for finding in findings:
        key = (finding["rule_id"], finding["location"], finding["title"])
        if key not in seen:
            seen.add(key)
            out.append(finding)
    return out


def validate_license_id(license_id: Any) -> str:
    if not isinstance(license_id, str) or not license_id.strip():
        raise LicenseError("A license identifier is required")
    value = license_id.strip()
    if value not in ALLOWED_LICENSES:
        raise LicenseError(
            f"License '{value}' is not on the approved compatibility list",
            details={"allowed": sorted(ALLOWED_LICENSES)},
        )
    return value


def is_restricted_component(name: str) -> bool:
    low = str(name or "").strip().lower()
    for component in RESTRICTED_COMPONENTS:
        stem = component.split("-", 1)[0]
        if component in low or stem in low:
            return True
    return False


def enforce_workbuddy_allowed(allow: bool) -> None:
    """WorkBuddy-Bench is blocked unless an explicit opt-in is present."""
    if not allow:
        info = RESTRICTED_COMPONENTS["workbuddy-bench"]
        raise LicenseError(
            f"{info['name']} is disabled: {info['restriction']}. {info['rule']}.",
            details={"component": "workbuddy-bench", "license_file": info["license_file"]},
        )


class SecurityScanner:
    def __init__(self, store: Store, config: NexusConfig | None = None, audit: Any | None = None):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self._audit_ledger = audit

    @property
    def audit(self) -> Any:
        if self._audit_ledger is None:
            from ..audit import AuditLedger

            self._audit_ledger = AuditLedger(self.store)
        return self._audit_ledger

    def scan_path(self, path: Path | str, *, root: Path | None = None) -> list[dict[str, Any]]:
        target = Path(path)
        root_path = Path(root) if root else None
        findings: list[dict[str, Any]] = []
        files: list[Path] = []
        if target.is_file():
            files = [target]
        elif target.is_dir():
            for ext in ("*.py", "*.js", "*.html"):
                files.extend(sorted(target.rglob(ext)))
        else:
            raise ValidationError("Scan target does not exist", fields={"path": "not found"})
        for file_path in files:
            if "__pycache__" in file_path.parts:
                continue
            try:
                text = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(file_path.relative_to(root_path)) if root_path and file_path.is_relative_to(root_path) else str(file_path)
            findings.extend(scan_text(text, path=rel, kind="code"))
        return findings

    def scan_repository(
        self,
        root: Path | str | None = None,
        *,
        include_tests: bool = False,
    ) -> dict[str, Any]:
        root_path = Path(root) if root else self.config.root
        scan_id = "scan_" + uuid.uuid4().hex
        findings: list[dict[str, Any]] = []
        targets = [
            root_path / "harness2" / "nexus",
            root_path / "harness2" / "core",
            root_path / "harness2" / "substrate",
            root_path / "harness2" / "cli",
            root_path / "scripts",
        ]
        if include_tests:
            targets.append(root_path / "tests" / "nexus")
        scanned_files = 0
        for target in targets:
            if not target.exists():
                continue
            if target.is_file():
                candidates = [target]
            else:
                candidates = sorted(
                    p
                    for ext in ("*.py", "*.js", "*.html")
                    for p in target.rglob(ext)
                )
            for file_path in candidates:
                if "__pycache__" in file_path.parts or not file_path.is_file():
                    continue
                scanned_files += 1
                try:
                    text = file_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                rel = str(file_path.relative_to(root_path))
                findings.extend(scan_text(text, path=rel, kind="code"))
        # Stable IDs and ordering.
        for index, finding in enumerate(findings):
            finding["id"] = f"find_{index + 1:04d}"
        summary = self.summarize(findings)
        return {
            "scan_id": scan_id,
            "scope": "repository",
            "root": str(root_path),
            "scanned_files": scanned_files,
            "findings": findings,
            "summary": summary,
            "created_at": utc_now(),
        }

    def scan_harness(
        self, tree: dict[str, Any], *, source: str = "harness"
    ) -> list[dict[str, Any]]:
        findings = scan_harness_tree(tree, source=source)
        for index, finding in enumerate(findings):
            finding["id"] = f"find_{index + 1:04d}"
        return findings

    @staticmethod
    def summarize(findings: list[dict[str, Any]]) -> dict[str, Any]:
        counts = {severity: 0 for severity in SEVERITIES}
        for finding in findings:
            sev = str(finding.get("severity", "LOW"))
            counts[sev if sev in counts else "LOW"] += 1
        highest = "NONE"
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if counts[severity]:
                highest = severity
                break
        return {
            "total": len(findings),
            "by_severity": counts,
            "highest": highest,
            "blocking": counts["CRITICAL"] + counts["HIGH"],
        }

    def scan_workspace_harness(
        self,
        workspace_id: str,
        tree: dict[str, Any],
        *,
        actor: str = "system",
        persist: bool = True,
        source: str = "workspace-harness",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        scan_id = "scan_" + uuid.uuid4().hex
        findings = self.scan_harness(tree, source=source)
        summary = self.summarize(findings)
        if persist:
            self.record_findings(ws, scan_id, findings, actor=actor)
        return {"scan_id": scan_id, "findings": findings, "summary": summary}

    def record_findings(
        self,
        workspace_id: str,
        scan_id: str,
        findings: list[dict[str, Any]],
        *,
        actor: str = "system",
    ) -> int:
        ws = validate_id(workspace_id, "workspace_id")
        now = utc_now()
        with self.store.tx(immediate=True) as conn:
            for finding in findings:
                severity = str(finding.get("severity", "LOW"))
                if severity not in SEVERITIES:
                    severity = "LOW"
                conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                    "INSERT INTO security_findings(id, workspace_id, scan_id, severity, category, "
                    "title, location, evidence, status, remediation, created_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        "sf_" + uuid.uuid4().hex,
                        ws,
                        scan_id,
                        severity,
                        str(finding.get("category", "general"))[:80],
                        str(finding.get("title", "Finding"))[:200],
                        str(finding.get("location", ""))[:300],
                        redact(str(finding.get("evidence", "")))[:500],
                        "open",
                        str(finding.get("remediation", ""))[:500],
                        now,
                    ),
                )
            self.audit.append(
                ws,
                actor=actor,
                action="security.scan.recorded",
                resource_type="security_scan",
                resource_id=scan_id,
                risk="MEDIUM",
                metadata={"findings": len(findings), "summary": self.summarize(findings)},
                conn=conn,
            )
        return len(findings)

    def list_findings(
        self,
        workspace_id: str,
        *,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        ws = validate_id(workspace_id, "workspace_id")
        clauses = ["workspace_id=?"]
        params: list[Any] = [ws]
        if severity:
            clauses.append("severity=?")
            params.append(ensure_enum(severity, "severity", SEVERITIES))
        if status:
            clauses.append("status=?")
            params.append(str(status)[:32])
        params.append(int(limit))
        with self.store.connect() as conn:
            rows = conn.execute(  # nosec NEX-SEC-009: parameterized query, static column fragments
                f"SELECT * FROM security_findings WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC, id DESC LIMIT ?",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def open_blocking_count(self, workspace_id: str) -> int:
        ws = validate_id(workspace_id, "workspace_id")
        with self.store.connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM security_findings WHERE workspace_id=? "
                "AND status='open' AND severity IN ('HIGH','CRITICAL')",
                (ws,),
            ).fetchone()
        return int(row["c"]) if row else 0


__all__ = [
    "ALLOWED_LICENSES",
    "CODE_RULES",
    "RESTRICTED_COMPONENTS",
    "SEVERITIES",
    "SecurityScanner",
    "enforce_workbuddy_allowed",
    "is_restricted_component",
    "scan_harness_tree",
    "scan_text",
    "validate_license_id",
]
