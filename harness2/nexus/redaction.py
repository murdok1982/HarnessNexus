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

"""Central secret redaction for logs, audit metadata, errors and API output."""

from __future__ import annotations

import re
import threading
from typing import Any

_LOCK = threading.RLock()
_SECRET_VALUES: set[str] = set()

_SENSITIVE_KEYS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "client_secret",
    "access_key",
    "session",
    "csrf",
    "credential",
)

_PATTERNS = [
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\b(?:password|passwd|secret|token|api[_-]?key|authorization)\s*[=:]\s*\S+", re.I),
]

_MAX_REDACT_INPUT = 200_000


def register_secret(value: str) -> None:
    """Register a secret value so it is always masked in logs/audit/errors."""
    if not isinstance(value, str):
        return
    cleaned = value.strip()
    if len(cleaned) < 6:
        return
    with _LOCK:
        if len(_SECRET_VALUES) > 5000:
            return
        _SECRET_VALUES.add(cleaned)


def clear_registered_secrets() -> None:
    with _LOCK:
        _SECRET_VALUES.clear()


def is_sensitive_key(key: str) -> bool:
    low = str(key).lower()
    return any(part in low for part in _SENSITIVE_KEYS)


def redact(text: Any) -> str:
    value = str(text)
    if len(value) > _MAX_REDACT_INPUT:
        value = value[:_MAX_REDACT_INPUT] + "…[truncated]"
    with _LOCK:
        registered = sorted(_SECRET_VALUES, key=len, reverse=True)
    for secret in registered:
        if secret and secret in value:
            value = value.replace(secret, "[REDACTED]")
    value = _PATTERNS[0].sub(r"\1[REDACTED]", value)
    for pattern in _PATTERNS[1:]:
        value = pattern.sub("[REDACTED]", value)
    return value


def redact_obj(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact dict/list structures without mutating the input."""
    if _depth > 12:
        return "[REDACTED_DEPTH]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if is_sensitive_key(key_str) and not isinstance(item, (dict, list)):
                out[key_str] = "[REDACTED]" if item not in (None, "") else item
            elif is_sensitive_key(key_str) and key_str.lower() in ("permissions", "scopes"):
                out[key_str] = redact_obj(item, _depth=_depth + 1)
            else:
                out[key_str] = redact_obj(item, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        return [redact_obj(item, _depth=_depth + 1) for item in list(value)[:1000]]
    return redact(value)


__all__ = [
    "clear_registered_secrets",
    "is_sensitive_key",
    "redact",
    "redact_obj",
    "register_secret",
]
