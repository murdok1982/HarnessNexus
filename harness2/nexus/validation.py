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

"""Strict stdlib schema validation at every external boundary.

No eval, pickle, yaml or shell parsing is used. Validators return normalized
values or raise :class:`ValidationError` with per-field errors.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any, Iterable

from .errors import ValidationError

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._()/+-]{0,99}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

CLASSIFICATIONS = ("public", "internal", "confidential", "secret")
RISKS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
ROLES = ("viewer", "member", "admin", "owner")
ROLE_RANK = {"viewer": 1, "member": 2, "admin": 3, "owner": 4}
MEMORY_KINDS = ("episodic", "semantic", "procedural", "strategic", "negative")
MEMORY_STATUSES = ("active", "invalidated", "superseded", "expired", "contradicted")
PROVIDER_KINDS = ("ollama", "llamacpp", "openai-compatible")
TOOL_RISKS = RISKS


def canonical_json(value: Any) -> str:
    """Deterministic JSON used for content hashes and audit chain entries."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def ensure_dict(value: Any, field_name: str = "body") -> dict:
    if not isinstance(value, dict):
        raise ValidationError(f"{field_name} must be an object", fields={field_name: "must be object"})
    return value


def ensure_str(
    value: Any,
    field_name: str,
    *,
    min_len: int = 0,
    max_len: int = 4096,
    pattern: re.Pattern[str] | None = None,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string", fields={field_name: "must be string"})
    if CONTROL_RE.search(value):
        raise ValidationError(
            f"{field_name} contains disallowed control characters",
            fields={field_name: "control characters not allowed"},
        )
    text = value.strip()
    if not allow_empty and not text:
        if min_len == 0:
            raise ValidationError(f"{field_name} must not be empty", fields={field_name: "required"})
    if len(text) < min_len:
        raise ValidationError(
            f"{field_name} must be at least {min_len} characters",
            fields={field_name: f"min length {min_len}"},
        )
    if len(text) > max_len:
        raise ValidationError(
            f"{field_name} must be at most {max_len} characters",
            fields={field_name: f"max length {max_len}"},
        )
    if pattern is not None and text and not pattern.fullmatch(text):
        raise ValidationError(f"{field_name} has invalid format", fields={field_name: "invalid format"})
    return text


def ensure_int(
    value: Any, field_name: str, *, minimum: int | None = None, maximum: int | None = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field_name} must be an integer", fields={field_name: "must be integer"})
    if minimum is not None and value < minimum:
        raise ValidationError(
            f"{field_name} must be >= {minimum}", fields={field_name: f"min {minimum}"}
        )
    if maximum is not None and value > maximum:
        raise ValidationError(
            f"{field_name} must be <= {maximum}", fields={field_name: f"max {maximum}"}
        )
    return value


def ensure_number(
    value: Any,
    field_name: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{field_name} must be a number", fields={field_name: "must be number"})
    number = float(value)
    if math.isnan(number) or math.isinf(number):
        raise ValidationError(f"{field_name} must be finite", fields={field_name: "must be finite"})
    if minimum is not None and number < minimum:
        raise ValidationError(
            f"{field_name} must be >= {minimum}", fields={field_name: f"min {minimum}"}
        )
    if maximum is not None and number > maximum:
        raise ValidationError(
            f"{field_name} must be <= {maximum}", fields={field_name: f"max {maximum}"}
        )
    return number


def ensure_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{field_name} must be a boolean", fields={field_name: "must be boolean"})
    return value


def ensure_list(
    value: Any, field_name: str, *, max_items: int = 500, item_type: type | None = None
) -> list:
    if not isinstance(value, list):
        raise ValidationError(f"{field_name} must be a list", fields={field_name: "must be list"})
    if len(value) > max_items:
        raise ValidationError(
            f"{field_name} must have at most {max_items} items",
            fields={field_name: f"max items {max_items}"},
        )
    if item_type is not None:
        for i, item in enumerate(value):
            if not isinstance(item, item_type):
                raise ValidationError(
                    f"{field_name}[{i}] has invalid type",
                    fields={f"{field_name}[{i}]": f"must be {item_type.__name__}"},
                )
    return value


def ensure_enum(value: Any, field_name: str, allowed: Iterable[str]) -> str:
    allowed_tuple = tuple(allowed)
    if not isinstance(value, str) or value not in allowed_tuple:
        raise ValidationError(
            f"{field_name} must be one of {', '.join(allowed_tuple)}",
            fields={field_name: f"one of {', '.join(allowed_tuple)}"},
        )
    return value


def validate_id(value: Any, field_name: str = "id") -> str:
    return ensure_str(value, field_name, max_len=128, pattern=ID_RE)


def validate_slug(value: Any, field_name: str = "slug") -> str:
    return ensure_str(value, field_name, max_len=64, pattern=SLUG_RE)


def validate_username(value: Any) -> str:
    return ensure_str(value, "username", min_len=3, max_len=64, pattern=USERNAME_RE)


def validate_name(value: Any, field_name: str = "name") -> str:
    return ensure_str(value, field_name, min_len=1, max_len=100, pattern=NAME_RE)


def validate_classification(value: Any, field_name: str = "classification") -> str:
    return ensure_enum(value, field_name, CLASSIFICATIONS)


def validate_tags(value: Any, field_name: str = "tags") -> list[str]:
    items = ensure_list(value, field_name, max_items=32, item_type=str)
    out: list[str] = []
    for i, tag in enumerate(items):
        out.append(ensure_str(tag, f"{field_name}[{i}]", max_len=64, pattern=TAG_RE))
    return out


@dataclass(frozen=True)
class Field:
    type: str = "str"  # str|int|number|bool|list|dict
    required: bool = True
    default: Any = None
    min_len: int = 0
    max_len: int = 4096
    minimum: float | None = None
    maximum: float | None = None
    allowed: tuple[str, ...] | None = None
    pattern: re.Pattern[str] | None = None
    item_type: str | None = None
    max_items: int = 500
    allow_empty: bool = False


def validate_object(
    data: Any,
    schema: dict[str, Field],
    *,
    field_name: str = "body",
    allow_unknown: bool = False,
) -> dict:
    """Validate a dict against a declarative schema, accumulating field errors."""
    obj = ensure_dict(data, field_name)
    errors: dict[str, str] = {}
    out: dict[str, Any] = {}
    if not allow_unknown:
        for key in obj:
            if key not in schema:
                errors[str(key)] = "unknown field"
    for key, spec in schema.items():
        present = key in obj
        if not present:
            if spec.required:
                errors[key] = "required"
            elif spec.default is not None:
                out[key] = spec.default
            continue
        value = obj[key]
        try:
            if value is None and not spec.required:
                out[key] = None
                continue
            if spec.type == "str":
                parsed = ensure_str(
                    value,
                    key,
                    min_len=spec.min_len,
                    max_len=spec.max_len,
                    pattern=spec.pattern,
                    allow_empty=spec.allow_empty,
                )
                if spec.allowed is not None and parsed not in spec.allowed:
                    raise ValidationError(
                        f"{key} must be one of {', '.join(spec.allowed)}",
                        fields={key: f"one of {', '.join(spec.allowed)}"},
                    )
                out[key] = parsed
            elif spec.type == "int":
                out[key] = ensure_int(
                    value, key, minimum=spec.minimum, maximum=spec.maximum
                )
            elif spec.type == "number":
                out[key] = ensure_number(
                    value, key, minimum=spec.minimum, maximum=spec.maximum
                )
            elif spec.type == "bool":
                out[key] = ensure_bool(value, key)
            elif spec.type == "list":
                items = ensure_list(value, key, max_items=spec.max_items)
                if spec.item_type == "str":
                    items = [
                        ensure_str(v, f"{key}[{i}]", max_len=256)
                        for i, v in enumerate(items)
                    ]
                elif spec.item_type == "dict":
                    if any(not isinstance(v, dict) for v in items):
                        raise ValidationError(
                            f"{key} items must be objects", fields={key: "must contain objects"}
                        )
                out[key] = items
            elif spec.type == "dict":
                out[key] = ensure_dict(value, key)
            else:  # pragma: no cover - schema programming error
                raise ValidationError(f"unknown schema type for {key}")
        except ValidationError as exc:
            errors.update(exc.fields or {key: exc.message})
    if errors:
        raise ValidationError("Validation failed", fields=errors)
    return out


def parse_pagination(query: dict[str, list[str]], *, default_limit: int = 50, max_limit: int = 200
                    ) -> tuple[int, int]:
    def _one(name: str, default: int) -> int:
        values = query.get(name) or []
        if not values:
            return default
        raw = values[0]
        try:
            return int(raw)
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                f"{name} must be an integer", fields={name: "must be integer"}
            ) from exc

    limit = _one("limit", default_limit)
    offset = _one("offset", 0)
    if not 1 <= limit <= max_limit:
        raise ValidationError(
            f"limit must be between 1 and {max_limit}", fields={"limit": f"range 1..{max_limit}"}
        )
    if offset < 0:
        raise ValidationError("offset must be >= 0", fields={"offset": "min 0"})
    return limit, offset


def parse_json_bytes(raw: bytes, *, max_bytes: int = 1_048_576) -> Any:
    if len(raw) > max_bytes:
        from .errors import PayloadTooLargeError

        raise PayloadTooLargeError("Request body exceeds the allowed size")
    if not raw:
        return {}
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("Body must be valid UTF-8") from exc
    def _reject_constant(value: str) -> Any:
        raise ValidationError(
            "Body is not valid JSON", fields={"body": f"non-standard JSON constant {value}"}
        )

    try:
        return json.loads(text, parse_constant=_reject_constant)
    except ValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise ValidationError(
            "Body is not valid JSON", fields={"body": f"invalid JSON at position {exc.pos}"}
        ) from exc


def validate_harness_tree(
    data: Any,
    *,
    max_files: int = 200,
    max_file_bytes: int = 262_144,
    max_total_bytes: int = 1_048_576,
) -> dict[str, str]:
    """Validate an inbound harness tree: only relative safe paths and UTF-8 text."""
    obj = ensure_dict(data, "harness")
    if len(obj) > max_files:
        raise ValidationError(
            f"harness may contain at most {max_files} files",
            fields={"harness": f"max {max_files} files"},
        )
    total = 0
    out: dict[str, str] = {}
    errors: dict[str, str] = {}
    for raw_path, content in obj.items():
        if not isinstance(raw_path, str) or not isinstance(content, str):
            errors[str(raw_path)[:80]] = "path and content must be strings"
            continue
        rel = raw_path.strip().replace("\\", "/")
        if (
            not rel
            or rel.startswith("/")
            or ".." in rel.split("/")
            or len(rel) > 255
            or CONTROL_RE.search(rel)
        ):
            errors[raw_path[:80]] = "unsafe path"
            continue
        while rel.startswith("./"):
            rel = rel[2:]
        if not rel:
            errors[raw_path[:80]] = "empty path"
            continue
        encoded = content.encode("utf-8")
        if "\x00" in content:
            errors[rel] = "NUL byte not allowed"
            continue
        if len(encoded) > max_file_bytes:
            errors[rel] = f"file exceeds {max_file_bytes} bytes"
            continue
        total += len(encoded)
        out[rel] = content
    if total > max_total_bytes:
        raise ValidationError(
            "harness exceeds total size limit", fields={"harness": f"max {max_total_bytes} bytes"}
        )
    if errors:
        raise ValidationError("Invalid harness tree", fields=errors)
    return out


def validate_json_schema_export(schema: dict[str, Field]) -> dict:
    """Export our Field schema as a JSON Schema object for API discoverability."""
    props: dict[str, Any] = {}
    required: list[str] = []
    for key, spec in schema.items():
        prop: dict[str, Any] = {}
        if spec.type == "str":
            prop["type"] = "string"
            if spec.min_len:
                prop["minLength"] = spec.min_len
            if spec.max_len != 4096:
                prop["maxLength"] = spec.max_len
            if spec.allowed:
                prop["enum"] = list(spec.allowed)
        elif spec.type == "int":
            prop["type"] = "integer"
        elif spec.type == "number":
            prop["type"] = "number"
        elif spec.type == "bool":
            prop["type"] = "boolean"
        elif spec.type == "list":
            prop["type"] = "array"
            if spec.item_type:
                prop["items"] = {"type": spec.item_type}
        elif spec.type == "dict":
            prop["type"] = "object"
        if spec.minimum is not None:
            prop["minimum"] = spec.minimum
        if spec.maximum is not None:
            prop["maximum"] = spec.maximum
        props[key] = prop
        if spec.required:
            required.append(key)
    out: dict[str, Any] = {"type": "object", "properties": props, "additionalProperties": False}
    if required:
        out["required"] = required
    return out


__all__ = [
    "Field",
    "canonical_json",
    "ensure_bool",
    "ensure_dict",
    "ensure_enum",
    "ensure_int",
    "ensure_list",
    "ensure_number",
    "ensure_str",
    "parse_json_bytes",
    "parse_pagination",
    "validate_classification",
    "validate_harness_tree",
    "validate_id",
    "validate_json_schema_export",
    "validate_name",
    "validate_object",
    "validate_slug",
    "validate_tags",
    "validate_username",
    "CLASSIFICATIONS",
    "RISKS",
    "ROLES",
    "ROLE_RANK",
    "MEMORY_KINDS",
    "MEMORY_STATUSES",
    "PROVIDER_KINDS",
]
