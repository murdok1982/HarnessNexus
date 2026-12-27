"""Strict validation and structured error tests (AC-04)."""

from __future__ import annotations

import json

import pytest

from harness2.nexus.errors import (
    LicenseError,
    NexusError,
    PayloadTooLargeError,
    PolicyError,
    RateLimitError,
    ValidationError,
)
from harness2.nexus.validation import (
    Field,
    ensure_bool,
    ensure_dict,
    ensure_enum,
    ensure_int,
    ensure_list,
    ensure_number,
    ensure_str,
    parse_json_bytes,
    parse_pagination,
    validate_classification,
    validate_id,
    validate_name,
    validate_object,
    validate_slug,
    validate_tags,
    validate_username,
)


def test_error_envelope_is_structured_and_safe():
    err = ValidationError("Validation failed", fields={"name": "required"})
    env = err.envelope("req_123")
    assert env == {
        "error": {
            "code": "validation_error",
            "message": "Validation failed",
            "requestId": "req_123",
            "fields": {"name": "required"},
        }
    }
    assert "Traceback" not in json.dumps(env)
    assert "test_validation" not in json.dumps(env)
    rl = RateLimitError(retry_after=0)
    assert rl.retry_after == 1 and rl.status == 429
    assert PolicyError("denied").status == 403
    assert LicenseError("restricted").code == "license_blocked"
    assert NexusError("x", status=418, code="teapot").envelope()["error"]["code"] == "teapot"


def test_string_and_identifier_validators():
    assert ensure_str("  hello  ", "name") == "hello"
    for bad in (None, 123, b"bytes"):
        with pytest.raises(ValidationError):
            ensure_str(bad, "name")
    with pytest.raises(ValidationError):
        ensure_str("", "name")
    with pytest.raises(ValidationError):
        ensure_str("a\x00b", "name")
    with pytest.raises(ValidationError):
        ensure_str("x" * 101, "name", max_len=100)
    assert validate_id("ws_abc123") == "ws_abc123"
    for bad_id in ("../etc", "a b", "a/b", "-lead", "", "x" * 129):
        with pytest.raises(ValidationError):
            validate_id(bad_id, "id")
    assert validate_slug("my-agent_1") == "my-agent_1"
    for bad_slug in ("MyAgent", "has space", "-bad", "a/b"):
        with pytest.raises(ValidationError):
            validate_slug(bad_slug)
    assert validate_username("valid.user-1") == "valid.user-1"
    for bad_user in ("ab", "bad user", "bad/name", "x" * 65, "semi;colon"):
        with pytest.raises(ValidationError):
            validate_username(bad_user)
    assert validate_name("Agent (v2)") == "Agent (v2)"
    with pytest.raises(ValidationError):
        validate_name("Bad\nName")
    assert validate_classification("secret") == "secret"
    with pytest.raises(ValidationError):
        validate_classification("top-secret")
    assert validate_tags(["a", "env:prod"]) == ["a", "env:prod"]
    with pytest.raises(ValidationError):
        validate_tags("not-a-list")
    with pytest.raises(ValidationError):
        validate_tags(["bad tag"])
    with pytest.raises(ValidationError):
        validate_tags([str(i) for i in range(33)])


def test_numeric_bool_list_dict_validators():
    assert ensure_int(5, "n", minimum=1, maximum=10) == 5
    for bad in (True, 1.5, "3", None):
        with pytest.raises(ValidationError):
            ensure_int(bad, "n")
    with pytest.raises(ValidationError):
        ensure_int(0, "n", minimum=1)
    with pytest.raises(ValidationError):
        ensure_int(11, "n", maximum=10)
    assert ensure_number(1.5, "x", minimum=0, maximum=2) == 1.5
    for bad in (True, "1.5", float("nan"), float("inf")):
        with pytest.raises(ValidationError):
            ensure_number(bad, "x")
    assert ensure_bool(True, "flag") is True
    with pytest.raises(ValidationError):
        ensure_bool(1, "flag")
    assert ensure_list([1, 2], "xs") == [1, 2]
    with pytest.raises(ValidationError):
        ensure_list("nope", "xs")
    with pytest.raises(ValidationError):
        ensure_list([1, "two"], "xs", item_type=int)
    with pytest.raises(ValidationError):
        ensure_list(list(range(5)), "xs", max_items=3)
    assert ensure_dict({"a": 1}, "obj") == {"a": 1}
    with pytest.raises(ValidationError):
        ensure_dict([], "obj")
    assert ensure_enum("b", "letter", ("a", "b")) == "b"
    with pytest.raises(ValidationError):
        ensure_enum("c", "letter", ("a", "b"))


def test_validate_object_accumulates_errors():
    schema = {
        "name": Field(type="str", min_len=1, max_len=20),
        "count": Field(type="int", minimum=1, default=3),
        "mode": Field(type="str", allowed=("a", "b"), required=False),
        "tags": Field(type="list", item_type="str", required=False),
    }
    result = validate_object({"name": "ok", "count": 2, "tags": ["x"]}, schema)
    assert result == {"name": "ok", "count": 2, "tags": ["x"]}
    with pytest.raises(ValidationError) as exc:
        validate_object({"name": "ok", "count": "bad", "mode": "z", "extra": True, "tags": [1]}, schema)
    fields = exc.value.fields
    assert fields["count"] == "must be integer"
    assert fields["mode"] == "one of a, b"
    assert fields["extra"] == "unknown field"
    assert "tags[0]" in fields
    with pytest.raises(ValidationError) as missing:
        validate_object({"count": 1}, schema)
    assert missing.value.fields == {"name": "required"}


def test_pagination_and_json_parsing():
    assert parse_pagination({}) == (50, 0)
    assert parse_pagination({"limit": ["10"], "offset": ["5"]}) == (10, 5)
    for bad in ({"limit": ["0"]}, {"limit": ["201"]}, {"limit": ["abc"]}, {"offset": ["-1"]}):
        with pytest.raises(ValidationError):
            parse_pagination(bad)
    assert parse_json_bytes(b"") == {}
    assert parse_json_bytes(b'{"a": 1}') == {"a": 1}
    with pytest.raises(ValidationError):
        parse_json_bytes(b"{not json")
    with pytest.raises(ValidationError):
        parse_json_bytes(b"\xff\xfe")
    with pytest.raises(PayloadTooLargeError):
        parse_json_bytes(b"x" * 20, max_bytes=10)


def test_http_invalid_json_returns_safe_envelope(client):
    result = client.request(
        "POST",
        "/api/v1/memory",
        raw=b"{broken",
        headers={"Content-Type": "application/json"},
    )
    assert result.status == 422
    err = result.error
    assert err["code"] == "validation_error"
    assert "requestId" in err and err["requestId"].startswith("req_")
    assert "Traceback" not in result.text
    assert "json" in err["message"].lower()

    # Schema validation returns field-level details for invalid input.
    bad = client.post("/api/v1/agents", {"name": "Valid Agent", "template": "no-such-template"})
    assert bad.status == 422
    assert bad.error.get("fields")
