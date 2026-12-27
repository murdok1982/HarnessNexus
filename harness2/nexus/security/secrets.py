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

"""Encrypted Secret Manager with temporary secrets and redaction registration.

Envelope (ADR-004): HKDF-SHA256 derives independent encryption and MAC keys from a
32-byte master key. Encryption is an HMAC-SHA256 counter-mode keystream with a
fresh 16-byte nonce; authentication is Encrypt-then-MAC HMAC-SHA256 over
``version || nonce || ciphertext`` with constant-time verification.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets as _secrets
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from ..config import NexusConfig
from ..errors import NotFoundError, SecretError, ValidationError
from ..redaction import register_secret
from ..storage import Store, parse_ts, utc_now
from ..validation import ensure_int, ensure_str, validate_id

_ENVELOPE_VERSION = b"\x01"
_NONCE_BYTES = 16
_KEY_BYTES = 32


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data.encode("ascii"))


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _hkdf_sha256(ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """Minimal RFC 5869 HKDF-SHA256 with a fixed domain-separation salt."""
    salt = b"harness-nexus-hkdf-v1"
    prk = _hmac(salt, ikm)
    out = b""
    counter = 1
    prev = b""
    while len(out) < length:
        prev = _hmac(prk, prev + info + bytes([counter]))
        out += prev
        counter += 1
    return out[:length]


def _xor_keystream(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = _hmac(enc_key, nonce + counter.to_bytes(4, "big"))
        chunk = data[offset : offset + len(block)]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ block[i]
        offset += len(chunk)
        counter += 1
    return bytes(out)


class SecretManager:
    def __init__(self, store: Store, config: NexusConfig | None = None):
        self.store = store
        self.config = config or store.config or NexusConfig.from_env()
        self._master_key: bytes | None = None

    # ------------------------------------------------------------------ master key
    def _master(self) -> bytes:
        if self._master_key is not None:
            return self._master_key
        env_key = (self.config.master_key or "").strip()
        if env_key:
            try:
                decoded = _b64d(env_key)
                key = decoded if len(decoded) == _KEY_BYTES else hashlib.sha256(env_key.encode()).digest()
            except Exception:
                key = hashlib.sha256(env_key.encode("utf-8")).digest()
            self._master_key = key
            return key
        path: Path = self.config.master_key_path
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_file():
            try:
                raw = _b64d(path.read_text(encoding="ascii").strip())
                if len(raw) != _KEY_BYTES:
                    raise ValueError("bad key length")
                self._master_key = raw
                return raw
            except Exception as exc:
                raise SecretError("Master key file is corrupted") from exc
        key = _secrets.token_bytes(_KEY_BYTES)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(path), flags, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(_b64e(key) + "\n")
        except FileExistsError:
            raw = _b64d(path.read_text(encoding="ascii").strip())
            if len(raw) != _KEY_BYTES:
                raise SecretError("Master key file is corrupted")
            key = raw
        except OSError as exc:
            raise SecretError("Unable to create master key file") from exc
        self._master_key = key
        return key

    def _keys(self) -> tuple[bytes, bytes]:
        master = self._master()
        enc_key = _hkdf_sha256(master, b"harness-nexus-secret-encryption-v1", 32)
        mac_key = _hkdf_sha256(master, b"harness-nexus-secret-authentication-v1", 32)
        return enc_key, mac_key

    # ------------------------------------------------------------------ crypto
    def _seal(self, plaintext: str) -> tuple[str, str]:
        enc_key, mac_key = self._keys()
        nonce = _secrets.token_bytes(_NONCE_BYTES)
        data = plaintext.encode("utf-8")
        ciphertext = _xor_keystream(enc_key, nonce, data)
        body = _ENVELOPE_VERSION + nonce + ciphertext
        tag = _hmac(mac_key, body)
        blob = _ENVELOPE_VERSION + tag + ciphertext
        return _b64e(blob), _b64e(nonce)

    def _open(self, ciphertext_b64: str, nonce_b64: str) -> str:
        enc_key, mac_key = self._keys()
        try:
            blob = _b64d(ciphertext_b64)
            nonce = _b64d(nonce_b64)
        except Exception as exc:
            raise SecretError("Secret envelope is malformed") from exc
        if len(nonce) != _NONCE_BYTES or len(blob) < 1 + 32 or blob[:1] != _ENVELOPE_VERSION:
            raise SecretError("Secret envelope is malformed")
        tag = blob[1:33]
        ciphertext = blob[33:]
        expected = _hmac(mac_key, _ENVELOPE_VERSION + nonce + ciphertext)
        if not hmac.compare_digest(tag, expected):
            raise SecretError("Secret integrity check failed")
        return _xor_keystream(enc_key, nonce, ciphertext).decode("utf-8")

    # ------------------------------------------------------------------ CRUD
    def put(
        self,
        workspace_id: str,
        name: str,
        value: str,
        *,
        hint: str = "",
        temporary: bool = False,
        ttl_s: int | None = None,
        created_by: str = "",
    ) -> dict[str, Any]:
        ws = validate_id(workspace_id, "workspace_id")
        secret_name = ensure_str(name, "name", max_len=64, pattern=__import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$"))
        if not isinstance(value, str):
            raise ValidationError("secret value must be a string", fields={"value": "must be string"})
        if not value or len(value.encode("utf-8")) > 65_536:
            raise ValidationError(
                "secret value size is invalid", fields={"value": "1..65536 bytes"}
            )
        safe_hint = ensure_str(hint, "hint", max_len=64, allow_empty=True) if hint else ""
        expires_at = None
        if temporary:
            ttl = 300 if ttl_s is None else ensure_int(ttl_s, "ttl_s", minimum=1, maximum=7 * 24 * 3600)
            expires_at = (
                __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                + timedelta(seconds=ttl)
            ).isoformat(timespec="microseconds").replace("+00:00", "Z")
        blob, nonce = self._seal(value)
        register_secret(value)
        now = utc_now()
        sid = "sec_" + uuid.uuid4().hex
        with self.store.tx(immediate=True) as conn:
            existing = conn.execute(
                "SELECT id FROM secrets WHERE workspace_id=? AND name=?", (ws, secret_name)
            ).fetchone()
            if existing:
                conn.execute(
                    "UPDATE secrets SET ciphertext=?, nonce=?, hint=?, temporary=?, expires_at=?, "
                    "created_at=?, created_by=? WHERE id=?",
                    (blob, nonce, safe_hint, int(temporary), expires_at, now, created_by, existing["id"]),
                )
                sid = existing["id"]
            else:
                conn.execute(
                    "INSERT INTO secrets(id, workspace_id, name, ciphertext, nonce, hint, temporary, "
                    "expires_at, created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (sid, ws, secret_name, blob, nonce, safe_hint, int(temporary), expires_at, now, created_by),
                )
        return {
            "id": sid,
            "workspace_id": ws,
            "name": secret_name,
            "hint": safe_hint,
            "temporary": bool(temporary),
            "expires_at": expires_at,
            "created_at": now,
        }

    def get_value(
        self, workspace_id: str, name: str, *, conn: Any | None = None
    ) -> str:
        ws = validate_id(workspace_id, "workspace_id")
        secret_name = ensure_str(name, "name", max_len=64)

        def _query(c: Any) -> Any:
            return c.execute(
                "SELECT ciphertext, nonce, expires_at FROM secrets WHERE workspace_id=? AND name=?",
                (ws, secret_name),
            ).fetchone()

        row = _query(conn) if conn is not None else None
        if row is None:
            with self.store.connect() as c:
                row = _query(c)
        if row is None:
            raise NotFoundError("Secret not found")
        expires = parse_ts(row["expires_at"])
        if expires is not None and expires <= parse_ts(utc_now()):
            self.delete(workspace_id, secret_name)
            raise NotFoundError("Secret expired")
        value = self._open(row["ciphertext"], row["nonce"])
        register_secret(value)
        return value

    def exists(self, workspace_id: str, name: str) -> bool:
        with self.store.connect() as c:
            row = c.execute(
                "SELECT 1 FROM secrets WHERE workspace_id=? AND name = ?",
                (workspace_id, name),
            ).fetchone()
        return row is not None

    def list(self, workspace_id: str) -> list[dict[str, Any]]:
        with self.store.connect() as c:
            rows = c.execute(
                "SELECT id, workspace_id, name, hint, temporary, expires_at, created_at, created_by "
                "FROM secrets WHERE workspace_id=? ORDER BY name",
                (workspace_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def delete(self, workspace_id: str, name: str) -> bool:
        with self.store.tx(immediate=True) as c:
            cur = c.execute(
                "DELETE FROM secrets WHERE workspace_id=? AND name=?", (workspace_id, name)
            )
            return cur.rowcount > 0

    def reveal(self, workspace_id: str, name: str) -> dict[str, Any]:
        """Internal one-time reveal for API (server audits this action)."""
        value = self.get_value(workspace_id, name)
        return {"name": name, "value": value}

    def purge_expired(self, workspace_id: str | None = None) -> int:
        now = utc_now()
        with self.store.tx(immediate=True) as c:
            if workspace_id:
                cur = c.execute(
                    "DELETE FROM secrets WHERE workspace_id=? AND expires_at IS NOT NULL AND expires_at <= ?",
                    (workspace_id, now),
                )
            else:
                cur = c.execute(
                    "DELETE FROM secrets WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,)
                )
            return int(cur.rowcount)

    def generate_temporary(
        self,
        workspace_id: str,
        name: str,
        *,
        ttl_s: int = 300,
        hint: str = "temporary credential",
        created_by: str = "",
        prefix: str = "nxt_",
    ) -> dict[str, Any]:
        value = prefix + _secrets.token_urlsafe(24)
        record = self.put(
            workspace_id,
            name,
            value,
            hint=hint,
            temporary=True,
            ttl_s=ttl_s,
            created_by=created_by,
        )
        return {**record, "value": value}


__all__ = ["SecretManager"]
