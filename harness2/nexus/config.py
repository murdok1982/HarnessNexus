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

"""Local-first Nexus configuration. Shell values override ``.env`` values.

All settings use ``HARNESS_NEXUS_*`` names so upstream Harness² settings remain
untouched. No cloud credentials, Docker, Node or external network are required.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .. import config as upstream_config
from .errors import ValidationError

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    low = raw.strip().lower()
    if low in _TRUE:
        return True
    if low in _FALSE:
        return False
    raise ValidationError(
        f"{name} must be a boolean (true/false)", fields={name: "invalid boolean"}
    )


def _env_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValidationError(
            f"{name} must be an integer", fields={name: "invalid integer"}
        ) from exc
    if not minimum <= value <= maximum:
        raise ValidationError(
            f"{name} must be between {minimum} and {maximum}",
            fields={name: f"out of range [{minimum}, {maximum}]"},
        )
    return value


def _default_root() -> Path:
    return Path(upstream_config.ROOT)


@dataclass(frozen=True)
class NexusConfig:
    """Resolved, immutable runtime configuration for one Nexus home."""

    home: Path
    root: Path = field(default_factory=_default_root)
    host: str = "127.0.0.1"
    port: int = 8765
    secure_cookies: bool = False
    session_ttl_s: int = 8 * 3600
    api_token_ttl_s: int = 30 * 24 * 3600
    max_body_bytes: int = 1_048_576
    request_timeout_s: int = 30
    rate_limit_per_min: int = 300
    login_rate_limit_per_min: int = 10
    allow_workbuddy: bool = False
    allow_remote_insecure_loopback: bool = False
    master_key: str | None = None
    workspace_classification: str = "internal"
    log_level: str = "INFO"
    max_pagination: int = 200
    forge_max_k: int = 8
    forge_max_generations: int = 6
    sandbox_timeout_s: int = 20

    @property
    def db_path(self) -> Path:
        return self.home / "nexus.sqlite3"

    @property
    def master_key_path(self) -> Path:
        return self.home / "master.key"

    @property
    def artifacts_dir(self) -> Path:
        return self.home / "artifacts"

    @property
    def logs_dir(self) -> Path:
        return self.home / "logs"

    @property
    def backups_dir(self) -> Path:
        return self.home / "backups"

    def ensure_home(self) -> Path:
        """Create the local home with owner-only permissions (0700)."""
        self.home.mkdir(parents=True, exist_ok=True)
        try:
            self.home.chmod(0o700)
        except OSError:
            # Some mounted filesystems (e.g. FAT/exFAT) do not support chmod.
            pass
        for directory in (self.artifacts_dir, self.logs_dir, self.backups_dir):
            directory.mkdir(parents=True, exist_ok=True)
        return self.home

    @classmethod
    def from_env(
        cls,
        *,
        home: Path | str | None = None,
        root: Path | str | None = None,
    ) -> NexusConfig:
        resolved_root = Path(root).expanduser().resolve() if root else _default_root()
        raw_home = home or os.environ.get("HARNESS_NEXUS_HOME")
        resolved_home = (
            Path(raw_home).expanduser().resolve() if raw_home else resolved_root / ".nexus"
        )
        host = os.environ.get("HARNESS_NEXUS_HOST", "127.0.0.1").strip() or "127.0.0.1"
        if any(c.isspace() for c in host) or "/" in host:
            raise ValidationError("HARNESS_NEXUS_HOST is not a valid host", fields={"host": "invalid"})
        classification = os.environ.get("HARNESS_NEXUS_CLASSIFICATION", "internal").strip().lower()
        if classification not in ("public", "internal", "confidential", "secret"):
            raise ValidationError(
                "HARNESS_NEXUS_CLASSIFICATION must be public/internal/confidential/secret",
                fields={"classification": "invalid"},
            )
        log_level = os.environ.get("HARNESS_NEXUS_LOG_LEVEL", "INFO").strip().upper()
        if log_level not in ("DEBUG", "INFO", "WARNING", "ERROR"):
            raise ValidationError(
                "HARNESS_NEXUS_LOG_LEVEL must be DEBUG/INFO/WARNING/ERROR",
                fields={"log_level": "invalid"},
            )
        return cls(
            home=resolved_home,
            root=resolved_root,
            host=host,
            port=_env_int("HARNESS_NEXUS_PORT", 8765, minimum=1, maximum=65535),
            secure_cookies=_env_bool("HARNESS_NEXUS_SECURE_COOKIES", False),
            session_ttl_s=_env_int(
                "HARNESS_NEXUS_SESSION_TTL", 8 * 3600, minimum=60, maximum=30 * 24 * 3600
            ),
            api_token_ttl_s=_env_int(
                "HARNESS_NEXUS_API_TOKEN_TTL",
                30 * 24 * 3600,
                minimum=60,
                maximum=365 * 24 * 3600,
            ),
            max_body_bytes=_env_int(
                "HARNESS_NEXUS_MAX_BODY_BYTES",
                1_048_576,
                minimum=1024,
                maximum=16 * 1024 * 1024,
            ),
            request_timeout_s=_env_int(
                "HARNESS_NEXUS_REQUEST_TIMEOUT", 30, minimum=1, maximum=600
            ),
            rate_limit_per_min=_env_int(
                "HARNESS_NEXUS_RATE_LIMIT", 300, minimum=10, maximum=100_000
            ),
            login_rate_limit_per_min=_env_int(
                "HARNESS_NEXUS_LOGIN_RATE_LIMIT", 10, minimum=1, maximum=1000
            ),
            allow_workbuddy=_env_bool("HARNESS_NEXUS_ALLOW_WORKBUDDY", False),
            allow_remote_insecure_loopback=_env_bool(
                "HARNESS_NEXUS_ALLOW_INSECURE_LOOPBACK", False
            ),
            master_key=os.environ.get("HARNESS_NEXUS_MASTER_KEY") or None,
            workspace_classification=classification,
            log_level=log_level,
            max_pagination=_env_int(
                "HARNESS_NEXUS_MAX_PAGINATION", 200, minimum=1, maximum=1000
            ),
            forge_max_k=_env_int("HARNESS_NEXUS_FORGE_MAX_K", 8, minimum=1, maximum=32),
            forge_max_generations=_env_int(
                "HARNESS_NEXUS_FORGE_MAX_GENERATIONS", 6, minimum=1, maximum=20
            ),
            sandbox_timeout_s=_env_int(
                "HARNESS_NEXUS_SANDBOX_TIMEOUT", 20, minimum=1, maximum=300
            ),
        )


__all__ = ["NexusConfig"]
