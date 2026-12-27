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

"""Structured error hierarchy with safe public envelopes."""

from __future__ import annotations

from typing import Any


class NexusError(Exception):
    """Base platform error. ``message`` is safe to expose; internals stay logged."""

    status = 400
    code = "nexus_error"

    def __init__(self, message: str, *, status: int | None = None, code: str | None = None,
                 fields: dict[str, str] | None = None, details: Any = None):
        super().__init__(message)
        self.message = str(message)
        if status is not None:
            self.status = status
        if code is not None:
            self.code = code
        self.fields = dict(fields or {})
        self.details = details

    def envelope(self, request_id: str = "") -> dict:
        error: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "requestId": request_id,
        }
        if self.fields:
            error["fields"] = self.fields
        return {"error": error}


class ValidationError(NexusError):
    status = 422
    code = "validation_error"

    def __init__(self, message: str = "Invalid request", *, fields: dict[str, str] | None = None):
        super().__init__(message, fields=fields)


class BadRequestError(NexusError):
    status = 400
    code = "bad_request"


class PayloadTooLargeError(NexusError):
    status = 413
    code = "payload_too_large"


class UnauthorizedError(NexusError):
    status = 401
    code = "unauthorized"


class ForbiddenError(NexusError):
    status = 403
    code = "forbidden"


class CsrfError(ForbiddenError):
    code = "csrf_failed"


class PolicyError(ForbiddenError):
    code = "policy_denied"


class ApprovalRequiredError(NexusError):
    status = 202
    code = "approval_required"


class NotFoundError(NexusError):
    status = 404
    code = "not_found"


class ConflictError(NexusError):
    status = 409
    code = "conflict"


class RateLimitError(NexusError):
    status = 429
    code = "rate_limit_exceeded"

    def __init__(self, message: str = "Rate limit exceeded", *, retry_after: int = 60):
        super().__init__(message)
        self.retry_after = int(max(1, retry_after))


class ConfigurationError(NexusError):
    status = 400
    code = "configuration_error"


class SandboxError(NexusError):
    status = 400
    code = "sandbox_violation"


class SandboxTimeoutError(SandboxError):
    code = "sandbox_timeout"


class SecretError(NexusError):
    status = 500
    code = "secret_error"


class ProviderError(NexusError):
    status = 502
    code = "provider_error"


class ServiceUnavailableError(NexusError):
    status = 503
    code = "service_unavailable"


class AuditIntegrityError(NexusError):
    status = 500
    code = "audit_integrity_error"


class LicenseError(NexusError):
    status = 403
    code = "license_blocked"


__all__ = [
    "NexusError",
    "ValidationError",
    "BadRequestError",
    "PayloadTooLargeError",
    "UnauthorizedError",
    "ForbiddenError",
    "CsrfError",
    "PolicyError",
    "ApprovalRequiredError",
    "NotFoundError",
    "ConflictError",
    "RateLimitError",
    "ConfigurationError",
    "SandboxError",
    "SandboxTimeoutError",
    "SecretError",
    "ProviderError",
    "ServiceUnavailableError",
    "AuditIntegrityError",
    "LicenseError",
]
