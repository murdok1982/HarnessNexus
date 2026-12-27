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

"""Sandbox Manager, safe file I/O, URL/SSRF policy and isolated Python execution.

Defense in depth:
- Path jail built on directory file descriptors + ``O_NOFOLLOW`` + resolved
  containment checks (blocks traversal, symlink escapes and TOCTOU swaps).
- Subprocess execution with ``shell=False`` argv only, minimal scrubbed env,
  process group isolation, output caps and wall-clock timeout with ``killpg``.
- Python audit hook in the child denies network, process creation, ctypes and
  out-of-jail file access; ``resource`` limits cap CPU, address space and file size.
- URL policy resolves DNS and blocks private/loopback/link-local/metadata targets,
  non-HTTP schemes and redirect escapes unless explicitly allowlisted.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from ..errors import SandboxError, ValidationError
from ..validation import CONTROL_RE

_MAX_PATH_LEN = 512
_TMP_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")


def _parts(rel: str) -> list[str]:
    if not isinstance(rel, str):
        raise SandboxError("Path must be a string")
    if len(rel) > _MAX_PATH_LEN or "\x00" in rel or CONTROL_RE.search(rel):
        raise SandboxError("Path contains invalid characters")
    normalized = rel.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise SandboxError("Absolute paths are not allowed")
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts:
        raise SandboxError("Path must not be empty")
    for part in parts:
        if part == "..":
            raise SandboxError("Path traversal is not allowed")
        if len(part) > 255:
            raise SandboxError("Path component too long")
    return parts


def _open_root(root: Path | str) -> int:
    root_path = Path(root)
    if not root_path.exists():
        root_path.mkdir(parents=True, exist_ok=True)
    if not root_path.is_dir():
        raise SandboxError("Jail root is not a directory")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        return os.open(str(root_path), flags)
    except OSError as exc:
        raise SandboxError("Unable to open jail root safely") from exc


def _open_parent(
    root: Path | str, parts: list[str], *, create: bool = False
) -> tuple[int, int]:
    """Return (root_fd, parent_fd) for ``parts[:-1]`` using O_NOFOLLOW at each step."""
    root_fd = _open_root(root)
    parent_fd = root_fd
    try:
        for part in parts[:-1]:
            if part in ("", ".", "..") or "/" in part or "\\" in part:
                raise SandboxError("Unsafe path component")
            try:
                next_fd = os.open(
                    part,
                    os.O_RDONLY
                    | getattr(os, "O_DIRECTORY", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=parent_fd,
                )
            except FileNotFoundError:
                if not create:
                    raise SandboxError("Path does not exist") from None
                try:
                    os.mkdir(part, 0o700, dir_fd=parent_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise SandboxError("Unable to create directory safely") from exc
                try:
                    next_fd = os.open(
                        part,
                        os.O_RDONLY
                        | getattr(os, "O_DIRECTORY", 0)
                        | getattr(os, "O_CLOEXEC", 0)
                        | getattr(os, "O_NOFOLLOW", 0),
                        dir_fd=parent_fd,
                    )
                except OSError as exc:
                    raise SandboxError("Directory is not a safe directory") from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SandboxError("Symlinks and non-directories are not allowed in paths") from exc
                raise SandboxError("Unable to traverse path safely") from exc
            if parent_fd != root_fd:
                os.close(parent_fd)
            parent_fd = next_fd
        return root_fd, parent_fd
    except BaseException:
        if parent_fd != root_fd:
            try:
                os.close(parent_fd)
            except OSError:
                pass
        try:
            os.close(root_fd)
        except OSError:
            pass
        raise


def safe_read_bytes(root: Path | str, rel: str, *, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    parts = _parts(rel)
    root_fd, parent_fd = _open_parent(root, parts, create=False)
    fd = -1
    try:
        try:
            fd = os.open(
                parts[-1],
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=parent_fd,
            )
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise SandboxError("Symlinks are not allowed") from exc
            raise SandboxError("Unable to read path safely") from exc
        st = os.fstat(fd)
        import stat as _stat

        if not _stat.S_ISREG(st.st_mode):
            raise SandboxError("Only regular files may be read")
        if st.st_size > max_bytes:
            raise SandboxError("File exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65_536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise SandboxError("File exceeds size limit")
        return b"".join(chunks)
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(parent_fd)
        if root_fd != parent_fd:
            os.close(root_fd)


def safe_read_text(root: Path | str, rel: str, *, max_bytes: int = 4 * 1024 * 1024) -> str:
    raw = safe_read_bytes(root, rel, max_bytes=max_bytes)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SandboxError("File is not valid UTF-8") from exc


def safe_write_text(
    root: Path | str,
    rel: str,
    content: str,
    *,
    max_bytes: int = 4 * 1024 * 1024,
    create_parents: bool = True,
    mode: int = 0o600,
) -> Path:
    if not isinstance(content, str):
        raise SandboxError("Content must be text")
    raw = content.encode("utf-8")
    if len(raw) > max_bytes:
        raise SandboxError("Content exceeds size limit")
    parts = _parts(rel)
    root_path = Path(root)
    root_fd, parent_fd = _open_parent(root_path, parts, create=create_parents)
    tmp_name = f".nexus-tmp-{secrets.token_hex(8)}"
    fd = -1
    try:
        fd = os.open(
            tmp_name,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            mode,
            dir_fd=parent_fd,
        )
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, parts[-1], src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        return root_path / Path(*parts)
    except OSError as exc:
        raise SandboxError("Unable to write path safely") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except OSError:
            pass
        os.close(parent_fd)
        if root_fd != parent_fd:
            os.close(root_fd)


def safe_exists(root: Path | str, rel: str) -> bool:
    try:
        parts = _parts(rel)
        root_fd, parent_fd = _open_parent(root, parts, create=False)
        try:
            try:
                fd = os.open(
                    parts[-1],
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=parent_fd,
                )
                os.close(fd)
                return True
            except OSError:
                return False
        finally:
            os.close(parent_fd)
            if root_fd != parent_fd:
                os.close(root_fd)
    except SandboxError:
        return False


# --------------------------------------------------------------------------- URL / SSRF policy
_PRIVATE_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}
_BLOCKED_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")


def _is_forbidden_ip(ip: ipaddress._BaseAddress) -> bool:
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("169.254.169.254/32"))
        or (isinstance(ip, ipaddress.IPv6Address) and ip == ipaddress.ip_address("fd00:ec2::254"))
    )


def _host_allowlisted(host: str, allowlist: Iterable[str]) -> bool:
    host_low = host.lower().rstrip(".")
    for entry in allowlist:
        pattern = str(entry).strip().lower().rstrip(".")
        if not pattern:
            continue
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if host_low.endswith(suffix) and host_low != suffix.lstrip("."):
                return True
        elif host_low == pattern:
            return True
    return False


@dataclass(frozen=True)
class UrlCheck:
    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...] = ()


def validate_url(
    url: str,
    *,
    allow_private: bool = False,
    allowlist: Iterable[str] = (),
    resolve_dns: bool = True,
) -> UrlCheck:
    if (
        not isinstance(url, str)
        or len(url) > 2048
        or CONTROL_RE.search(url)
        or re.search(r"[\x00-\x20\x7f]", url)
    ):
        raise ValidationError("URL is invalid", fields={"url": "invalid URL"})
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except ValueError as exc:
        raise ValidationError("URL is invalid", fields={"url": "invalid URL"}) from exc
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise SandboxError("Only http and https URLs are allowed")
    if parsed.username or parsed.password:
        raise SandboxError("Credentials in URLs are not allowed")
    if not parsed.hostname:
        raise SandboxError("URL must include a hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise SandboxError("URL port is invalid") from exc
    if port is not None and not 1 <= port <= 65535:
        raise SandboxError("URL port is out of range")
    effective_port = port or (443 if scheme == "https" else 80)
    raw_host = parsed.hostname.strip().rstrip(".")
    if not raw_host or len(raw_host) > 253 or "%" in raw_host:
        raise SandboxError("URL hostname is invalid")
    try:
        host = raw_host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise SandboxError("URL hostname is invalid") from exc
    allowlisted = _host_allowlisted(host, allowlist)

    ip_obj: ipaddress._BaseAddress | None = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        if host in _PRIVATE_HOSTNAMES or any(host.endswith(s) for s in _BLOCKED_HOST_SUFFIXES):
            if not (allow_private or allowlisted):
                raise SandboxError("Private or local hostnames are blocked")
    if ip_obj is not None and not (allow_private or allowlisted) and _is_forbidden_ip(ip_obj):
        raise SandboxError("Private, loopback, link-local and metadata IPs are blocked")

    resolved: list[str] = []
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
        except (socket.gaierror, OSError) as exc:
            raise SandboxError("URL hostname could not be resolved") from exc
        for family, _type, _proto, _canon, sockaddr in infos:
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            ip_str = sockaddr[0]
            if ip_str not in resolved:
                resolved.append(ip_str)
            addr = ipaddress.ip_address(ip_str)
            if not (allow_private or allowlisted) and _is_forbidden_ip(addr):
                raise SandboxError("URL resolves to a private, loopback or metadata address")
        if not resolved:
            raise SandboxError("URL hostname did not resolve to an IP address")
    netloc_host = f"[{host}]" if ":" in host else host
    netloc = f"{netloc_host}:{port}" if port else netloc_host
    normalized = urllib.parse.urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))
    return UrlCheck(normalized, scheme, host, effective_port, tuple(resolved))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    truncated: bool = False

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def safe_http_request(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | str | None = None,
    timeout: float = 10.0,
    max_bytes: int = 1_048_576,
    max_redirects: int = 3,
    allow_private: bool = False,
    allowlist: Iterable[str] = (),
    resolve_dns: bool = True,
) -> HttpResponse:
    """HTTP request with SSRF validation, no env proxy, redirect revalidation and caps."""
    allowlist_tuple = tuple(allowlist)
    current_url = url
    current_method = method.upper()
    req_headers = {str(k): str(v) for k, v in (headers or {}).items()}
    if any("\r" in v or "\n" in v for v in [*req_headers.keys(), *req_headers.values()]):
        raise ValidationError("Header contains illegal characters", fields={"headers": "invalid"})
    payload: bytes | None = None
    if isinstance(body, str):
        payload = body.encode("utf-8")
    elif isinstance(body, bytes):
        payload = body
    original_host = ""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    for attempt in range(max_redirects + 1):
        checked = validate_url(
            current_url,
            allow_private=allow_private,
            allowlist=allowlist_tuple,
            resolve_dns=resolve_dns,
        )
        if not original_host:
            original_host = checked.hostname
        elif checked.hostname != original_host:
            req_headers.pop("Authorization", None)
            req_headers.pop("authorization", None)
            req_headers.pop("Cookie", None)
        request = urllib.request.Request(
            checked.url,
            data=payload if current_method not in ("GET", "HEAD") else None,
            headers=req_headers,
            method=current_method,
        )
        try:
            response = opener.open(request, timeout=timeout)
            status = int(response.status)
            resp_headers = {k.lower(): v for k, v in response.headers.items()}
            location = None
            stream = response
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            resp_headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
            location = resp_headers.get("location")
            stream = exc
        try:
            if status in (301, 302, 303, 307, 308):
                if not location:
                    raise SandboxError("Redirect response has no Location header")
                if attempt >= max_redirects:
                    raise SandboxError("Too many redirects")
                next_url = urllib.parse.urljoin(checked.url, location)
                validate_url(
                    next_url,
                    allow_private=allow_private,
                    allowlist=allowlist_tuple,
                    resolve_dns=resolve_dns,
                )
                if status == 303 or (status in (301, 302) and current_method == "POST"):
                    current_method = "GET"
                    payload = None
                current_url = next_url
                continue
            declared = resp_headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                chunks = []
                chunk = stream.read(max_bytes)
                chunks.append(chunk)
                return HttpResponse(status, resp_headers, b"".join(chunks), checked.url, True)
            raw = stream.read(max_bytes + 1)
            truncated = len(raw) > max_bytes
            return HttpResponse(status, resp_headers, raw[:max_bytes], checked.url, truncated)
        except SandboxError:
            raise
        except (OSError, ValueError) as exc:
            raise SandboxError("Upstream request failed") from exc
        finally:
            try:
                stream.close()
            except Exception:
                pass
    raise SandboxError("Too many redirects")


# --------------------------------------------------------------------------- sandboxed Python
_BOOTSTRAP = r'''
import os, sys, json, resource, runpy

def _boot():
    spec = json.loads(sys.argv[1])
    work = os.path.realpath(spec["work"])
    tmp = os.path.realpath(spec["tmp"])
    script = spec["script"]
    bootstrap_dir = os.path.realpath(spec["bootstrap_dir"])
    allow_net = bool(spec["allow_network"])
    allow_sub = bool(spec["allow_subprocess"])
    extra_read = [os.path.realpath(p) for p in spec.get("read_paths", [])]
    try:
        limits = spec.get("limits", {})
        if limits.get("cpu_s"):
            resource.setrlimit(resource.RLIMIT_CPU, (int(limits["cpu_s"]), int(limits["cpu_s"]) + 1))
        if limits.get("as_bytes"):
            resource.setrlimit(resource.RLIMIT_AS, (int(limits["as_bytes"]), int(limits["as_bytes"])))
        if limits.get("fsize_bytes"):
            resource.setrlimit(resource.RLIMIT_FSIZE, (int(limits["fsize_bytes"]), int(limits["fsize_bytes"])))
        if limits.get("nofile"):
            resource.setrlimit(resource.RLIMIT_NOFILE, (int(limits["nofile"]), int(limits["nofile"])))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception as exc:
        sys.stderr.write("sandbox: failed to apply resource limits: %s\n" % type(exc).__name__)
        sys.exit(97)

    write_roots = [work, tmp]
    read_roots = [work, tmp, bootstrap_dir] + extra_read + [
        os.path.realpath(p) for p in (sys.prefix, sys.base_prefix, sys.exec_prefix)
    ] + ["/usr/lib", "/usr/lib64", "/lib", "/lib64", "/usr/share", "/etc/localtime",
         "/etc/ld.so.cache", "/dev/null", "/dev/urandom", "/dev/random"]
    for p in list(sys.path):
        if p:
            try:
                read_roots.append(os.path.realpath(p))
            except Exception:
                pass
    read_roots = sorted(set(read_roots))
    write_roots = sorted(set(write_roots))
    reading = False

    def _within(path, roots):
        for root in roots:
            if path == root or path.startswith(root + os.sep):
                return True
        return False

    def _real(path):
        nonlocal reading
        if isinstance(path, bytes):
            try:
                path = path.decode("utf-8", "replace")
            except Exception:
                return None
        if isinstance(path, int) or path is None:
            return None
        p = str(path)
        if not p:
            return None
        if reading:
            return os.path.normpath(os.path.abspath(p))
        reading = True
        try:
            return os.path.realpath(os.path.abspath(p))
        except Exception:
            return os.path.normpath(os.path.abspath(p))
        finally:
            reading = False

    def _check_read(path, event):
        rp = _real(path)
        if rp is None:
            return
        if not _within(rp, read_roots):
            raise PermissionError("sandbox denied %s outside allowed read roots" % event)

    def _check_write(path, event):
        rp = _real(path)
        if rp is None:
            return
        if not _within(rp, write_roots):
            raise PermissionError("sandbox denied %s outside sandbox workspace" % event)

    WRITE_EVENTS = {"os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.chmod", "os.chown",
                    "os.truncate", "os.utime", "os.symlink", "os.link", "os.replace"}
    PROCESS_EVENTS = {"subprocess.Popen", "os.system", "os.posix_spawn", "os.spawn", "os.exec",
                      "os.fork", "os.forkpty", "os.kill", "os.killpg"}
    NET_EVENTS = {"socket.connect", "socket.bind", "socket.listen", "socket.getaddrinfo",
                  "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo",
                  "socket.sendto", "socket.sendmsg", "socket.__new__", "urllib.Request"}

    def _hook(event, args):
        if event == "open":
            path = args[0] if args else None
            mode = args[1] if len(args) > 1 else ""
            flags = args[2] if len(args) > 2 else 0
            is_write = False
            if isinstance(mode, str) and any(c in mode for c in "wax+"):
                is_write = True
            if isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
                is_write = True
            if is_write:
                _check_write(path, event)
            else:
                _check_read(path, event)
        elif event in ("os.listdir", "os.scandir"):
            _check_read(args[0] if args else None, event)
        elif event in WRITE_EVENTS:
            for a in args:
                if isinstance(a, (str, bytes)):
                    _check_write(a, event)
        elif event == "ctypes.dlopen" or event == "ctypes.dlsym":
            raise PermissionError("sandbox denied ctypes")
        elif "ctypes" in str(event) or "ffi" in str(event):
            raise PermissionError("sandbox denied native code access")
        elif event in PROCESS_EVENTS:
            if not allow_sub:
                raise PermissionError("sandbox denied process operation: %s" % event)
        elif event.startswith("socket.") or event == "urllib.Request":
            if not allow_net:
                raise PermissionError("sandbox denied network operation: %s" % event)
        elif event in ("os.setuid", "os.setgid", "os.setgroups"):
            raise PermissionError("sandbox denied privilege change")

    sys.path.insert(0, work)
    sys.argv = [script] + list(spec.get("args", []))
    os.chdir(work)
    sys.addaudithook(_hook)
    try:
        runpy.run_path(script, run_name="__main__")
    except SystemExit:
        raise
    except BaseException as exc:
        import traceback
        traceback.print_exc()
        sys.exit(1)

_boot()
'''


@dataclass(frozen=True)
class SandboxProfile:
    timeout_s: float = 5.0
    max_cpu_s: int = 5
    max_memory_mb: int = 312
    max_file_size_mb: int = 8
    max_output_bytes: int = 262_144
    max_nofile: int = 64
    allow_network: bool = False
    allow_subprocess: bool = False
    read_paths: tuple[str, ...] = field(default_factory=tuple)

    def validate(self) -> None:
        if not 0.1 <= float(self.timeout_s) <= 300:
            raise ValidationError("timeout_s out of range", fields={"timeout_s": "0.1..300"})
        if not 1 <= int(self.max_cpu_s) <= 300:
            raise ValidationError("max_cpu_s out of range", fields={"max_cpu_s": "1..300"})
        if not 32 <= int(self.max_memory_mb) <= 4096:
            raise ValidationError("max_memory_mb out of range", fields={"max_memory_mb": "32..4096"})
        if not 1 <= int(self.max_file_size_mb) <= 512:
            raise ValidationError("max_file_size_mb out of range", fields={"max_file_size_mb": "1..512"})
        if not 1024 <= int(self.max_output_bytes) <= 4 * 1024 * 1024:
            raise ValidationError("max_output_bytes out of range", fields={"max_output_bytes": "1024..4194304"})
        if not 8 <= int(self.max_nofile) <= 4096:
            raise ValidationError("max_nofile out of range", fields={"max_nofile": "8..4096"})


class SandboxManager:
    """Runs untrusted Python scripts inside a bounded local sandbox."""

    def __init__(self, base_dir: Path | str | None = None):
        self.base_dir = Path(base_dir) if base_dir else None
        self._bootstrap = _BOOTSTRAP

    def run_python(
        self,
        script: str,
        *,
        input_files: Mapping[str, str] | None = None,
        args: list[str] | tuple[str, ...] = (),
        profile: SandboxProfile | None = None,
        timeout_s: float | None = None,
        python_executable: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(script, str) or len(script.encode("utf-8")) > 512 * 1024:
            raise ValidationError("Script is invalid or too large", fields={"script": "max 512KB"})
        prof = profile or SandboxProfile()
        prof.validate()
        if timeout_s is not None:
            if not 0.1 <= float(timeout_s) <= 300:
                raise ValidationError("timeout out of range", fields={"timeout_s": "0.1..300"})
            prof = SandboxProfile(
                timeout_s=float(timeout_s),
                max_cpu_s=max(1, min(prof.max_cpu_s, int(float(timeout_s)) + 1)),
                max_memory_mb=prof.max_memory_mb,
                max_file_size_mb=prof.max_file_size_mb,
                max_output_bytes=prof.max_output_bytes,
                max_nofile=prof.max_nofile,
                allow_network=prof.allow_network,
                allow_subprocess=prof.allow_subprocess,
                read_paths=prof.read_paths,
            )
        parent = self.base_dir if self.base_dir and self.base_dir.exists() else None
        sandbox = Path(tempfile.mkdtemp(prefix="nexus-sandbox-", dir=str(parent) if parent else None))
        try:
            os.chmod(sandbox, 0o700)
            work = sandbox / "work"
            tmp = sandbox / "tmp"
            out_dir = sandbox / "io"
            work.mkdir(mode=0o700)
            tmp.mkdir(mode=0o700)
            out_dir.mkdir(mode=0o700)
            script_path = work / "__nexus_script__.py"
            script_path.write_text(script, encoding="utf-8")
            for rel, content in (input_files or {}).items():
                if not isinstance(content, str):
                    raise ValidationError("Input file content must be text", fields={"input_files": "text only"})
                safe_write_text(work, rel, content, max_bytes=1_048_576)
            bootstrap_path = sandbox / "__nexus_bootstrap__.py"
            bootstrap_path.write_text(self._bootstrap, encoding="utf-8")
            spec = {
                "work": str(work),
                "tmp": str(tmp),
                "script": str(script_path),
                "bootstrap_dir": str(sandbox),
                "allow_network": bool(prof.allow_network),
                "allow_subprocess": bool(prof.allow_subprocess),
                "read_paths": list(prof.read_paths),
                "args": [str(a) for a in args],
                "limits": {
                    "cpu_s": prof.max_cpu_s,
                    "as_bytes": prof.max_memory_mb * 1024 * 1024,
                    "fsize_bytes": prof.max_file_size_mb * 1024 * 1024,
                    "nofile": prof.max_nofile,
                },
            }
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(work),
                "TMPDIR": str(tmp),
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "PYTHONIOENCODING": "utf-8",
                "PYTHONDONTWRITEBYTECODE": "1",
                "NEXUS_SANDBOX": "1",
            }
            executable = python_executable or sys.executable
            stdout_path = out_dir / "stdout"
            stderr_path = out_dir / "stderr"
            start = time.monotonic()
            timed_out = False
            with open(stdout_path, "wb") as out_f, open(stderr_path, "wb") as err_f:
                proc = subprocess.Popen(
                    [executable, "-I", str(bootstrap_path), json.dumps(spec)],
                    cwd=str(work),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=out_f,
                    stderr=err_f,
                    start_new_session=True,
                    close_fds=True,
                )
                try:
                    proc.wait(timeout=prof.timeout_s)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except (ProcessLookupError, PermissionError, OSError):
                        try:
                            proc.kill()
                        except OSError:
                            pass
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
            duration_ms = round((time.monotonic() - start) * 1000, 2)
            raw_out = stdout_path.read_bytes()[: prof.max_output_bytes + 1]
            raw_err = stderr_path.read_bytes()[: prof.max_output_bytes + 1]
            truncated = len(raw_out) > prof.max_output_bytes or len(raw_err) > prof.max_output_bytes
            stdout = raw_out[: prof.max_output_bytes].decode("utf-8", errors="replace")
            stderr = raw_err[: prof.max_output_bytes].decode("utf-8", errors="replace")
            return {
                "ok": bool(not timed_out and proc.returncode == 0),
                "returncode": int(proc.returncode if proc.returncode is not None else -9),
                "stdout": stdout,
                "stderr": stderr,
                "timed_out": timed_out,
                "truncated": truncated,
                "duration_ms": duration_ms,
            }
        finally:
            shutil.rmtree(sandbox, ignore_errors=True)

    def run_tool_script(
        self,
        workspace_root: Path | str,
        rel_script: str,
        *,
        input_files: Mapping[str, str] | None = None,
        args: list[str] | tuple[str, ...] = (),
        timeout_s: float = 5.0,
        profile: SandboxProfile | None = None,
    ) -> dict[str, Any]:
        """Load a script from inside the workspace jail and execute it sandboxed."""
        if not rel_script.endswith(".py") or "/" in rel_script.strip("/") and ".." in rel_script:
            pass  # safe_read_text still enforces regular file; keep flexible for scripts/<name>.py
        script = safe_read_text(workspace_root, rel_script, max_bytes=512 * 1024)
        return self.run_python(
            script, input_files=input_files, args=args, profile=profile, timeout_s=timeout_s
        )


__all__ = [
    "HttpResponse",
    "SandboxManager",
    "SandboxProfile",
    "UrlCheck",
    "safe_exists",
    "safe_http_request",
    "safe_read_bytes",
    "safe_read_text",
    "safe_write_text",
    "validate_url",
]
