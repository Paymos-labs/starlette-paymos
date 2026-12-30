"""Pure-ASGI streaming Paymos webhook middleware, replay protection, and Starlette/FastAPI helpers.

Architecture highlights:
- Pure ASGI ``(scope, receive, send)`` middleware — never subclasses
  ``BaseHTTPMiddleware``, avoiding body-buffering and streaming pitfalls.
- Scoped strictly to configured webhook path(s) with anti-smuggling guards
  rejecting ``;`` matrix parameters, ``.``/``..`` dot traversal, percent-encoded
  slashes/dots, multi-slashes, backslashes, and non-POST methods (``405`` +
  ``Allow: POST`` RFC 9457 ``ProblemDetails``). Non-matching paths and non-HTTP
  scopes (``lifespan``, ``websocket``) pass straight through untouched.
- Incremental ASGI streaming body cap (``1 MiB`` default) enforced BEFORE
  buffering: validates ``Content-Length`` digits, rejects duplicate conflicting
  ``Content-Length`` headers (``400``), fast-rejects oversized ``Content-Length``
  (``413``), aborts immediately on chunk overflow (``413``), rejects
  ``http.disconnect`` cleanly (``400``), replays exact verified raw bytes via a
  wrapped ``receive`` closure, and attaches :class:`PaymosWebhookEvent` to
  ``scope["state"]["paymos_webhook_event"]`` (``request.state.paymos_webhook_event``).
- Async :class:`PaymosReplayStore` protocol and bounded :class:`InMemoryReplayStore`
  with TTL + max-capacity eviction and automatic rollback on downstream exceptions
  or ``5xx`` responses so Paymos retries succeed.
- Convenience :func:`paymos_webhook_route` Starlette ``Route`` factory and
  :func:`get_paymos_event` helper compatible with both Starlette routes and
  FastAPI ``Depends(get_paymos_event)``.
"""

from __future__ import annotations

import inspect
import math
import posixpath
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import replace
from typing import Any, Protocol, Union, runtime_checkable

from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    inspect_multi_pass_percent,
)
from .redactor import contains_control_char, contains_lone_surrogate
from .webhook import (
    FORBIDDEN_SIGNATURE_ALIAS_SET,
    PaymosWebhookEvent,
    SecretInput,
    WebhookClientDisconnectedError,
    WebhookError,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPathError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookReplayError,
    WebhookReplayStoreError,
    WebhookVerificationError,
    decode_and_validate_payload,
    is_valid_rfc9110_header_name,
    parse_webhook_signature_header,
    validate_content_encoding_values,
    validate_webhook_secret_environment_parity,
    verify_webhook_signature_with_matched_secrets,
    webhook_error_to_response,
)

__all__ = (
    "DEFAULT_REPLAY_MAX_ENTRIES",
    "DEFAULT_REPLAY_TTL_SECONDS",
    "PAYMOS_WEBHOOK_EVENT_STATE_KEY",
    "PAYMOS_WEBHOOK_IS_DUPLICATE_STATE_KEY",
    "PAYMOS_WEBHOOK_RAW_BODY_STATE_KEY",
    "PAYMOS_WEBHOOK_VERIFICATION_STATE_KEY",
    "InMemoryReplayStore",
    "PaymosReplayStore",
    "PaymosWebhookMiddleware",
    "SecretResolver",
    "WebhookEndpoint",
    "get_paymos_event",
    "paymos_webhook_route",
)

PAYMOS_WEBHOOK_EVENT_STATE_KEY = "paymos_webhook_event"
PAYMOS_WEBHOOK_RAW_BODY_STATE_KEY = "paymos_webhook_raw_body"
PAYMOS_WEBHOOK_VERIFICATION_STATE_KEY = "paymos_webhook_verification"
PAYMOS_WEBHOOK_IS_DUPLICATE_STATE_KEY = "paymos_webhook_is_duplicate"

DEFAULT_REPLAY_MAX_ENTRIES = 10_000
DEFAULT_REPLAY_TTL_SECONDS = 86_400.0
_MAX_EMPTY_ASGI_CHUNKS = 1024

SecretResolver = Callable[
    [Request],
    Union[SecretInput, None, Awaitable[Union[SecretInput, None]]],
]
WebhookEndpoint = Union[
    Callable[[Request], Union[Response, Awaitable[Response]]],
    Callable[[Request, PaymosWebhookEvent], Union[Response, Awaitable[Response]]],
]

_CANONICAL_HEADER_LOWER = WEBHOOK_SIGNATURE_HEADER.lower()
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")
_MULTI_SLASH_RE = re.compile(r"/+")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z", re.ASCII)
_ENCODED_SMUGGLE_RE = re.compile(
    r"%(?:2e|2f|3b|5c|00|0a|0d|3f|23|0[0-9a-f]|1[0-9a-f]|7f)",
    re.IGNORECASE | re.ASCII,
)


@runtime_checkable
class PaymosReplayStore(Protocol):
    """Async protocol for webhook ``event_id`` replay protection and deduplication."""

    async def acquire(self, event_id: str, ttl_seconds: float | None = None) -> bool:
        """Atomically claim ``event_id`` if unseen; return ``True`` if newly acquired, ``False`` if replay."""
        ...

    async def release(self, event_id: str) -> None:
        """Release ``event_id`` on downstream error or 5xx response so Paymos retries succeed."""
        ...


class InMemoryReplayStore:
    """Thread-safe, async-friendly bounded TTL + FIFO/capacity replay protection store.

    Replaying an already-seen ``event_id`` never refreshes its insertion order so
    old replayed IDs cannot evict fresh unexpired events.
    """

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_REPLAY_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_REPLAY_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0
        ):
            raise ValueError("ttl_seconds must be a positive finite number.")
        self._max_entries = max_entries
        self._ttl_seconds = float(ttl_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        # Maps event_id -> expiry timestamp (monotonic seconds).
        self._entries: OrderedDict[str, float] = OrderedDict()
        self._has_custom_ttl = False
        self._lock = threading.Lock()

    def _evict_expired_locked(self, now: float) -> None:
        if not self._entries:
            return
        if not self._has_custom_ttl:
            while self._entries:
                oldest_key, oldest_exp = next(iter(self._entries.items()))
                if oldest_exp <= now:
                    self._entries.pop(oldest_key, None)
                else:
                    break
            return
        expired = [key for key, expires_at in self._entries.items() if expires_at <= now]
        for key in expired:
            self._entries.pop(key, None)

    async def acquire(self, event_id: str, ttl_seconds: float | None = None) -> bool:
        """Atomically claim ``event_id`` if unseen/expired; return ``True`` if newly acquired."""
        if not isinstance(event_id, str) or not event_id:
            return False
        effective_ttl = self._ttl_seconds
        if ttl_seconds is not None:
            if (
                isinstance(ttl_seconds, bool)
                or not isinstance(ttl_seconds, (int, float))
                or not math.isfinite(ttl_seconds)
                or ttl_seconds <= 0
            ):
                raise ValueError("ttl_seconds must be a positive finite number.")
            effective_ttl = float(ttl_seconds)

        with self._lock:
            now = self._clock()
            if effective_ttl != self._ttl_seconds:
                self._has_custom_ttl = True
            self._evict_expired_locked(now)
            existing_exp = self._entries.get(event_id)
            if existing_exp is not None and existing_exp > now:
                # Never move_to_end on replay so old replays cannot evict fresh events.
                return False
            if event_id in self._entries:
                self._entries.pop(event_id, None)
            self._entries[event_id] = now + effective_ttl
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return True

    async def release(self, event_id: str) -> None:
        """Remove ``event_id`` so subsequent Paymos retry deliveries are processed."""
        if not isinstance(event_id, str) or not event_id:
            return
        with self._lock:
            self._entries.pop(event_id, None)

    async def seen(self, event_id: str) -> bool:
        """Return ``True`` iff ``event_id`` is currently active and unexpired."""
        if not isinstance(event_id, str) or not event_id:
            return False
        with self._lock:
            now = self._clock()
            self._evict_expired_locked(now)
            exp = self._entries.get(event_id)
            return exp is not None and exp > now

    def __len__(self) -> int:
        with self._lock:
            self._evict_expired_locked(self._clock())
            return len(self._entries)


# ---------------------------------------------------------------------------
# Anti-smuggling ASGI path matching & validation
# ---------------------------------------------------------------------------


def _normalize_configured_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or contains_control_char(path):
        raise ValueError("Each webhook path must start with '/' and contain no control characters.")
    if any(ch in path for ch in ("?", "#", ";", "\\", "%")) or "//" in path:
        raise ValueError(
            "Configured webhook paths must not contain '?', '#', ';', '\\\\', '%', or '//'."
        )
    if any(seg in (".", "..") for seg in path.split("/")):
        raise ValueError("Configured webhook paths must not contain '.' or '..' segments.")
    stripped = path.rstrip("/")
    return (stripped or "/").lower()


def _strip_segment_matrix_params(path: str) -> str:
    return "/".join(seg.split(";", 1)[0] for seg in path.split("/"))


def _normalize_dot_path(path: str) -> str:
    slash_norm = path.replace("\\", "/")
    collapsed = _MULTI_SLASH_RE.sub("/", slash_norm.lower())
    normed = posixpath.normpath(collapsed)
    if not normed.startswith("/"):
        normed = "/" + normed
    return normed.rstrip("/") or "/"


def _evaluate_path_candidate(
    candidate: str,
    normalized_targets: frozenset[str],
) -> tuple[bool, bool]:
    if not candidate:
        return (False, False)
    direct = (candidate.rstrip("/") or "/").lower()
    has_matrix = ";" in candidate
    has_multi_slash = "//" in candidate
    has_backslash = "\\" in candidate
    slash_cand = candidate.replace("\\", "/")
    has_dot_seg = any(seg in (".", "..") for seg in slash_cand.split("/"))

    no_matrix = _strip_segment_matrix_params(slash_cand)
    norm_before_matrix = _normalize_dot_path(slash_cand)
    norm_after_matrix = _normalize_dot_path(no_matrix)
    norm_matrix_after_dot = _normalize_dot_path(_strip_segment_matrix_params(norm_before_matrix))
    no_matrix_direct = (no_matrix.rstrip("/") or "/").lower()

    forms = (
        direct,
        norm_before_matrix,
        no_matrix_direct,
        norm_after_matrix,
        norm_matrix_after_dot,
    )
    if any(form in normalized_targets for form in forms):
        had_smuggling = (
            has_matrix
            or has_multi_slash
            or has_backslash
            or has_dot_seg
            or (direct not in normalized_targets)
        )
        return (True, had_smuggling)
    return (False, False)


def _raw_path_could_target_protected(
    raw_path: str,
    normalized_targets: frozenset[str],
) -> bool:
    """Return ``True`` only if an undecodable/over-encoded raw path plausibly targets a protected route."""
    before_pct = raw_path.split("%", 1)[0].replace("\\", "/")
    cleaned_prefix = _strip_segment_matrix_params(before_pct).lower()
    collapsed_prefix = _MULTI_SLASH_RE.sub("/", cleaned_prefix)
    ends_with_slash = collapsed_prefix.endswith("/")
    normed_prefix = posixpath.normpath(collapsed_prefix) if collapsed_prefix else "/"
    if not normed_prefix.startswith("/"):
        normed_prefix = "/" + normed_prefix
    prefix_segs = [s for s in normed_prefix.split("/") if s]
    raw_lower = raw_path.lower()

    for target in normalized_targets:
        if target == "/":
            return True
        target_segs = [s for s in target.split("/") if s]
        if not prefix_segs:
            if any(f"/{seg}" in raw_lower for seg in target_segs):
                return True
            continue
        if len(prefix_segs) > len(target_segs):
            if prefix_segs[: len(target_segs)] == target_segs:
                return True
            continue
        complete_count = len(prefix_segs) if ends_with_slash else len(prefix_segs) - 1
        if all(prefix_segs[idx] == target_segs[idx] for idx in range(complete_count)):
            if ends_with_slash or target_segs[complete_count].startswith(prefix_segs[complete_count]):
                return True
    return False


def _normalize_root_path(scope: Scope) -> str:
    """Normalize ASGI ``root_path`` (matching Starlette's ``Router.get_route_path``)."""
    raw_root = scope.get("root_path", "")
    if not isinstance(raw_root, str) or not raw_root:
        return ""
    stripped = raw_root.rstrip("/")
    if not stripped:
        return ""
    return stripped if stripped.startswith("/") else "/" + stripped


def _strip_root_path_exact(path: str, normalized_root: str) -> str | None:
    """Strip ``normalized_root`` from ``path`` on an exact segment boundary (case-sensitive)."""
    if not normalized_root:
        return None
    if path == normalized_root:
        return "/"
    if path.startswith(normalized_root + "/"):
        return path[len(normalized_root) :] or "/"
    return None


def _strip_root_path_ci(path: str, normalized_root_lower: str) -> str | None:
    """Strip ``normalized_root_lower`` from ``path`` on a case-insensitive segment boundary."""
    if not normalized_root_lower:
        return None
    lower = path.lower()
    if lower == normalized_root_lower:
        return "/"
    if lower.startswith(normalized_root_lower + "/"):
        return path[len(normalized_root_lower) :] or "/"
    return None


def _get_starlette_route_path(path: str, normalized_root: str) -> str:
    """Derive the Starlette-routed path by stripping ``normalized_root`` (``Router.get_route_path``)."""
    stripped = _strip_root_path_exact(path, normalized_root)
    return stripped if stripped is not None else path


def _has_smuggling_syntax(path: str) -> bool:
    """Return ``True`` if ``path`` contains smuggling delimiters, controls, non-ASCII, or dot segments."""
    if not path.isascii() or contains_control_char(path):
        return True
    if ";" in path or "//" in path or "\\" in path or "%" in path or "?" in path or "#" in path:
        return True
    return any(seg in (".", "..") for seg in path.split("/"))


def _evaluate_candidate_with_root(
    candidate: str,
    normalized_targets: frozenset[str],
    normalized_root: str,
) -> tuple[bool, bool]:
    """Evaluate ``candidate`` both directly and after stripping ``normalized_root`` (raw & normalized)."""
    matched, attack = _evaluate_path_candidate(candidate, normalized_targets)
    if not normalized_root:
        return (matched, attack)

    root_lower = normalized_root.lower()
    stripped_exact = _strip_root_path_exact(candidate, normalized_root)
    if stripped_exact is not None:
        m2, a2 = _evaluate_path_candidate(stripped_exact, normalized_targets)
        if m2:
            matched = True
            attack |= a2

    stripped_ci = _strip_root_path_ci(candidate, root_lower)
    if stripped_ci is not None and stripped_ci != stripped_exact:
        m3, a3 = _evaluate_path_candidate(stripped_ci, normalized_targets)
        if m3:
            matched = True
            attack |= a3

    # Also check dot-normalized and matrix-stripped forms with root_path stripped
    # (catches /x/../api/webhooks/paymos and /api;a=1/webhooks/paymos).
    slash_cand = candidate.replace("\\", "/")
    no_matrix = _strip_segment_matrix_params(slash_cand)
    norm_forms = (
        _normalize_dot_path(slash_cand),
        _normalize_dot_path(no_matrix),
        _normalize_dot_path(_strip_segment_matrix_params(_normalize_dot_path(slash_cand))),
        (no_matrix.rstrip("/") or "/").lower(),
    )
    for nf in norm_forms:
        stripped_nf = _strip_root_path_ci(nf, root_lower)
        if stripped_nf is not None:
            m4, _ = _evaluate_path_candidate(stripped_nf, normalized_targets)
            if m4:
                matched = True
                if stripped_exact is None or _has_smuggling_syntax(candidate):
                    attack = True

    return (matched, attack)


def _extract_raw_path_string(scope: Scope) -> str | None:
    raw_path_bytes = scope.get("raw_path")
    if isinstance(raw_path_bytes, (bytes, bytearray)) and raw_path_bytes:
        return bytes(raw_path_bytes).decode("latin-1").split("?", 1)[0]
    return None


def _paths_agree(scope_path: str, raw_path: str, normalized_root: str) -> bool:
    """Verify ``raw_path`` structurally agrees with ``scope["path"]`` (allowing root_path & trailing '/')."""
    if _has_smuggling_syntax(scope_path) or _has_smuggling_syntax(raw_path):
        return False
    norm_scope = (scope_path.rstrip("/") or "/").lower()
    norm_raw = (raw_path.rstrip("/") or "/").lower()
    if norm_scope == norm_raw:
        return True
    if normalized_root:
        scope_route = (_get_starlette_route_path(scope_path, normalized_root).rstrip("/") or "/").lower()
        raw_stripped = _strip_root_path_exact(raw_path, normalized_root)
        raw_route = ((raw_stripped if raw_stripped is not None else raw_path).rstrip("/") or "/").lower()
        if scope_route == raw_route:
            return True
    return False


def _scope_matches_protected_paths(
    scope: Scope,
    normalized_targets: frozenset[str],
) -> tuple[bool, bool]:
    """Return ``(matched, attack_detected)`` across ASGI ``path``, ``raw_path``, and ``root_path``."""
    matched = False
    attack_detected = False

    normalized_root = _normalize_root_path(scope)
    if normalized_root:
        # Target set expanded with root_path prefix for undecodable/over-encoded prefix probing.
        root_targets = frozenset(
            normalized_targets
            | {
                (normalized_root.lower() if t == "/" else f"{normalized_root.lower()}{t}")
                for t in normalized_targets
            }
        )
    else:
        root_targets = normalized_targets

    scope_path = scope.get("path", "")
    raw_path = _extract_raw_path_string(scope)

    inspect_candidates: list[str] = []
    if isinstance(scope_path, str) and scope_path:
        inspect_candidates.append(scope_path)
    if raw_path is not None and raw_path not in inspect_candidates:
        inspect_candidates.append(raw_path)

    for cand in inspect_candidates:
        m, atk = _evaluate_candidate_with_root(cand, normalized_targets, normalized_root)
        if m:
            matched = True
            attack_detected |= atk
            if not cand.isascii() or contains_control_char(cand):
                attack_detected = True

        try:
            passes, exceeded = inspect_multi_pass_percent(cand)
        except ValueError:
            if matched or _raw_path_could_target_protected(cand, root_targets):
                return (True, True)
            continue

        if exceeded:
            if matched or _raw_path_could_target_protected(cand, root_targets):
                return (True, True)
            continue

        for idx, decoded_item in enumerate(passes):
            if idx == 0:
                continue
            dm, datk = _evaluate_candidate_with_root(
                decoded_item, normalized_targets, normalized_root
            )
            if dm:
                matched = True
                attack_detected = True
                if datk or not cand.isascii() or contains_control_char(decoded_item):
                    attack_detected = True

    if matched:
        # Always inspect BOTH scope["path"] and raw_path for smuggling syntax and structural agreement.
        if isinstance(scope_path, str) and scope_path and _has_smuggling_syntax(scope_path):
            attack_detected = True
        if raw_path is not None:
            if _has_smuggling_syntax(raw_path):
                attack_detected = True
            elif isinstance(scope_path, str) and scope_path:
                if not _paths_agree(scope_path, raw_path, normalized_root):
                    attack_detected = True

    return (matched, attack_detected)


def _scope_has_path_smuggling(scope: Scope) -> bool:
    """Check whether an already-routed webhook scope contains path smuggling or path/raw_path mismatch."""
    normalized_root = _normalize_root_path(scope)
    scope_path = scope.get("path", "")
    raw_path = _extract_raw_path_string(scope)

    candidates: list[str] = []
    if isinstance(scope_path, str) and scope_path:
        candidates.append(scope_path)
    if raw_path is not None and raw_path not in candidates:
        candidates.append(raw_path)

    for cand in candidates:
        if _has_smuggling_syntax(cand) or _ENCODED_SMUGGLE_RE.search(cand):
            return True

    if (
        raw_path is not None
        and isinstance(scope_path, str)
        and scope_path
        and not _paths_agree(scope_path, raw_path, normalized_root)
    ):
        return True

    return False


# ---------------------------------------------------------------------------
# Strict ASGI header parsing & streaming body cap
# ---------------------------------------------------------------------------


def _parse_and_validate_asgi_headers(
    scope: Scope,
    *,
    max_body_bytes: int,
) -> tuple[str | None, int | None]:
    """Validate ASGI raw headers in strict non-oracle order before reading request body.

    Returns ``(signature_header_value_or_none, declared_content_length)``.
    Raises typed :class:`WebhookError` subclasses mapped to RFC 9457 responses:
    - Invalid/duplicate/conflicting ``Content-Length`` or ``Content-Length``+``Transfer-Encoding`` -> 400
    - Oversized ``Content-Length`` -> 413
    - Non-identity ``Content-Encoding`` -> 415
    - Legacy/alias signature header -> 400
    - Duplicate ``X-Webhook-Signature`` -> 400
    Missing ``X-Webhook-Signature`` is returned as ``None`` so chunked body-cap
    enforcement runs first and reports ``413`` before ``401``.
    """
    raw_headers = scope.get("headers")
    if raw_headers is None:
        raw_headers = ()

    content_encoding_values: list[str] = []
    content_length_values: list[str] = []
    has_transfer_encoding = False
    signature_values: list[str] = []
    has_forbidden_alias = False

    for entry in raw_headers:
        if (
            not isinstance(entry, tuple)
            or len(entry) != 2
            or not isinstance(entry[0], (bytes, bytearray))
            or not isinstance(entry[1], (bytes, bytearray))
        ):
            raise WebhookHeaderError(
                "Malformed ASGI header pair.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        try:
            name = bytes(entry[0]).decode("ascii")
        except UnicodeDecodeError as exc:
            raise WebhookHeaderError(
                "HTTP header name must be ASCII.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            ) from exc
        value = bytes(entry[1]).decode("latin-1")

        if not is_valid_rfc9110_header_name(name):
            raise WebhookHeaderError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
            raise WebhookHeaderError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )

        lower_name = name.lower()
        if lower_name == "content-encoding":
            content_encoding_values.append(value)
        elif lower_name == "content-length":
            content_length_values.append(value)
        elif lower_name == "transfer-encoding":
            # Any Transfer-Encoding header presence (even empty or whitespace) conflicts with Content-Length.
            has_transfer_encoding = True
        elif lower_name in FORBIDDEN_SIGNATURE_ALIAS_SET:
            has_forbidden_alias = True
        elif lower_name == _CANONICAL_HEADER_LOWER:
            signature_values.append(value)

    # 1. Validate Content-Length & oversize (400 / 413) BEFORE Content-Encoding and signature checks.
    #    Reject ANY duplicate Content-Length header, comma-list, non-digit/NBSP chars, or CL+TE presence.
    declared_content_length: int | None = None
    if content_length_values:
        if has_transfer_encoding:
            raise WebhookHeaderError(
                "Conflicting Content-Length and Transfer-Encoding headers are not allowed.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if len(content_length_values) > 1:
            raise WebhookHeaderError(
                "Duplicate Content-Length headers are not allowed.",
                reason="duplicate_content_length",
                problem_code="invalid_content_length",
            )
        raw_cl = content_length_values[0]
        if "," in raw_cl:
            raise WebhookHeaderError(
                "Comma-separated Content-Length header is not allowed.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if not raw_cl or not _ASCII_DIGITS_RE.fullmatch(raw_cl):
            raise WebhookHeaderError(
                "Content-Length header must contain ASCII digits only.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if len(raw_cl) > 1 and raw_cl.startswith("0"):
            raise WebhookHeaderError(
                "Leading zero-padded Content-Length header is not allowed.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if len(raw_cl) > 18 or int(raw_cl) > max_body_bytes:
            raise WebhookPayloadTooLargeError()
        declared_content_length = int(raw_cl)

    # 2. Reject any non-identity Content-Encoding (case-insensitive, comma-list-aware, ASCII OWS only) -> 415
    if content_encoding_values:
        validate_content_encoding_values(content_encoding_values)

    # 3. Reject legacy/aliased signature header -> 400
    if has_forbidden_alias:
        raise WebhookHeaderError(
            f"Legacy or aliased webhook signature header rejected; use {WEBHOOK_SIGNATURE_HEADER} only.",
            reason="forbidden_header_alias",
            problem_code="unsupported_signature_header",
        )

    # 4. Reject duplicate X-Webhook-Signature headers -> 400
    if len(signature_values) > 1:
        raise WebhookHeaderError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
            problem_code="duplicate_signature_header",
        )

    return (signature_values[0] if signature_values else None), declared_content_length


async def _read_asgi_body_limited(
    receive: Receive,
    *,
    max_body_bytes: int,
    declared_content_length: int | None,
) -> bytes:
    """Incrementally read ASGI ``http.request`` chunks with strict cap BEFORE buffering."""
    buf = bytearray()
    empty_chunks = 0

    while True:
        message = await receive()
        if not isinstance(message, Mapping):
            raise WebhookPayloadError(
                "Invalid ASGI receive message.",
                reason="invalid_body_framing",
            )
        msg_type = message.get("type")
        if msg_type == "http.disconnect":
            raise WebhookClientDisconnectedError()
        if msg_type != "http.request":
            raise WebhookPayloadError(
                "Unexpected ASGI message type while reading webhook body.",
                reason="invalid_body_framing",
            )

        chunk = message.get("body", b"")
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise WebhookPayloadError(
                "Invalid ASGI request body chunk type.",
                reason="invalid_body_framing",
            )

        chunk_len = len(chunk)
        if chunk_len == 0:
            empty_chunks += 1
            if empty_chunks > _MAX_EMPTY_ASGI_CHUNKS:
                raise WebhookPayloadError(
                    "Excessive empty ASGI body chunks.",
                    reason="invalid_body_framing",
                )
        else:
            empty_chunks = 0
            if len(buf) + chunk_len > max_body_bytes:
                raise WebhookPayloadTooLargeError()
            buf.extend(chunk)

        if not message.get("more_body", False):
            break

    raw_bytes = bytes(buf)
    if declared_content_length is not None and len(raw_bytes) != declared_content_length:
        raise WebhookPayloadError(
            "Webhook request body length does not match Content-Length.",
            reason="content_length_mismatch",
        )
    return raw_bytes


async def _send_webhook_error(
    scope: Scope,
    receive: Receive,
    send: Send,
    exc: WebhookError,
) -> None:
    response = webhook_error_to_response(exc)
    if isinstance(exc, WebhookClientDisconnectedError):
        try:
            await response(scope, receive, send)
        except (ConnectionError, BrokenPipeError):
            return
        return
    await response(scope, receive, send)


async def _safe_release_replay(store: PaymosReplayStore, event_id: str) -> None:
    try:
        await store.release(event_id)
    except Exception:
        # Never mask downstream exception or response if rollback cleanup fails transiently.
        return


# ---------------------------------------------------------------------------
# Pure-ASGI PaymosWebhookMiddleware
# ---------------------------------------------------------------------------


class PaymosWebhookMiddleware:
    """Pure-ASGI streaming Paymos webhook verification middleware for Starlette and FastAPI.

    Implements the ASGI 3.0 ``(scope, receive, send)`` callable interface directly
    (never ``BaseHTTPMiddleware``), guaranteeing zero extra buffering, strict
    incremental ``max_body_bytes`` enforcement, raw body replay to downstream
    handlers, and typed :class:`PaymosWebhookEvent` attachment on
    ``scope["state"]["paymos_webhook_event"]`` (``request.state.paymos_webhook_event``).
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        webhook_secret: SecretInput | SecretResolver | None = None,
        previous_webhook_secret: str | None = None,
        paths: str | Sequence[str] | None = ("/webhooks/paymos",),
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
        require_known_event_type: bool = False,
        replay_store: PaymosReplayStore | None = None,
        reject_replays: bool = False,
        now_provider: Callable[[], int] | None = None,
    ) -> None:
        if (
            isinstance(tolerance_seconds, bool)
            or not isinstance(tolerance_seconds, int)
            or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
            or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
        ):
            raise ValueError(
                f"tolerance_seconds must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS}."
            )
        if (
            isinstance(max_body_bytes, bool)
            or not isinstance(max_body_bytes, int)
            or max_body_bytes < 1
        ):
            raise ValueError("max_body_bytes must be a positive integer.")
        if not isinstance(require_known_event_type, bool):
            raise ValueError("require_known_event_type must be a bool.")
        if not isinstance(reject_replays, bool):
            raise ValueError("reject_replays must be a bool.")
        if now_provider is not None and not callable(now_provider):
            raise TypeError("now_provider must be callable or None.")

        normalized_paths: frozenset[str] | None = None
        if paths is not None:
            if isinstance(paths, str):
                normalized_paths = frozenset((_normalize_configured_path(paths),))
            elif isinstance(paths, (bytes, bytearray)) or not isinstance(paths, Sequence) or not paths:
                raise ValueError("paths must be a URL path string or non-empty sequence of paths.")
            else:
                normalized_paths = frozenset(_normalize_configured_path(p) for p in paths)

        self.app = app
        self._webhook_secret = webhook_secret
        self._is_callable_secret = callable(webhook_secret)
        self._previous_webhook_secret = previous_webhook_secret
        self._normalized_paths = normalized_paths
        self._tolerance_seconds = tolerance_seconds
        self._max_body_bytes = max_body_bytes
        self._require_known_event_type = require_known_event_type
        self._replay_store = replay_store
        self._reject_replays = reject_replays
        self._now_provider = now_provider

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        # 1. Path scoping & anti-smuggling guard (non-matching paths pass straight through untouched).
        if self._normalized_paths is not None:
            matched, attack_detected = _scope_matches_protected_paths(scope, self._normalized_paths)
            if not matched:
                await self.app(scope, receive, send)
                return
            if attack_detected:
                await _send_webhook_error(scope, receive, send, WebhookPathError())
                return
        else:
            if _scope_has_path_smuggling(scope):
                await _send_webhook_error(scope, receive, send, WebhookPathError())
                return

        # 2. Enforce POST-only on protected webhook route(s) -> 405 + Allow: POST RFC 9457.
        if scope.get("method") != "POST":
            await _send_webhook_error(scope, receive, send, WebhookMethodNotAllowedError())
            return

        # 3. Validate Content-Length (400/413), Content-Encoding (415), legacy/duplicate signature
        #    headers (400), and header syntax BEFORE streaming body or checking secret validity.
        try:
            sig_header, declared_content_length = _parse_and_validate_asgi_headers(
                scope,
                max_body_bytes=self._max_body_bytes,
            )
            # 4. Stream ASGI body chunks incrementally with strict max_body_bytes cap BEFORE buffering
            #    and BEFORE checking signature syntax/skew/secret (so chunked oversize always fails 413).
            raw_bytes = await _read_asgi_body_limited(
                receive,
                max_body_bytes=self._max_body_bytes,
                declared_content_length=declared_content_length,
            )
            if sig_header is None:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="missing_signature",
                )
            parsed_sig = parse_webhook_signature_header(sig_header)
            if parsed_sig is None:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="malformed_header",
                )
            now_seconds = (
                self._now_provider() if self._now_provider is not None else int(time.time())
            )
            if (
                isinstance(now_seconds, bool)
                or not isinstance(now_seconds, int)
                or now_seconds <= 0
                or now_seconds > MAX_UNIX_TIMESTAMP
            ):
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="invalid_timestamp",
                )
            if abs(now_seconds - parsed_sig.timestamp) > self._tolerance_seconds:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="timestamp_skew",
                )
        except WebhookError as exc:
            await _send_webhook_error(scope, receive, send, exc)
            return

        # 5. Resolve secret (if callable) and run constant-time verification with dummy HMAC on empty/invalid secret.
        resolved_secret: SecretInput | None
        if self._is_callable_secret:
            try:
                maybe_secret = self._webhook_secret(Request(scope))  # type: ignore[misc]
                if inspect.isawaitable(maybe_secret):
                    resolved_secret = await maybe_secret
                else:
                    resolved_secret = maybe_secret
            except Exception:
                # Fail closed with dummy HMAC + uniform 401 (zero secret-presence oracle).
                resolved_secret = None
        else:
            resolved_secret = self._webhook_secret  # type: ignore[assignment]

        result, matched_secrets = verify_webhook_signature_with_matched_secrets(
            raw_bytes,
            sig_header,
            resolved_secret,
            previous_webhook_secret=self._previous_webhook_secret,
            tolerance_seconds=self._tolerance_seconds,
            now_seconds=now_seconds,
            max_body_bytes=self._max_body_bytes,
        )
        if not result.valid:
            if result.reason == "payload_too_large":
                await _send_webhook_error(scope, receive, send, WebhookPayloadTooLargeError())
            else:
                await _send_webhook_error(scope, receive, send, WebhookVerificationError())
            return

        # 6. Strictly decode UTF-8 JSON, validate Paymos webhook event envelope, and
        #    enforce explicit whsec_live_/whsec_test_ matched secret vs strict boolean
        #    data.is_test parity strictly BEFORE replay_store.acquire() and downstream dispatch.
        try:
            event = decode_and_validate_payload(
                raw_bytes,
                require_known_event_type=self._require_known_event_type,
                signature_timestamp=result.timestamp,
            )
            validate_webhook_secret_environment_parity(event.data, matched_secrets)
        except WebhookError as exc:
            await _send_webhook_error(scope, receive, send, exc)
            return

        # 7. Optional replay-protection / event deduplication hook.
        acquired_new = False
        is_duplicate = False
        if self._replay_store is not None:
            try:
                acquired_new = bool(await self._replay_store.acquire(event.event_id))
            except Exception:
                await _send_webhook_error(scope, receive, send, WebhookReplayStoreError())
                return
            if not acquired_new:
                is_duplicate = True
                if self._reject_replays:
                    await _send_webhook_error(scope, receive, send, WebhookReplayError())
                    return
                event = replace(event, is_duplicate=True)

        # 8. Attach typed PaymosWebhookEvent on scope["state"] (request.state.paymos_webhook_event)
        #    and replay exact verified raw bytes to downstream Starlette/FastAPI route handlers.
        state = scope.get("state")
        if not isinstance(state, dict):
            state = {}
            scope["state"] = state
        state[PAYMOS_WEBHOOK_EVENT_STATE_KEY] = event
        state[PAYMOS_WEBHOOK_RAW_BODY_STATE_KEY] = raw_bytes
        state[PAYMOS_WEBHOOK_VERIFICATION_STATE_KEY] = result
        state[PAYMOS_WEBHOOK_IS_DUPLICATE_STATE_KEY] = is_duplicate

        replay_calls = 0

        async def replay_receive() -> Message:
            nonlocal replay_calls
            replay_calls += 1
            if replay_calls == 1:
                return {
                    "type": "http.request",
                    "body": raw_bytes,
                    "more_body": False,
                }
            if replay_calls == 2:
                return {
                    "type": "http.request",
                    "body": b"",
                    "more_body": False,
                }
            return await receive()

        response_status: int | None = None

        async def status_capturing_send(message: Message) -> None:
            nonlocal response_status
            if message.get("type") == "http.response.start":
                status_val = message.get("status")
                if isinstance(status_val, int):
                    response_status = status_val
            await send(message)

        try:
            await self.app(scope, replay_receive, status_capturing_send)
        except StarletteHTTPException as exc:
            if acquired_new and self._replay_store is not None and exc.status_code >= 500:
                await _safe_release_replay(self._replay_store, event.event_id)
            raise
        except BaseException:
            if acquired_new and self._replay_store is not None:
                await _safe_release_replay(self._replay_store, event.event_id)
            raise

        if acquired_new and self._replay_store is not None:
            if response_status is None or response_status >= 500:
                await _safe_release_replay(self._replay_store, event.event_id)


# ---------------------------------------------------------------------------
# Starlette / FastAPI helpers: get_paymos_event & paymos_webhook_route
# ---------------------------------------------------------------------------


def get_paymos_event(request: Request) -> PaymosWebhookEvent:
    """Extract the verified :class:`PaymosWebhookEvent` from ``request.state``.

    Works directly inside Starlette route handlers (``event = get_paymos_event(request)``)
    and as a FastAPI dependency (``event: PaymosWebhookEvent = Depends(get_paymos_event)``).
    """
    event = getattr(request.state, PAYMOS_WEBHOOK_EVENT_STATE_KEY, None)
    if isinstance(event, PaymosWebhookEvent):
        return event
    scope_state = request.scope.get("state")
    if isinstance(scope_state, Mapping):
        fallback = scope_state.get(PAYMOS_WEBHOOK_EVENT_STATE_KEY)
        if isinstance(fallback, PaymosWebhookEvent):
            return fallback
    raise WebhookVerificationError(
        "No verified Paymos webhook event is attached to this request.",
        reason="missing_verified_event",
    )


def _endpoint_accepts_event_arg(endpoint: WebhookEndpoint) -> bool:
    sig = inspect.signature(endpoint)
    positional = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    return len(positional) >= 2 or has_varargs


def _is_async_callable(obj: Any) -> bool:
    if inspect.iscoroutinefunction(obj):
        return True
    call_attr = getattr(obj, "__call__", None)
    return inspect.iscoroutinefunction(call_attr)


class _WebhookEndpointASGI:
    """Thin ASGI wrapper invoking a Starlette endpoint with ``(request)`` or ``(request, event)``."""

    def __init__(self, endpoint: WebhookEndpoint) -> None:
        self._endpoint = endpoint
        self._pass_event = _endpoint_accepts_event_arg(endpoint)
        self._is_async = _is_async_callable(endpoint)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive, send)
        if self._pass_event:
            event = get_paymos_event(request)
            if self._is_async:
                response = await self._endpoint(request, event)  # type: ignore[misc,call-arg]
            else:
                response = await run_in_threadpool(self._endpoint, request, event)  # type: ignore[arg-type]
        else:
            if self._is_async:
                response = await self._endpoint(request)  # type: ignore[misc,call-arg]
            else:
                response = await run_in_threadpool(self._endpoint, request)  # type: ignore[arg-type]
        await response(scope, receive, send)


def paymos_webhook_route(
    path: str,
    endpoint: WebhookEndpoint,
    *,
    webhook_secret: SecretInput | SecretResolver | None = None,
    previous_webhook_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    require_known_event_type: bool = False,
    replay_store: PaymosReplayStore | None = None,
    reject_replays: bool = False,
    now_provider: Callable[[], int] | None = None,
    name: str | None = None,
    include_in_schema: bool = True,
) -> Route:
    """Create a Starlette :class:`Route` guarded by pure-ASGI :class:`PaymosWebhookMiddleware`.

    ``endpoint`` may be either an async or sync callable accepting ``(request,)``
    (reading ``get_paymos_event(request)`` / ``request.state.paymos_webhook_event``)
    or ``(request, event)``. Non-POST methods on the route return RFC 9457
    ``405 Method Not Allowed`` with ``Allow: POST``.
    """
    if not isinstance(path, str) or not path.startswith("/") or contains_control_char(path):
        raise ValueError("Webhook route path must start with '/' and contain no control characters.")
    if not callable(endpoint):
        raise TypeError("endpoint must be callable.")

    inner_app = _WebhookEndpointASGI(endpoint)
    guarded_asgi = PaymosWebhookMiddleware(
        inner_app,
        webhook_secret=webhook_secret,
        previous_webhook_secret=previous_webhook_secret,
        paths=None,
        tolerance_seconds=tolerance_seconds,
        max_body_bytes=max_body_bytes,
        require_known_event_type=require_known_event_type,
        replay_store=replay_store,
        reject_replays=reject_replays,
        now_provider=now_provider,
    )
    return Route(
        path=path,
        endpoint=guarded_asgi,  # type: ignore[arg-type]
        methods=None,
        name=name,
        include_in_schema=include_in_schema,
    )
