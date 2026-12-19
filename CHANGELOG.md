# Changelog

All notable changes to `starlette-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-19

### Added
- Pure-ASGI streaming `PaymosWebhookMiddleware` (`(scope, receive, send)` — zero `BaseHTTPMiddleware` buffering overhead) for Starlette and FastAPI applications.
- Strict path scoping and anti-smuggling guards rejecting `;` matrix parameters, `..` traversal, percent-encoded slashes/dots, multi-slash smuggling, and non-POST methods (`405 Method Not Allowed` with `Allow: POST` RFC 9457 `ProblemDetails`) while passing non-matching routes and non-HTTP scopes untouched.
- Incremental ASGI streaming `1 MiB` body cap enforced BEFORE buffering, with `Content-Length` digit validation, duplicate conflicting `Content-Length` rejection, mid-stream `413 Payload Too Large` abort, clean `http.disconnect` rejection, downstream raw-body replay via wrapped `receive`, and typed `PaymosWebhookEvent` attachment on `scope["state"]["paymos_webhook_event"]` (`request.state.paymos_webhook_event`).
- Strict header and encoding hygiene rejecting non-identity `Content-Encoding` (`415 Unsupported Media Type`), legacy vendor-prefixed signature headers (`400 Bad Request`), and duplicate `X-Webhook-Signature` headers (`400 Bad Request`).
- Zero secret-presence or timing oracle verification: validates body cap, `Content-Encoding`, `X-Webhook-Signature` syntax (`t={unix},v1={64-lower-hex}`, `t > 0`), and replay tolerance (`0..86400s`, allowing `0`) before checking secret validity, running constant-work dummy HMAC-SHA256 when secrets are empty or invalid and non-short-circuiting `hmac.compare_digest` across all `(secret, v1)` pairs (primary + rotated `previous_webhook_secret`).
- Async `PaymosReplayStore` protocol and bounded `InMemoryReplayStore` with TTL + max-capacity eviction and automatic rollback on downstream exceptions or `5xx` responses so Paymos retries succeed.
- Convenience `paymos_webhook_route(...)` Starlette `Route` factory, `get_paymos_event(request)` helper (compatible with Starlette routes and FastAPI `Depends(...)`), canonical `sign_request`, `verify_webhook_signature`, `validate_checkout_url`, RFC 9457 `ProblemDetails` / `problem_response(...)`, canonical `Catalog`, and strictly linear `O(N)` fail-closed secret redactor.
- Self-contained 20/20 Paymos SDK conformance vector suite, real `starlette.testclient.TestClient` integration tests, and raw ASGI streaming security probes.
