# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** instead of opening a public GitHub issue.

Include:
- Package version (`starlette_paymos.__version__`) and Python / `starlette` versions
- Minimal reproduction steps (with all API keys, secrets, and webhook secrets redacted)
- Expected vs. observed behavior

We acknowledge reports promptly and coordinate fixes before public disclosure.

## Built-in Security Controls

- **Pure-ASGI streaming body cap before buffering:** `PaymosWebhookMiddleware` reads `http.request` chunks incrementally up to `max_body_bytes` (`1 MiB` default), validates `Content-Length` digits, rejects duplicate conflicting `Content-Length` headers (`400`), fast-rejects oversized `Content-Length` (`413`), aborts mid-stream on chunk overflow (`413`), and rejects `http.disconnect` cleanly before downstream invocation.
- **Anti-smuggling path scoping:** Protected webhook paths reject `;` matrix parameters, `.` / `..` dot traversal, duplicate slashes, backslashes, and percent-encoded path smuggling across raw and multi-pass decoded forms (up to 6 passes) without interfering with unrelated application routes. Non-POST requests on protected paths return RFC 9457 `405 Method Not Allowed` with `Allow: POST`.
- **Strict header & encoding hygiene:** Rejects non-identity `Content-Encoding` (`415 Unsupported Media Type`), legacy/aliased signature header names (`400 Bad Request`), duplicate `X-Webhook-Signature` headers (`400 Bad Request`), and malformed RFC 9110 header names or control characters (`400 Bad Request`).
- **Constant-time verification with zero secret-presence or timing oracles:** Validates body cap, `Content-Encoding`, `X-Webhook-Signature` syntax (`t={unix},v1={64-lower-hex}`, `t > 0`), and timestamp skew (`0..86400s`, allowing `0`) BEFORE checking secret validity. Executes a dummy HMAC-SHA256 when secrets are empty or invalid, performs non-short-circuiting `hmac.compare_digest` across all `(secret, v1)` pairs (primary + rotated `previous_webhook_secret`), and emits uniform RFC 9457 `application/problem+json; charset=utf-8` (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) error responses.
- **Replay protection with retry-safe rollback:** `PaymosReplayStore` / `InMemoryReplayStore` atomically deduplicate `event_id` values with bounded capacity and TTL while rolling back claims whenever downstream handlers raise an exception or return a `5xx` status so Paymos retries succeed.
- **Strict request signing, URL allowlisting & O(N) fail-closed redaction:** Canonical `HMAC-SHA256` request signing enforces route-vs-role (`pk_*` vs. `rk_*`) and environment (`*_live_*` vs. `*_test_*`) boundaries on `https://api.paymos.io`, Hosted Checkout URLs are strictly allowlisted to `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`, and the strictly linear `O(N)` multi-pass redactor strips Paymos credentials, auth tokens, and `v1=` signatures from error messages and RFC 9457 `ProblemDetails`.
