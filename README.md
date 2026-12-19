# starlette-paymos

Pure-ASGI streaming [Paymos](https://paymos.io) webhook verification middleware, Starlette `Route` factory, canonical HMAC-SHA256 request signer, Hosted Checkout URL validator, and RFC 9457 `ProblemDetails` helpers for [Starlette](https://www.starlette.dev/) and [FastAPI](https://fastapi.tiangolo.com/).

`starlette-paymos` depends **only on `starlette>=0.36,<1`** and the Python standard library — zero extra runtime dependencies, zero `BaseHTTPMiddleware` buffering overhead, strict incremental `1 MiB` ASGI body-cap enforcement, constant-time `X-Webhook-Signature` verification with zero secret-presence oracles, and full RFC 9457 `ProblemDetails` responses.

## Key Capabilities

- **Pure-ASGI streaming `PaymosWebhookMiddleware`:** Implements `(scope, receive, send)` directly (never `BaseHTTPMiddleware`). Non-matching paths and non-HTTP scopes (`lifespan`, `websocket`) pass straight through untouched. Protected paths enforce anti-smuggling guards (rejecting `;` matrix parameters, `.` / `..` traversal, duplicate slashes, backslashes, and percent-encoded path smuggling), require `POST` (`405 Method Not Allowed` with `Allow: POST`), stream `http.request` chunks incrementally up to `max_body_bytes` (`1 MiB` default) with `Content-Length` digit/conflict checks and mid-stream `413` abort, reject `http.disconnect` cleanly, replay exact verified raw bytes via a wrapped `receive` closure, and attach typed `PaymosWebhookEvent` on `scope["state"]["paymos_webhook_event"]` (`request.state.paymos_webhook_event`).
- **Strict header hygiene & zero secret-presence oracles:** Rejects non-identity `Content-Encoding` (`gzip`, `deflate`, `br`, `identity, gzip`, etc.) with `415 Unsupported Media Type`, rejects legacy vendor-prefixed signature headers and duplicate `X-Webhook-Signature` headers with `400 Bad Request`, validates body cap, header syntax (`t={unix},v1={64-lower-hex}`, `t > 0`), and timestamp skew (`0..86400s`, allowing `0`) BEFORE inspecting secrets, executes a dummy HMAC-SHA256 when secrets are empty or invalid, and verifies primary + rotated `previous_webhook_secret` (`whsec_*`) with non-short-circuiting `hmac.compare_digest` across all `(secret, v1)` pairs.
- **Async replay protection with retry-safe rollback (`PaymosReplayStore` / `InMemoryReplayStore`):** Bounded TTL + max-capacity `event_id` deduplication that automatically rolls back claims when downstream handlers raise an exception or emit a `5xx` status so Paymos retries succeed.
- **Starlette & FastAPI ergonomics (`paymos_webhook_route`, `get_paymos_event`):** Drop-in Starlette `Route` factory supporting both `(request,)` and `(request, event)` handlers (sync or async), plus `get_paymos_event(request)` working seamlessly in Starlette routes and FastAPI `Depends(get_paymos_event)`.
- **Canonical request signing, catalogs, URL allowlist & O(N) redactor:** Canonical `sign_request` (`Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` + `X-Request-Timestamp`) locked to `https://api.paymos.io` with route-vs-role/environment enforcement, `validate_checkout_url` allowlisting strictly `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`, canonical `Catalog`, RFC 9457 `ProblemDetails` / `problem_response(...)`, and a strictly linear `O(N)` fail-closed secret redactor.

## Paymos Platform Summary

- **Model:** Custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger).
- **Single API host:** `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`).
- **Supported assets:** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals).
- **Supported networks:** 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`); 11 withdrawal and Payment Channel networks (`NEAR` and `SUI` are deposit-only).
- **Fiat invoicing:** 45 ISO 4217 currencies (`JPY`, `KRW`, `VND`, `CLP` with 0 decimals; `BHD`, `KWD` with 3 decimals; 39 currencies with 2 decimals).
- **Lifecycle & events:** 9 canonical wire `InvoiceStatus` values and 18 canonical webhook event types.
- **Fees:** Standard 1.0% incoming processing fee (reduced down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Onboarding:** Self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up.

## Installation

```bash
pip install starlette-paymos
```

Requires Python 3.10+ and `starlette>=0.36,<1` (compatible with Starlette and FastAPI).

## Quick Start

### 1. Starlette Application with `PaymosWebhookMiddleware`

```python
import os
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from starlette_paymos import (
    InMemoryReplayStore,
    PaymosWebhookMiddleware,
    get_paymos_event,
)

replay_store = InMemoryReplayStore(max_entries=10_000, ttl_seconds=86_400)


async def paymos_webhook(request: Request) -> JSONResponse:
    event = get_paymos_event(request)
    if event.is_duplicate:
        return JSONResponse({"received": True, "duplicate": True})

    if event.event_type == "invoice.paid":
        invoice_id = event.data["invoice_id"]
        # Mark order fulfilled idempotently using invoice_id
        _ = invoice_id

    return JSONResponse({"received": True, "event_id": event.event_id})


async def health(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


app = Starlette(
    routes=[
        Route("/webhooks/paymos", paymos_webhook, methods=["POST"]),
        Route("/health", health, methods=["GET"]),
    ],
    middleware=[
        Middleware(
            PaymosWebhookMiddleware,
            webhook_secret=os.environ["PAYMOS_WEBHOOK_SECRET"],
            previous_webhook_secret=os.environ.get("PAYMOS_WEBHOOK_SECRET_PREVIOUS"),
            paths=("/webhooks/paymos",),
            tolerance_seconds=300,
            replay_store=replay_store,
        )
    ],
)
```

### 2. Starlette Route Factory (`paymos_webhook_route`)

```python
import os
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

from starlette_paymos import PaymosWebhookEvent, paymos_webhook_route


async def handle_paymos(request: Request, event: PaymosWebhookEvent) -> JSONResponse:
    raw_bytes = await request.body()  # Exact verified bytes replayed by pure-ASGI middleware
    return JSONResponse(
        {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "bytes": len(raw_bytes),
        }
    )


app = Starlette(
    routes=[
        paymos_webhook_route(
            "/webhooks/paymos",
            handle_paymos,
            webhook_secret=os.environ["PAYMOS_WEBHOOK_SECRET"],
            previous_webhook_secret=os.environ.get("PAYMOS_WEBHOOK_SECRET_PREVIOUS"),
        )
    ]
)
```

### 3. FastAPI Integration (`Depends(get_paymos_event)`)

Because `PaymosWebhookMiddleware` is pure ASGI and `get_paymos_event` accepts a Starlette `Request`, it works directly in FastAPI without any extra adapter:

```python
import os
from fastapi import Depends, FastAPI
from starlette_paymos import (
    InMemoryReplayStore,
    PaymosWebhookEvent,
    PaymosWebhookMiddleware,
    get_paymos_event,
)

app = FastAPI()
app.add_middleware(
    PaymosWebhookMiddleware,
    webhook_secret=os.environ["PAYMOS_WEBHOOK_SECRET"],
    previous_webhook_secret=os.environ.get("PAYMOS_WEBHOOK_SECRET_PREVIOUS"),
    paths=("/webhooks/paymos",),
    replay_store=InMemoryReplayStore(),
)


@app.post("/webhooks/paymos")
async def paymos_webhook(event: PaymosWebhookEvent = Depends(get_paymos_event)) -> dict:
    return {
        "received": True,
        "event_id": event.event_id,
        "event_type": event.event_type,
        "duplicate": event.is_duplicate,
    }
```

### 4. Request Signing, Checkout URL Validation, Catalogs & RFC 9457 Responses

```python
import time
from starlette_paymos import (
    Catalog,
    problem_response,
    sign_request,
    validate_checkout_url,
)

signed = sign_request(
    api_key="pk_test_example",
    api_secret="sk_test_example",
    timestamp=int(time.time()),
    method="POST",
    path="/v1/invoices",
    body='{"amount":"47.00","currency":"USD"}',
)
# Send signed.headers to https://api.paymos.io/v1/invoices

checkout_url = validate_checkout_url("https://checkout.paymos.io/invoice/inv_123")
assert Catalog.is_stablecoin("USDT") and Catalog.is_gold_backed_asset("XAUT")
assert Catalog.currency_minor_units("XAUT") == 6

error_resp = problem_response(400, "invalid_order", "Order currency is unsupported.")
# Returns Starlette JSONResponse with:
#   Content-Type: application/problem+json; charset=utf-8
#   X-Content-Type-Options: nosniff
#   Cache-Control: no-store
```

## Documentation & Links

- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs & API Guide](https://paymos.io/docs/server-sdks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing) | [Terms](https://paymos.io/terms) | [Privacy](https://paymos.io/privacy)

## License

MIT — see [LICENSE](LICENSE). Maintained by **Paymos Labs** (`support@paymos.io`).
