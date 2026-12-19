"""Real Starlette TestClient integration tests for middleware, paymos_webhook_route, Mount, and FastAPI Depends compatibility."""

from __future__ import annotations

import json
from pathlib import Path
from typing import get_type_hints

import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.testclient import TestClient

from starlette_paymos import (
    InMemoryReplayStore,
    PaymosWebhookEvent,
    PaymosWebhookMiddleware,
    WebhookVerificationError,
    build_webhook_signature_header,
    get_paymos_event,
    paymos_webhook_route,
)


def _event_body(event_id: str = "evt_st_1", ts: int = 1700000000) -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {"invoice_id": "inv_st_1", "status": "paid", "is_test": True},
        },
        separators=(",", ":"),
    ).encode("utf-8")


def test_starlette_middleware_testclient_end_to_end() -> None:
    primary = "whsec_starlette_primary_1"
    previous = "whsec_starlette_previous_0"
    now = 1700000000
    store = InMemoryReplayStore(max_entries=100, ttl_seconds=600.0)

    async def webhook_handler(request: Request) -> JSONResponse:
        ev = get_paymos_event(request)
        assert request.state.paymos_webhook_event is ev
        raw = await request.body()
        parsed_json = await request.json()
        assert raw == ev.raw_body
        assert parsed_json["event_id"] == ev.event_id
        return JSONResponse(
            {
                "received": True,
                "event_id": ev.event_id,
                "event_type": ev.event_type,
                "is_test": ev.is_test,
                "is_duplicate": ev.is_duplicate,
            }
        )

    async def health_handler(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "healthy"})

    async def unguarded_handler(request: Request) -> JSONResponse:
        with pytest.raises(WebhookVerificationError):
            get_paymos_event(request)
        return JSONResponse({"ok": True})

    app = Starlette(
        routes=[
            Route("/webhooks/paymos", webhook_handler, methods=["POST"]),
            Route("/health", health_handler, methods=["GET"]),
            Route("/unguarded", unguarded_handler, methods=["GET"]),
        ],
        middleware=[
            Middleware(
                PaymosWebhookMiddleware,
                webhook_secret=primary,
                previous_webhook_secret=previous,
                paths=("/webhooks/paymos",),
                tolerance_seconds=300,
                max_body_bytes=2048,
                replay_store=store,
                now_provider=lambda: now,
            )
        ],
    )

    body = _event_body("evt_tc_1", now)
    sig_primary = build_webhook_signature_header(primary, now, body)
    sig_previous = build_webhook_signature_header(previous, now, body)

    with TestClient(app) as client:
        # Unprotected routes work untouched
        assert client.get("/health").json() == {"status": "healthy"}
        assert client.get("/unguarded").json() == {"ok": True}

        # Valid primary signature -> 200, is_duplicate=False
        r1 = client.post(
            "/webhooks/paymos",
            content=body,
            headers={"X-Webhook-Signature": sig_primary, "Content-Type": "application/json"},
        )
        assert r1.status_code == 200
        assert r1.json() == {
            "received": True,
            "event_id": "evt_tc_1",
            "event_type": "invoice.paid",
            "is_test": True,
            "is_duplicate": False,
        }

        # Valid rotated previous_webhook_secret -> 200, is_duplicate=True
        r2 = client.post(
            "/webhooks/paymos",
            content=body,
            headers={"X-Webhook-Signature": sig_previous, "Content-Type": "application/json"},
        )
        assert r2.status_code == 200
        assert r2.json()["is_duplicate"] is True

        # Non-POST -> 405 RFC 9457 + Allow: POST
        r_get = client.get("/webhooks/paymos")
        assert r_get.status_code == 405
        assert r_get.headers["content-type"] == "application/problem+json; charset=utf-8"
        assert r_get.headers["x-content-type-options"] == "nosniff"
        assert r_get.headers["cache-control"] == "no-store"
        assert r_get.headers["allow"] == "POST"
        assert r_get.json()["code"] == "method_not_allowed"

        # Content-Encoding: gzip -> 415 RFC 9457
        r_gz = client.post(
            "/webhooks/paymos",
            content=body,
            headers={"X-Webhook-Signature": sig_primary, "Content-Encoding": "gzip"},
        )
        assert r_gz.status_code == 415
        assert r_gz.headers["content-type"] == "application/problem+json; charset=utf-8"
        assert r_gz.json()["code"] == "unsupported_media_type"

        # Legacy vendor-prefixed signature header -> 400 RFC 9457
        legacy_name = "X-" + "Paymos-Signature"
        r_legacy = client.post(
            "/webhooks/paymos",
            content=body,
            headers={legacy_name: sig_primary},
        )
        assert r_legacy.status_code == 400
        assert r_legacy.headers["content-type"] == "application/problem+json; charset=utf-8"
        assert r_legacy.json()["code"] == "unsupported_signature_header"

        # Oversized body -> 413 RFC 9457
        big = b"{" + (b" " * 3000) + b"}"
        big_sig = build_webhook_signature_header(primary, now, big)
        r_big = client.post(
            "/webhooks/paymos",
            content=big,
            headers={"X-Webhook-Signature": big_sig},
        )
        assert r_big.status_code == 413
        assert r_big.headers["content-type"] == "application/problem+json; charset=utf-8"
        assert r_big.json()["code"] == "payload_too_large"

        # Malformed JSON with valid signature -> 400 RFC 9457
        bad_json = b"{not-json"
        bad_sig = build_webhook_signature_header(primary, now, bad_json)
        r_bad = client.post(
            "/webhooks/paymos",
            content=bad_json,
            headers={"X-Webhook-Signature": bad_sig},
        )
        assert r_bad.status_code == 400
        assert r_bad.headers["content-type"] == "application/problem+json; charset=utf-8"
        assert r_bad.json()["code"] == "invalid_payload"


def test_starlette_add_middleware_paymos_webhook_route_and_mount() -> None:
    secret = "whsec_route_factory_secret"
    tenant_secrets = {"acme": "whsec_tenant_acme_99"}
    now = 1700000000

    async def one_arg_async(request: Request) -> JSONResponse:
        ev = get_paymos_event(request)
        return JSONResponse({"mode": "1arg_async", "event_id": ev.event_id})

    async def two_arg_async(request: Request, event: PaymosWebhookEvent) -> JSONResponse:
        raw = await request.body()
        return JSONResponse({"mode": "2arg_async", "event_id": event.event_id, "len": len(raw)})

    def sync_handler(request: Request, event: PaymosWebhookEvent) -> JSONResponse:
        assert request.state.paymos_webhook_event is event
        return JSONResponse({"mode": "sync", "event_id": event.event_id})

    async def resolve_tenant_secret(request: Request) -> str | None:
        tenant = request.path_params.get("tenant")
        return tenant_secrets.get(tenant) if isinstance(tenant, str) else None

    async def tenant_handler(request: Request, event: PaymosWebhookEvent) -> JSONResponse:
        return JSONResponse({"tenant": request.path_params["tenant"], "event_id": event.event_id})

    app = Starlette(
        routes=[
            paymos_webhook_route("/hook/one", one_arg_async, webhook_secret=secret, now_provider=lambda: now),
            paymos_webhook_route("/hook/two", two_arg_async, webhook_secret=secret, now_provider=lambda: now),
            paymos_webhook_route("/hook/sync", sync_handler, webhook_secret=secret, now_provider=lambda: now),
            paymos_webhook_route(
                "/tenants/{tenant}/webhook",
                tenant_handler,
                webhook_secret=resolve_tenant_secret,
                now_provider=lambda: now,
            ),
            Mount(
                "/api",
                routes=[
                    paymos_webhook_route(
                        "/webhooks/paymos",
                        two_arg_async,
                        webhook_secret=secret,
                        now_provider=lambda: now,
                    )
                ],
            ),
        ]
    )

    body = _event_body("evt_route_1", now)
    sig = build_webhook_signature_header(secret, now, body)
    acme_sig = build_webhook_signature_header(tenant_secrets["acme"], now, body)

    with TestClient(app) as client:
        assert client.post("/hook/one", content=body, headers={"X-Webhook-Signature": sig}).json() == {
            "mode": "1arg_async",
            "event_id": "evt_route_1",
        }
        assert client.post("/hook/two", content=body, headers={"X-Webhook-Signature": sig}).json() == {
            "mode": "2arg_async",
            "event_id": "evt_route_1",
            "len": len(body),
        }
        assert client.post("/hook/sync", content=body, headers={"X-Webhook-Signature": sig}).json() == {
            "mode": "sync",
            "event_id": "evt_route_1",
        }
        assert client.post("/api/webhooks/paymos", content=body, headers={"X-Webhook-Signature": sig}).json() == {
            "mode": "2arg_async",
            "event_id": "evt_route_1",
            "len": len(body),
        }

        # Non-POST on paymos_webhook_route returns RFC 9457 405 + Allow: POST (never plain-text 405)
        r_get = client.get("/hook/one")
        assert r_get.status_code == 405
        assert r_get.headers["content-type"] == "application/problem+json; charset=utf-8"
        assert r_get.headers["allow"] == "POST"

        # Async tenant secret resolver: valid tenant 200, unknown tenant uniform 401
        r_acme = client.post(
            "/tenants/acme/webhook",
            content=body,
            headers={"X-Webhook-Signature": acme_sig},
        )
        assert r_acme.status_code == 200
        assert r_acme.json() == {"tenant": "acme", "event_id": "evt_route_1"}

        r_unknown = client.post(
            "/tenants/unknown/webhook",
            content=body,
            headers={"X-Webhook-Signature": acme_sig},
        )
        assert r_unknown.status_code == 401
        assert r_unknown.headers["content-type"] == "application/problem+json; charset=utf-8"
        assert r_unknown.json()["code"] == "invalid_signature"

    # Also test app.add_middleware(...) style (used by both Starlette and FastAPI)
    app2 = Starlette(routes=[Route("/webhooks/paymos", one_arg_async, methods=["POST"])])
    app2.add_middleware(
        PaymosWebhookMiddleware,
        webhook_secret=secret,
        paths="/webhooks/paymos",
        now_provider=lambda: now,
    )
    with TestClient(app2) as client2:
        resp2 = client2.post("/webhooks/paymos", content=body, headers={"X-Webhook-Signature": sig})
        assert resp2.status_code == 200
        assert resp2.json()["event_id"] == "evt_route_1"


def test_fastapi_depends_type_resolution_and_publish_workflow_hygiene() -> None:
    # FastAPI inspects typing.get_type_hints(dep) to recognize starlette.requests.Request
    hints = get_type_hints(get_paymos_event)
    assert hints["request"] is Request
    assert hints["return"] is PaymosWebhookEvent

    # publish.yml triggers ONLY on push tags v* with OIDC pypi environment
    publish_yml = (
        Path(__file__).resolve().parent.parent / ".github" / "workflows" / "publish.yml"
    ).read_text(encoding="utf-8")
    assert "tags:" in publish_yml
    assert '"v*"' in publish_yml
    assert "environment: pypi" in publish_yml
    assert "\n  release:" not in publish_yml
