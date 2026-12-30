"""Self-contained 20/20 Paymos SDK conformance vector verification suite."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from starlette_paymos import (
    API_BASE_URL,
    PaymosWebhookEvent,
    PaymosWebhookMiddleware,
    get_paymos_event,
    parse_problem_details,
    parse_webhook_event,
    sha256_body_hash,
    sign_request,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "contract.json"


@pytest.fixture(scope="module")
def contract() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _resolve_path(obj: dict[str, Any], path: list[str]) -> Any:
    current: Any = obj
    for segment in path:
        assert isinstance(current, dict), f"Expected dict at {segment!r}, got {type(current).__name__}"
        assert segment in current, f"Missing key {segment!r} in {list(current.keys())}"
        current = current[segment]
    return current


def test_contract_base_url_and_vector_count(contract: dict[str, Any]) -> None:
    assert contract["base_url"] == API_BASE_URL == "https://api.paymos.io"
    vectors = contract["vectors"]
    ton_vectors = vectors["ton_webhooks"]["vectors"]
    # 3 request signing + 1 primary webhook + 16 TON webhook vectors = 20 canonical vectors
    assert len(ton_vectors) == 16


def test_vector_01_post_signing(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["post_signing"]
    assert sha256_body_hash(vec["body"]) == vec["body_sha256"]
    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == vec["body_sha256"]
    assert signed.signature == vec["signature"]
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == vec["authorization"]
    assert signed.headers["Authorization"] == vec["authorization"]
    assert signed.headers["X-Request-Timestamp"] == vec["timestamp"]


def test_vector_02_post_empty_body_signing(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["post_empty_body_signing"]
    assert sha256_body_hash(vec["body"]) == ""
    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == vec["signature"]
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == vec["authorization"]
    assert signed.string_to_sign.endswith("\n")


def test_vector_03_get_query_signing(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["get_query_signing"]
    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == vec["signature"]
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="

    signed_from_dict = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query={
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        },
        body="",
    )
    assert signed_from_dict.signature == vec["signature"]


def test_vector_04_webhook_multi_v1(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    assert verify_webhook_signature(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    detail = verify_webhook_signature_detailed(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert detail.valid is True
    assert detail.matched_index == 1
    assert detail.matched_secret_index == 0
    assert detail.signature_count == 2
    assert detail.skew_seconds == 0

    event = parse_webhook_event(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
        require_known_event_type=True,
    )
    assert isinstance(event, PaymosWebhookEvent)
    assert event.event_id == "evt_123"
    assert event.event_type == "invoice.paid"


def test_vectors_05_to_20_ton_webhooks_direct_starlette_and_raw_asgi(
    contract: dict[str, Any],
) -> None:
    ton = contract["vectors"]["ton_webhooks"]
    secret = ton["secret"]
    now = ton["now"]

    # 1. Direct verification + envelope parsing for all 16 TON vectors
    for vec in ton["vectors"]:
        assert verify_webhook_signature(
            vec["raw_body"],
            vec["header"],
            secret,
            tolerance_seconds=300,
            now_seconds=now,
        ), f"TON vector failed signature check: {vec['name']}"

        event = parse_webhook_event(
            vec["raw_body"],
            vec["header"],
            secret,
            tolerance_seconds=300,
            now_seconds=now,
            require_known_event_type=True,
        )
        assert event.event_id == vec["event_id"]
        assert event.event_type == vec["event_type"]
        assert event.version == vec["version"]
        assert event.is_known_event_type is True
        for assertion in vec["expect"]:
            assert _resolve_path(event.data, assertion["path"]) == assertion["value"]

    # 2. Live Starlette TestClient delivery through PaymosWebhookMiddleware
    received: list[PaymosWebhookEvent] = []

    async def webhook_endpoint(request: Request) -> JSONResponse:
        ev = get_paymos_event(request)
        raw = await request.body()
        assert raw == ev.raw_body
        received.append(ev)
        return JSONResponse({"ok": True, "event_id": ev.event_id})

    app = Starlette(
        routes=[Route("/webhooks/paymos", webhook_endpoint, methods=["POST"])],
        middleware=[
            Middleware(
                PaymosWebhookMiddleware,
                webhook_secret=secret,
                paths=("/webhooks/paymos",),
                tolerance_seconds=300,
                require_known_event_type=True,
                now_provider=lambda: now,
            )
        ],
    )

    with TestClient(app) as client:
        for vec in ton["vectors"]:
            resp = client.post(
                "/webhooks/paymos",
                content=vec["raw_body"].encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Webhook-Signature": vec["header"],
                },
            )
            assert resp.status_code == 200
            assert resp.json() == {"ok": True, "event_id": vec["event_id"]}

    assert len(received) == 16
    assert [e.event_id for e in received] == [v["event_id"] for v in ton["vectors"]]

    # 3. Raw ASGI delivery of primary multi-v1 vector (vector 04) + R10-A5-07 explicit-prefix parity
    primary_vec = contract["vectors"]["webhook"]

    async def _run_raw_asgi() -> None:
        # 3a. Raw vector 04 omits data.is_test under explicit whsec_test_ secret -> middleware fails closed 403
        unverified_mw = PaymosWebhookMiddleware(
            lambda s, r, snd: snd({"type": "http.response.start", "status": 200, "headers": []}),
            webhook_secret=primary_vec["secret"],
            paths=("/webhooks/paymos",),
            tolerance_seconds=primary_vec["tolerance_seconds"],
            now_provider=lambda: primary_vec["now"],
        )
        raw_v4_bytes = primary_vec["raw_body"].encode("utf-8")
        v4_scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/webhooks/paymos",
            "raw_path": b"/webhooks/paymos",
            "query_string": b"",
            "headers": [
                (b"content-type", b"application/json"),
                (b"x-webhook-signature", primary_vec["header"].encode("ascii")),
            ],
        }
        v4_sent: list[dict[str, Any]] = []
        v4_done = False

        async def v4_receive() -> dict[str, Any]:
            nonlocal v4_done
            if not v4_done:
                v4_done = True
                return {"type": "http.request", "body": raw_v4_bytes, "more_body": False}
            return {"type": "http.disconnect"}

        async def v4_send(msg: dict[str, Any]) -> None:
            v4_sent.append(msg)

        await unverified_mw(v4_scope, v4_receive, v4_send)
        assert v4_sent[0]["status"] == 403

        # 3b. Same multi-v1 vector shape with matching strict boolean data.is_test=True -> 200 OK
        payload_obj = json.loads(primary_vec["raw_body"])
        payload_obj["data"]["is_test"] = True
        aligned_raw = json.dumps(payload_obj, separators=(",", ":"))
        aligned_bytes = aligned_raw.encode("utf-8")
        ts = primary_vec["timestamp"]
        sig = hmac.new(
            primary_vec["secret"].encode("utf-8"),
            f"{ts}.{aligned_raw}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        aligned_header = f"t={ts},v1={'0' * 64},v1={sig}"

        captured: list[PaymosWebhookEvent] = []

        async def downstream(scope: dict[str, Any], receive: Any, send: Any) -> None:
            ev = scope["state"]["paymos_webhook_event"]
            msg = await receive()
            assert msg["body"] == aligned_bytes
            captured.append(ev)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=primary_vec["secret"],
            paths=("/webhooks/paymos",),
            tolerance_seconds=primary_vec["tolerance_seconds"],
            now_provider=lambda: primary_vec["now"],
        )
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/webhooks/paymos",
            "raw_path": b"/webhooks/paymos",
            "query_string": b"",
            "headers": [
                (b"content-type", b"application/json"),
                (b"x-webhook-signature", aligned_header.encode("ascii")),
            ],
        }
        chunks = [aligned_bytes[:20], aligned_bytes[20:]]
        idx = 0

        async def receive() -> dict[str, Any]:
            nonlocal idx
            if idx < len(chunks):
                body = chunks[idx]
                idx += 1
                return {"type": "http.request", "body": body, "more_body": idx < len(chunks)}
            return {"type": "http.disconnect"}

        sent: list[dict[str, Any]] = []

        async def send(msg: dict[str, Any]) -> None:
            sent.append(msg)

        await mw(scope, receive, send)
        assert sent[0]["status"] == 200
        assert len(captured) == 1
        assert captured[0].event_id == "evt_123"
        assert captured[0].data["is_test"] is True

    asyncio.run(_run_raw_asgi())


def test_contract_problem_details_vectors(contract: dict[str, Any]) -> None:
    pd_vectors = contract["vectors"]["problem_details"]

    flat = parse_problem_details(json.dumps(pd_vectors["flat"]), expected_status=409)
    assert flat is not None
    assert flat.status == 409
    assert flat.title == "Conflict"
    assert flat.detail == "Conflict."
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi = parse_problem_details(json.dumps(pd_vectors["multi"]), expected_status=400)
    assert multi is not None
    assert multi.status == 400
    assert multi.title == "Bad Request"
    assert multi.detail == "Validation failed."
    assert multi.code == "validation_failed"
    assert multi.field is None
    assert len(multi.errors) == 1
    first_err = next(iter(multi.errors))
    assert first_err.code == "field_required"
    assert first_err.field == "address"
    assert first_err.message == "Required."
