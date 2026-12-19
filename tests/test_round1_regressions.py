"""Comprehensive Round-1 security regression tests covering C1, C2, H1, H2, H3, M1, M2, L1, L2, L3."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

import pytest
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.testclient import TestClient

from starlette_paymos import (
    REDACTED,
    InMemoryReplayStore,
    PaymosWebhookEvent,
    PaymosWebhookMiddleware,
    build_problem_details,
    build_webhook_signature_header,
    get_paymos_event,
    parse_problem_details_or_fallback,
    problem_response,
    problem_response_headers,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    sign_request,
    utf16_len,
    verify_webhook_headers,
)


def _event_body(event_id: str = "evt_r1_1", ts: int = 1700000000) -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {"invoice_id": "inv_r1_1", "status": "paid", "is_test": True},
        },
        separators=(",", ":"),
    ).encode("utf-8")


async def _call_asgi(
    app: Any,
    scope: dict[str, Any],
    chunks: list[dict[str, Any]],
) -> tuple[int, dict[str, str], bytes, int]:
    receive_calls = 0
    idx = 0

    async def receive() -> dict[str, Any]:
        nonlocal receive_calls, idx
        receive_calls += 1
        if idx < len(chunks):
            msg = chunks[idx]
            idx += 1
            return msg
        return {"type": "http.disconnect"}

    sent: list[dict[str, Any]] = []

    async def send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    await app(scope, receive, send)
    start_msgs = [m for m in sent if m.get("type") == "http.response.start"]
    assert len(start_msgs) == 1, f"Expected 1 start message, got {sent!r}"
    hdrs = {
        k.decode("latin-1").lower(): v.decode("latin-1")
        for k, v in start_msgs[0].get("headers", [])
    }
    body = b"".join(m.get("body", b"") for m in sent if m.get("type") == "http.response.body")
    return start_msgs[0]["status"], hdrs, body, receive_calls


# ---------------------------------------------------------------------------
# [CRITICAL] C1: Mounted sub-app / root_path authentication bypass (4 PoCs)
# ---------------------------------------------------------------------------


def test_c1_mounted_subapp_and_root_path_all_four_pocs() -> None:
    secret = "whsec_c1_mount_secret"
    now = 1700000000
    body = _event_body("evt_c1", now)
    valid_sig = build_webhook_signature_header(secret, now, body)
    valid_sig_bytes = valid_sig.encode("ascii")

    # 1. Real Starlette Mount("/api", app=sub_app) with PaymosWebhookMiddleware on sub_app
    sub_hits = 0

    async def sub_webhook(request: Request) -> JSONResponse:
        nonlocal sub_hits
        sub_hits += 1
        ev = get_paymos_event(request)
        return JSONResponse({"ok": True, "event_id": ev.event_id})

    async def sub_health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    sub_app = Starlette(
        routes=[
            Route("/webhooks/paymos", sub_webhook, methods=["POST"]),
            Route("/health", sub_health, methods=["GET"]),
        ],
        middleware=[
            Middleware(
                PaymosWebhookMiddleware,
                webhook_secret=secret,
                paths=("/webhooks/paymos",),
                now_provider=lambda: now,
            )
        ],
    )
    outer_app = Starlette(routes=[Mount("/api", app=sub_app)])

    with TestClient(outer_app) as client:
        # Unrelated mounted route still works
        assert client.get("/api/health").status_code == 200

        # Unauthenticated POST to mounted webhook MUST be rejected (401), never reach handler!
        r_unauth = client.post("/api/webhooks/paymos", content=body)
        assert r_unauth.status_code == 401
        assert sub_hits == 0

        # Valid signed POST to mounted webhook succeeds
        r_ok = client.post(
            "/api/webhooks/paymos",
            content=body,
            headers={"X-Webhook-Signature": valid_sig},
        )
        assert r_ok.status_code == 200
        assert r_ok.json() == {"ok": True, "event_id": "evt_c1"}
        assert sub_hits == 1

    # 2. Raw ASGI PoCs for ALL 4 mounted / root_path bypass vectors
    async def _run_raw_pocs() -> None:
        raw_hits = 0

        async def downstream(_scope: dict[str, Any], _receive: Any, send: Any) -> None:
            nonlocal raw_hits
            raw_hits += 1
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            now_provider=lambda: now,
        )

        # PoC 1: Percent-encoded root_path segment b"/%61pi/webhooks/paymos" -> 400 invalid_request_path
        st, hdrs, resp_body, _ = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "root_path": "/api",
                "path": "/api/webhooks/paymos",
                "raw_path": b"/%61pi/webhooks/paymos",
                "headers": [(b"x-webhook-signature", valid_sig_bytes)],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st == 400
        assert json.loads(resp_body)["code"] == "invalid_request_path"

        # PoC 2: Omitted raw_path under root_path="/api" -> MUST verify signature (401 unsigned, 200 signed)
        st_u, _, resp_u, _ = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "root_path": "/api",
                "path": "/api/webhooks/paymos",
                "headers": [],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_u == 401
        assert json.loads(resp_u)["code"] == "invalid_signature"

        st_s, _, _, _ = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "root_path": "/api",
                "path": "/api/webhooks/paymos",
                "headers": [(b"x-webhook-signature", valid_sig_bytes)],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_s == 200
        assert raw_hits == 1

        # PoC 3: Trailing-slash root_path="/api/" -> MUST verify signature (401 unsigned, 200 signed)
        st_t_u, _, _, _ = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "root_path": "/api/",
                "path": "/api/webhooks/paymos",
                "raw_path": b"/api/webhooks/paymos",
                "headers": [],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_t_u == 401

        st_t_s, _, _, _ = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "root_path": "/api/",
                "path": "/api/webhooks/paymos",
                "raw_path": b"/api/webhooks/paymos",
                "headers": [(b"x-webhook-signature", valid_sig_bytes)],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_t_s == 200
        assert raw_hits == 2

        # PoC 4: Dot-traversal crossing root_path b"/x/../api/webhooks/paymos" -> 400 invalid_request_path
        st_dot, _, resp_dot, _ = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "root_path": "/api",
                "path": "/api/webhooks/paymos",
                "raw_path": b"/x/../api/webhooks/paymos",
                "headers": [(b"x-webhook-signature", valid_sig_bytes)],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_dot == 400
        assert json.loads(resp_dot)["code"] == "invalid_request_path"
        assert raw_hits == 2

        # PoC 4b: Also against real outer Starlette Mount("/api", app=sub_app)
        st_outer, _, resp_outer, _ = await _call_asgi(
            outer_app,
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "scheme": "https",
                "method": "POST",
                "root_path": "",
                "path": "/api/webhooks/paymos",
                "raw_path": b"/%61pi/webhooks/paymos",
                "query_string": b"",
                "headers": [(b"x-webhook-signature", valid_sig_bytes)],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_outer == 400
        assert json.loads(resp_outer)["code"] == "invalid_request_path"

    asyncio.run(_run_raw_pocs())


# ---------------------------------------------------------------------------
# [CRITICAL] C2: ANSI CSI/OSC, C0/DEL/C1/NUL, and lone-surrogate mid-token splices
# ---------------------------------------------------------------------------


def test_c2_ansi_control_osc_ecma48_and_surrogate_mid_token_splices() -> None:
    pocs: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
        ("sk_test_PART1\x1b[0mPART2", ("PART1", "PART2"), ()),
        ("sk_\x1b[0mtest_SECRET999", ("SECRET999",), ()),
        ("sk_\x00test_SECRET999", ("SECRET999",), ()),
        ("sk_\x85test_SECRET999", ("SECRET999",), ()),
        ("sk_\ud800test_SECRET999", ("SECRET999",), ()),
        ("sk_\x1b]0;title\x07test_SECRET999", ("SECRET999",), ()),
        ("err \x1b]0;sk\x00_test_oscleak99", ("oscleak99",), ()),
        ("sk_test_PART1\x1b(BPART2", ("PART1", "PART2"), ()),
        ("key\x00sk_test_LEAKED_99", ("LEAKED_99",), ()),
        ("error\x1b[31msk_test_LEAKED\x1b[0m", ("LEAKED",), ()),
        ("v1=" + ("a" * 32) + "\x1b[0m" + ("b" * 32), ("a" * 32, "b" * 32), ()),
        ("v1=" + ("a" * 8) + "\x1b[0m" + ("b" * 56), ("a" * 8, "b" * 56), ()),
        ("Bas" + "ic dXNlcjpw\x1b[0mYXNzMTIz", ("dXNlcjpw", "YXNzMTIz"), ()),
        ("Bear" + "er eyJ\x1b[31mhbGciOiJIUzI1NiJ9.a.b", ("hbGciOiJIUzI1NiJ9",), ()),
        ("caf\x1b[0mé-secret", ("caf", "secret"), ("café-secret",)),
        ("my\x00\nsecret", ("my", "secret"), ("my\nsecret",)),
        # Escaped control/ANSI splices
        ("sk_%1b%5b0mtest_PCT_ANSI99", ("PCT_ANSI99",), ()),
        (r"sk_\u0000test_JSON_NUL99", ("JSON_NUL99",), ()),
    ]
    for raw, forbidden_needles, explicit_secrets in pocs:
        out_redact = redact_secrets(raw, explicit_secrets)
        out_sanitize = sanitize_for_display(raw, explicit_secrets)
        out_trunc = redact_and_truncate(raw, 100, explicit_secrets)
        pd = build_problem_details(400, "validation_failed", raw, secrets=explicit_secrets)
        for label, out in (
            ("redact_secrets", out_redact),
            ("sanitize_for_display", out_sanitize),
            ("redact_and_truncate", out_trunc),
            ("ProblemDetails.detail", pd.detail),
        ):
            assert REDACTED in out, f"{label} missed REDACTED for {raw!r} -> {out!r}"
            for needle in forbidden_needles:
                assert needle not in out, f"{label} leaked {needle!r} for {raw!r} -> {out!r}"

    # Valid non-ASCII UTF-8 preserved around redaction
    assert sanitize_for_display("Ошибка: sk_test_secret99 café") == f"Ошибка: {REDACTED} café"


# ---------------------------------------------------------------------------
# [HIGH] H1: /v1/sandbox/balances strictly requires Payout key (rk_test_*)
# ---------------------------------------------------------------------------


def test_h1_sandbox_balances_requires_payout_key() -> None:
    for path in (
        "/v1/sandbox/balances",
        "/v1/sandbox/balances/",
        "/v1/sandbox/%62alances",
        "/v1/sandbox/BALANCES",
    ):
        with pytest.raises(ValueError, match="Payout"):
            sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", path)
        with pytest.raises(ValueError, match="Sandbox"):
            sign_request("rk_live_k", "sk_live_s", 1700000000, "GET", path)
        signed = sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", path)
        assert signed.authorization.startswith("HMAC-SHA256 rk_test_k:")


# ---------------------------------------------------------------------------
# [HIGH] H2: Quote-parity single-'=' Base64 inside HTML/JSON/escaped attributes
# ---------------------------------------------------------------------------


def test_h2_quote_parity_single_eq_base64_vs_rfc9110_challenges() -> None:
    must_redact = (
        ('<div auth="Authorization: Bas' + 'ic realm=">', "realm="),
        ('<div auth="x Bas' + 'ic realm="/>', "realm="),
        ('header="Authorization: Bas' + 'ic realm="status="401"', "realm="),
        ("can't auth: header=\"x Bas" + 'ic realm="status="401"', "realm="),
        ('"C:\\\\" auth="x Bas' + 'ic realm="next', "realm="),
        ('{"msg":"Authorization: Bas' + 'ic realm=\\"","status":"401"}', "realm="),
    )
    for raw, needle in must_redact:
        out = redact_secrets(raw)
        assert needle not in out, f"H2 leaked {needle!r} in {raw!r} -> {out!r}"
        assert REDACTED in out

    must_preserve = (
        'Basic realm="Paymos"',
        '{"h":"Basic realm=\\"Paymos\\""}',
        'path="C:\\\\" Basic realm="Paymos"',
        '<div title="hi">Basic realm="Paymos"</div>',
        'unclosed "quote on line 1\nBasic realm="Paymos"',
    )
    for safe in must_preserve:
        assert redact_secrets(safe) == safe

    # Remains strictly O(N) on adversarial quote/challenge inputs
    t0 = time.perf_counter()
    _ = redact_secrets(('Basic realm="x" ' * 8000) + ('"C:\\\\" ' * 4000))
    assert (time.perf_counter() - t0) < 1.0


# ---------------------------------------------------------------------------
# [HIGH] H3: Inspect BOTH scope["path"] and raw_path + structural agreement
# ---------------------------------------------------------------------------


def test_h3_scope_path_and_raw_path_smuggling_and_disagreement() -> None:
    async def _run() -> None:
        secret = "whsec_h3_agreement"
        now = 1700000000
        body = _event_body("evt_h3", now)
        valid_sig = build_webhook_signature_header(secret, now, body).encode("ascii")
        hits = 0

        async def downstream(_scope: dict[str, Any], _receive: Any, send: Any) -> None:
            nonlocal hits
            hits += 1
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            now_provider=lambda: now,
        )

        # Case 1: scope["path"] has percent-encoding while raw_path is clean (or vice versa) -> 400
        # Case 2: raw_path disagrees with scope["path"] (/other vs /webhooks/paymos) -> 400
        # Case 3: scope["path"] contains non-ASCII or control char while raw_path matches -> 400
        bad_scopes = (
            {
                "type": "http",
                "method": "POST",
                "path": "/webhooks/%70aymos",
                "raw_path": b"/webhooks/paymos",
                "headers": [(b"x-webhook-signature", valid_sig)],
            },
            {
                "type": "http",
                "method": "POST",
                "path": "/webhooks/paymos",
                "raw_path": b"/other/route",
                "headers": [(b"x-webhook-signature", valid_sig)],
            },
            {
                "type": "http",
                "method": "POST",
                "path": "/other/route",
                "raw_path": b"/webhooks/paymos",
                "headers": [(b"x-webhook-signature", valid_sig)],
            },
            {
                "type": "http",
                "method": "POST",
                "path": "/webhooks/paymos\x00",
                "raw_path": b"/webhooks/paymos",
                "headers": [(b"x-webhook-signature", valid_sig)],
            },
            {
                "type": "http",
                "method": "POST",
                "path": "/webhooks/paymos\u00e9",
                "raw_path": b"/webhooks/paymos",
                "headers": [(b"x-webhook-signature", valid_sig)],
            },
        )
        for bad_scope in bad_scopes:
            st, _, resp_body, calls = await _call_asgi(
                mw,
                bad_scope,
                [{"type": "http.request", "body": body, "more_body": False}],
            )
            assert st == 400, f"Expected 400 for {bad_scope!r}, got {st}"
            assert json.loads(resp_body)["code"] == "invalid_request_path"
            assert calls == 0

        # Trailing slash agreement IS allowed on canonical routes
        st_ok, _, _, _ = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "path": "/webhooks/paymos",
                "raw_path": b"/webhooks/paymos/",
                "headers": [(b"x-webhook-signature", valid_sig)],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_ok == 200
        assert hits == 1

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# [MEDIUM] M1: Multi-call Uvicorn-style replay_receive() never blocks/disconnects
# ---------------------------------------------------------------------------


def test_m1_uvicorn_style_exhausted_receive_never_blocks_or_disconnects() -> None:
    async def _run() -> None:
        secret = "whsec_m1_replay_receive"
        now = 1700000000
        body = _event_body("evt_m1", now)
        valid_sig = build_webhook_signature_header(secret, now, body).encode("ascii")
        downstream_msgs: list[dict[str, Any]] = []

        async def downstream(scope: dict[str, Any], receive: Any, send: Any) -> None:
            # Call 1 returns the exact verified raw body; Call 2 returns empty http.request
            # with more_body=False (never blocking on exhausted upstream); Call 3+ suspends
            # cleanly on upstream ASGI receive so StreamingResponse disconnect listeners work.
            m1 = await asyncio.wait_for(receive(), timeout=1.0)
            m2 = await asyncio.wait_for(receive(), timeout=1.0)
            downstream_msgs.extend([m1, m2])
            ev: PaymosWebhookEvent = scope["state"]["paymos_webhook_event"]
            assert m1["body"] == ev.raw_body
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            now_provider=lambda: now,
        )

        # Simulate Uvicorn receive(): yields body once, then blocks waiting for disconnect!
        upstream_calls = 0

        async def uvicorn_receive() -> dict[str, Any]:
            nonlocal upstream_calls
            upstream_calls += 1
            if upstream_calls == 1:
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.Event().wait()  # Blocks waiting for disconnect if called on call 3+
            return {"type": "http.disconnect"}  # pragma: no cover

        sent: list[dict[str, Any]] = []

        async def send(msg: dict[str, Any]) -> None:
            sent.append(msg)

        await asyncio.wait_for(
            mw(
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/webhooks/paymos",
                    "raw_path": b"/webhooks/paymos",
                    "headers": [(b"x-webhook-signature", valid_sig)],
                },
                uvicorn_receive,
                send,
            ),
            timeout=2.0,
        )
        assert sent[0]["status"] == 200
        assert upstream_calls == 1
        assert downstream_msgs == [
            {"type": "http.request", "body": body, "more_body": False},
            {"type": "http.request", "body": b"", "more_body": False},
        ]

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# [MEDIUM] M2: Strict Content-Length / Transfer-Encoding / OWS / Ordering
# ---------------------------------------------------------------------------


def test_m2_strict_content_length_ows_te_and_precedence() -> None:
    async def _run() -> None:
        secret = "whsec_m2_cl_strict"
        now = 1700000000
        body = _event_body("evt_m2", now)
        valid_sig = build_webhook_signature_header(secret, now, body).encode("ascii")

        async def downstream(_scope: dict[str, Any], _receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            max_body_bytes=512,
            now_provider=lambda: now,
        )

        # 1. Duplicate identical Content-Length, comma-list, whitespace-padded, NBSP (\xa0),
        #    leading zero-padded, and empty/whitespace Transfer-Encoding + Content-Length -> ALL 400!
        bad_cl_cases = (
            [(b"content-length", b"100"), (b"content-length", b"100"), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b"100, 100"), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b" 100"), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b"100 "), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b"\xa0100"), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b"00100"), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b"100"), (b"transfer-encoding", b""), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b"100"), (b"transfer-encoding", b"   "), (b"x-webhook-signature", valid_sig)],
        )
        for hdrs_in in bad_cl_cases:
            st, _, resp_body, calls = await _call_asgi(
                mw,
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/webhooks/paymos",
                    "raw_path": b"/webhooks/paymos",
                    "headers": hdrs_in,
                },
                [{"type": "http.request", "body": body, "more_body": False}],
            )
            assert st == 400, f"Expected 400 for {hdrs_in!r}, got {st}"
            assert json.loads(resp_body)["code"] == "invalid_content_length"
            assert calls == 0

        # 2. Content-Encoding with NBSP (\xa0) MUST NOT be stripped as OWS -> rejected with 415!
        st_nbsp_ce, _, resp_nbsp_ce, calls = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "path": "/webhooks/paymos",
                "raw_path": b"/webhooks/paymos",
                "headers": [
                    (b"content-encoding", b"\xa0identity"),
                    (b"x-webhook-signature", valid_sig),
                ],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_nbsp_ce == 415
        assert json.loads(resp_nbsp_ce)["code"] == "unsupported_media_type"
        assert calls == 0

        # 3. Precedence: Content-Length (400 / 413) runs BEFORE Content-Encoding (415) & signature checks!
        st_413_before_415, _, resp_413, calls = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "path": "/webhooks/paymos",
                "raw_path": b"/webhooks/paymos",
                "headers": [
                    (b"content-length", b"9999"),
                    (b"content-encoding", b"gzip"),
                    # Missing signature header too!
                ],
            },
            [{"type": "http.request", "body": b"x" * 9999, "more_body": False}],
        )
        assert st_413_before_415 == 413
        assert json.loads(resp_413)["code"] == "payload_too_large"
        assert calls == 0

        st_400_before_415, _, resp_400, calls = await _call_asgi(
            mw,
            {
                "type": "http",
                "method": "POST",
                "path": "/webhooks/paymos",
                "raw_path": b"/webhooks/paymos",
                "headers": [
                    (b"content-length", b"not-a-number"),
                    (b"content-encoding", b"gzip"),
                ],
            },
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_400_before_415 == 400
        assert json.loads(resp_400)["code"] == "invalid_content_length"
        assert calls == 0

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# [LOW] L1, L2, L3: verify_webhook_headers CE, latin-1 extra_headers, README/utf16/UTF-8 bytes/lock
# ---------------------------------------------------------------------------


def test_l1_l2_l3_low_findings_regressions() -> None:
    # L1: Standalone verify_webhook_headers rejects non-identity Content-Encoding (incl. NBSP & comma-list)
    secret = "whsec_l1_ce_secret"
    ts = 1700000000
    body = _event_body("evt_l1", ts)
    sig = build_webhook_signature_header(secret, ts, body)

    for bad_ce in ("gzip", "GZIP", "deflate", "br", "identity, gzip", "\xa0identity"):
        res = verify_webhook_headers(
            body,
            {"X-Webhook-Signature": sig, "Content-Encoding": bad_ce},
            secret,
            now_seconds=ts,
        )
        assert res.valid is False
        assert res.reason == "unsupported_content_encoding"

    ok_res = verify_webhook_headers(
        body,
        {"X-Webhook-Signature": sig, "Content-Encoding": "IDENTITY, identity"},
        secret,
        now_seconds=ts,
    )
    assert ok_res.valid is True

    # L2: problem_response_headers & problem_response drop U+2028/U+2029 and chars > 0xFF (no latin-1 crash)
    hdrs = problem_response_headers(
        {
            "X-Good": "ok-123",
            "X-Line-Sep": "bad\u2028sep",
            "X-Para-Sep": "bad\u2029sep",
            "X-Unicode": "cafe\u2014dash",
            "X-Emoji": "hi\U0001f680",
        }
    )
    assert hdrs["X-Good"] == "ok-123"
    assert "X-Line-Sep" not in hdrs
    assert "X-Para-Sep" not in hdrs
    assert "X-Unicode" not in hdrs
    assert "X-Emoji" not in hdrs

    resp = problem_response(
        400,
        "validation",
        "Bad input.",
        extra_headers={
            "X-Good": "ok",
            "X-Unicode": "val\u2603",
            "X-Line-Sep": "a\u2028b",
        },
    )
    assert resp.status_code == 400
    assert resp.headers["x-good"] == "ok"
    assert "x-unicode" not in resp.headers
    assert "x-line-sep" not in resp.headers

    # L3a: utf16_len raises ValueError (not UnicodeEncodeError) on lone surrogates
    assert utf16_len("hi\U0001f680") == 4
    with pytest.raises(ValueError):
        utf16_len("bad\ud800")

    # L3b: parse_problem_details_or_fallback checks UTF-8 byte length (> 1 MiB multi-byte chars -> fallback)
    # 400_000 3-byte chars = 1,200,000 UTF-8 bytes (> 1,048,576) while len(str) < 1,048,576!
    huge_multibyte_json = '{"title":"T","detail":"' + ("\u4e00" * 400_000) + '","status":400}'
    assert len(huge_multibyte_json) < 1_048_576
    assert len(huge_multibyte_json.encode("utf-8")) > 1_048_576
    fb = parse_problem_details_or_fallback(400, huge_multibyte_json)
    assert fb.status == 400
    assert "\u4e00" not in fb.detail

    # L3c: InMemoryReplayStore reads clock inside lock (verified by functional test under lock)
    async def _check_store() -> None:
        t = [50.0]
        store = InMemoryReplayStore(max_entries=10, ttl_seconds=10.0, clock=lambda: t[0])
        assert await store.acquire("evt_lock_1") is True
        t[0] = 61.0
        assert await store.seen("evt_lock_1") is False

    asyncio.run(_check_store())
