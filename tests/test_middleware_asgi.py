"""Raw ASGI (scope, receive, send) streaming, anti-smuggling, header hygiene, anti-oracle, and replay rollback probes."""

from __future__ import annotations

import asyncio
import hmac
import json
from typing import Any

import pytest
from starlette.exceptions import HTTPException as StarletteHTTPException

from starlette_paymos import (
    InMemoryReplayStore,
    PaymosReplayStore,
    PaymosWebhookEvent,
    PaymosWebhookMiddleware,
    WebhookPayloadError,
    build_webhook_signature_header,
    parse_webhook_event,
    sign_webhook_payload,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)


def _event_body(event_id: str = "evt_asgi_1", ts: int = 1700000000) -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {"invoice_id": "inv_1", "status": "paid", "is_test": True},
        },
        separators=(",", ":"),
    ).encode("utf-8")


def _http_scope(
    path: str = "/webhooks/paymos",
    *,
    raw_path: bytes | None = None,
    root_path: str = "",
    method: str = "POST",
    headers: list[tuple[bytes, bytes]] | None = None,
) -> dict[str, Any]:
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": path,
        "root_path": root_path,
        "query_string": b"",
        "headers": headers if headers is not None else [],
    }
    if raw_path is not None:
        scope["raw_path"] = raw_path
    return scope


async def _run_asgi(
    app: Any,
    scope: dict[str, Any],
    chunks: list[dict[str, Any]],
) -> tuple[int, dict[str, str], bytes, int]:
    """Execute a raw ASGI call and return ``(status, lower_headers, body_bytes, receive_calls)``."""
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
    assert len(start_msgs) == 1, f"Expected 1 http.response.start, got {sent!r}"
    status = start_msgs[0]["status"]
    hdrs: dict[str, str] = {}
    for k, v in start_msgs[0].get("headers", []):
        hdrs[k.decode("latin-1").lower()] = v.decode("latin-1")
    body = b"".join(m.get("body", b"") for m in sent if m.get("type") == "http.response.body")
    return status, hdrs, body, receive_calls


def _assert_problem_response(status: int, hdrs: dict[str, str], body: bytes, expected_status: int) -> dict[str, Any]:
    assert status == expected_status
    assert hdrs["content-type"] == "application/problem+json; charset=utf-8"
    assert hdrs["x-content-type-options"] == "nosniff"
    assert hdrs["cache-control"] == "no-store"
    parsed = json.loads(body.decode("utf-8"))
    assert parsed["status"] == expected_status
    assert parsed["type"].startswith("https://paymos.io/docs/errors/codes#")
    return parsed


def test_asgi_non_http_and_unrelated_paths_pass_through_untouched() -> None:
    async def _run() -> None:
        seen_scopes: list[dict[str, Any]] = []

        async def downstream(scope: dict[str, Any], receive: Any, send: Any) -> None:
            seen_scopes.append(scope)
            if scope["type"] == "http":
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret="whsec_passthrough_test",
            paths=("/webhooks/paymos",),
        )

        # Non-HTTP scopes (lifespan, websocket) pass untouched
        async def noop_receive() -> dict[str, Any]:
            return {"type": "lifespan.startup"}

        async def noop_send(_msg: dict[str, Any]) -> None:
            return

        await mw({"type": "lifespan"}, noop_receive, noop_send)
        await mw({"type": "websocket", "path": "/webhooks/paymos"}, noop_receive, noop_send)
        assert [s["type"] for s in seen_scopes] == ["lifespan", "websocket"]

        # Unrelated HTTP paths (including %25 and deep encoding) pass untouched
        for path, raw_path in (
            ("/health", b"/health"),
            ("/items/50%off", b"/items/50%25off"),
            ("/items/100%", b"/items/100%25"),
            ("/items/deep", b"/items/%2525252525252561"),
            ("/webhooks/stripe%", b"/webhooks/stripe%25"),
        ):
            st, _hdrs, body, _calls = await _run_asgi(
                mw,
                _http_scope(path=path, raw_path=raw_path, method="GET"),
                [{"type": "http.request", "body": b"", "more_body": False}],
            )
            assert st == 200, f"Unrelated route {path} hijacked with {st}"
            assert body == b"ok"

    asyncio.run(_run())


def test_asgi_path_smuggling_and_non_post_405() -> None:
    async def _run() -> None:
        secret = "whsec_smuggle_guard"
        now = 1700000000
        downstream_hits = 0

        async def downstream(_scope: dict[str, Any], _receive: Any, send: Any) -> None:
            nonlocal downstream_hits
            downstream_hits += 1
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            now_provider=lambda: now,
        )
        body = _event_body("evt_smuggle", now)
        valid_sig = build_webhook_signature_header(secret, now, body).encode("ascii")

        # Smuggled paths rejected with 400 RFC 9457 EVEN WITH valid signature
        smuggled_cases = (
            ("/webhooks/paymos", b"/webhooks/%70aymos"),
            ("/webhooks/paymos", b"/webhooks%2Fpaymos"),
            ("/webhooks/paymos", b"/webhooks%2fpaymos"),
            ("/webhooks/paymos", b"/webhooks/%2e%2e/webhooks/paymos"),
            ("/webhooks/paymos", b"/foo/../webhooks/paymos"),
            ("/webhooks/paymos;bypass=1", b"/webhooks/paymos;bypass=1"),
            ("/webhooks;a=1/paymos", b"/webhooks;a=1/paymos"),
            ("/foo;bar=1/../webhooks/paymos", b"/foo;bar=1/../webhooks/paymos"),
            ("//webhooks/paymos", b"//webhooks/paymos"),
            ("/webhooks/paymos////", b"/webhooks/paymos////"),
            ("/webhooks\\paymos", b"/webhooks\\paymos"),
            ("/webhooks/paymos", b"/webhooks/%2525252525252570aymos"),
            ("/foo/../webhooks/paymos%25", b"/foo/../webhooks/paymos%25"),
            ("/webhooks/%70aymos", None),  # Even when raw_path is omitted!
        )
        for path, raw_path in smuggled_cases:
            st, hdrs, resp_body, calls = await _run_asgi(
                mw,
                _http_scope(
                    path=path,
                    raw_path=raw_path,
                    headers=[(b"x-webhook-signature", valid_sig)],
                ),
                [{"type": "http.request", "body": body, "more_body": False}],
            )
            prob = _assert_problem_response(st, hdrs, resp_body, 400)
            assert prob["code"] == "invalid_request_path"
            assert calls == 0  # Never even reads request body!

        # Non-POST methods rejected with 405 + Allow: POST RFC 9457
        for method in ("GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
            st, hdrs, resp_body, calls = await _run_asgi(
                mw,
                _http_scope(
                    path="/webhooks/paymos",
                    raw_path=b"/webhooks/paymos",
                    method=method,
                    headers=[(b"x-webhook-signature", valid_sig)],
                ),
                [{"type": "http.request", "body": b"", "more_body": False}],
            )
            prob = _assert_problem_response(st, hdrs, resp_body, 405)
            assert prob["code"] == "method_not_allowed"
            assert hdrs["allow"] == "POST"
            assert calls == 0

        assert downstream_hits == 0

    asyncio.run(_run())


def test_asgi_streaming_body_cap_chunk_overflow_content_length_and_disconnect() -> None:
    async def _run() -> None:
        secret = "whsec_stream_cap_secret"
        now = 1700000000
        downstream_hits = 0

        async def downstream(scope: dict[str, Any], receive: Any, send: Any) -> None:
            nonlocal downstream_hits
            downstream_hits += 1
            replayed = await receive()
            ev: PaymosWebhookEvent = scope["state"]["paymos_webhook_event"]
            assert replayed["body"] == ev.raw_body
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            max_body_bytes=512,
            now_provider=lambda: now,
        )
        body = _event_body("evt_stream_ok", now)
        valid_sig = build_webhook_signature_header(secret, now, body).encode("ascii")

        # 1. Valid multi-chunk stream (with empty chunk) verifies and replays exact bytes
        st, _hdrs, resp_body, _calls = await _run_asgi(
            mw,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", valid_sig)],
            ),
            [
                {"type": "http.request", "body": body[:20], "more_body": True},
                {"type": "http.request", "body": b"", "more_body": True},
                {"type": "http.request", "body": body[20:60], "more_body": True},
                {"type": "http.request", "body": body[60:], "more_body": False},
            ],
        )
        assert st == 200
        assert resp_body == b"ok"
        assert downstream_hits == 1

        # 2. Content-Length fast-reject (oversized) -> 413 BEFORE calling receive()
        for bad_cl in (b"513", b"1048577", b"99999999999999999999999999"):
            st, hdrs, resp_body, calls = await _run_asgi(
                mw,
                _http_scope(
                    path="/webhooks/paymos",
                    raw_path=b"/webhooks/paymos",
                    headers=[
                        (b"content-length", bad_cl),
                        (b"x-webhook-signature", valid_sig),
                    ],
                ),
                [{"type": "http.request", "body": b"x" * 600, "more_body": False}],
            )
            prob = _assert_problem_response(st, hdrs, resp_body, 413)
            assert prob["code"] == "payload_too_large"
            assert calls == 0

        # 3. Invalid digits & duplicate conflicting Content-Length & CL+TE smuggling -> 400 BEFORE receive()
        bad_cl_header_sets = (
            [(b"content-length", b"abc"), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b"-10"), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b"+10"), (b"x-webhook-signature", valid_sig)],
            [(b"content-length", b""), (b"x-webhook-signature", valid_sig)],
            [
                (b"content-length", b"10"),
                (b"content-length", b"20"),
                (b"x-webhook-signature", valid_sig),
            ],
            [(b"content-length", b"10, 20"), (b"x-webhook-signature", valid_sig)],
            [
                (b"content-length", b"10"),
                (b"transfer-encoding", b"chunked"),
                (b"x-webhook-signature", valid_sig),
            ],
        )
        for hdr_set in bad_cl_header_sets:
            st, hdrs, resp_body, calls = await _run_asgi(
                mw,
                _http_scope(path="/webhooks/paymos", raw_path=b"/webhooks/paymos", headers=hdr_set),
                [{"type": "http.request", "body": body, "more_body": False}],
            )
            prob = _assert_problem_response(st, hdrs, resp_body, 400)
            assert prob["code"] == "invalid_content_length"
            assert calls == 0

        # 4. Chunked overflow (NO Content-Length): aborts IMMEDIATELY on chunk 3 (never pulls remaining 97 chunks!)
        many_chunks = [{"type": "http.request", "body": b"a" * 200, "more_body": True} for _ in range(100)]
        st, hdrs, resp_body, calls = await _run_asgi(
            mw,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", valid_sig)],
            ),
            many_chunks,
        )
        prob = _assert_problem_response(st, hdrs, resp_body, 413)
        assert prob["code"] == "payload_too_large"
        assert calls == 3  # 200 + 200 ok, 3rd chunk (600 > 512) aborts immediately!

        # 5. http.disconnect mid-stream -> 400 client_disconnected, downstream never invoked
        st, hdrs, resp_body, calls = await _run_asgi(
            mw,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", valid_sig)],
            ),
            [
                {"type": "http.request", "body": body[:30], "more_body": True},
                {"type": "http.disconnect"},
            ],
        )
        prob = _assert_problem_response(st, hdrs, resp_body, 400)
        assert prob["code"] == "client_disconnected"
        assert calls == 2
        assert downstream_hits == 1  # Still only the 1 valid call!

        # 6. Content-Length mismatch against actual received body -> 400 invalid_payload
        st, hdrs, resp_body, _calls = await _run_asgi(
            mw,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[
                    (b"content-length", str(len(body) + 10).encode("ascii")),
                    (b"x-webhook-signature", valid_sig),
                ],
            ),
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        prob = _assert_problem_response(st, hdrs, resp_body, 400)
        assert prob["code"] == "invalid_payload"
        assert downstream_hits == 1

    asyncio.run(_run())


def test_asgi_header_and_content_encoding_hygiene() -> None:
    async def _run() -> None:
        secret = "whsec_header_hygiene"
        now = 1700000000
        downstream_hits = 0

        async def downstream(_scope: dict[str, Any], _receive: Any, send: Any) -> None:
            nonlocal downstream_hits
            downstream_hits += 1
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            now_provider=lambda: now,
        )
        body = _event_body("evt_hdr", now)
        valid_sig = build_webhook_signature_header(secret, now, body).encode("ascii")

        # 1. Non-identity Content-Encoding (case-insensitive, comma-list-aware) -> 415 BEFORE body read
        for bad_ce in (b"gzip", b"deflate", b"br", b"zstd", b"GZIP", b"identity, gzip", b"gzip, identity"):
            st, hdrs, resp_body, calls = await _run_asgi(
                mw,
                _http_scope(
                    path="/webhooks/paymos",
                    raw_path=b"/webhooks/paymos",
                    headers=[
                        (b"content-encoding", bad_ce),
                        (b"x-webhook-signature", valid_sig),
                    ],
                ),
                [{"type": "http.request", "body": body, "more_body": False}],
            )
            prob = _assert_problem_response(st, hdrs, resp_body, 415)
            assert prob["code"] == "unsupported_media_type"
            assert calls == 0

        # Explicit identity / IDENTITY accepted
        for ok_ce in (b"identity", b"IDENTITY", b"identity, identity"):
            st, _hdrs, _resp_body, _calls = await _run_asgi(
                mw,
                _http_scope(
                    path="/webhooks/paymos",
                    raw_path=b"/webhooks/paymos",
                    headers=[
                        (b"content-encoding", ok_ce),
                        (b"x-webhook-signature", valid_sig),
                    ],
                ),
                [{"type": "http.request", "body": body, "more_body": False}],
            )
            assert st == 200
        assert downstream_hits == 3

        # 2. Legacy vendor-prefixed signature header (alone OR alongside canonical) -> 400 RFC 9457
        legacy_hdr = ("x-" + "paymos-signature").encode("ascii")
        for hdrs_in in (
            [(legacy_hdr, valid_sig)],
            [(b"x-webhook-signature", valid_sig), (legacy_hdr, valid_sig)],
        ):
            st, hdrs, resp_body, calls = await _run_asgi(
                mw,
                _http_scope(path="/webhooks/paymos", raw_path=b"/webhooks/paymos", headers=hdrs_in),
                [{"type": "http.request", "body": body, "more_body": False}],
            )
            prob = _assert_problem_response(st, hdrs, resp_body, 400)
            assert prob["code"] == "unsupported_signature_header"
            assert calls == 0

        # 3. Duplicate X-Webhook-Signature headers -> 400 RFC 9457
        for second_sig in (valid_sig, b"t=1700000000,v1=" + (b"0" * 64)):
            st, hdrs, resp_body, calls = await _run_asgi(
                mw,
                _http_scope(
                    path="/webhooks/paymos",
                    raw_path=b"/webhooks/paymos",
                    headers=[
                        (b"x-webhook-signature", valid_sig),
                        (b"X-Webhook-Signature", second_sig),
                    ],
                ),
                [{"type": "http.request", "body": body, "more_body": False}],
            )
            prob = _assert_problem_response(st, hdrs, resp_body, 400)
            assert prob["code"] == "duplicate_signature_header"
            assert calls == 0

        # 4. Invalid RFC 9110 header name / control char -> 400
        st, hdrs, resp_body, calls = await _run_asgi(
            mw,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"bad header", b"val"), (b"x-webhook-signature", valid_sig)],
            ),
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert _assert_problem_response(st, hdrs, resp_body, 400)["code"] == "invalid_header"
        assert calls == 0
        assert downstream_hits == 3

    asyncio.run(_run())


def test_asgi_zero_secret_presence_oracle_dummy_hmac_and_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hmac_calls = 0
    real_hmac_new = hmac.new

    def _spy_hmac_new(*args: Any, **kwargs: Any) -> Any:
        nonlocal hmac_calls
        hmac_calls += 1
        return real_hmac_new(*args, **kwargs)

    monkeypatch.setattr(hmac, "new", _spy_hmac_new)

    async def _run() -> None:
        nonlocal hmac_calls
        primary = "whsec_primary_rot_1"
        previous = "whsec_previous_rot_0"
        now = 1700000000
        body = _event_body("evt_oracle", now)
        valid_sig = build_webhook_signature_header(primary, now, body).encode("ascii")
        prev_sig = build_webhook_signature_header(previous, now, body).encode("ascii")
        wrong_sig = build_webhook_signature_header("whsec_wrong_secret_9", now, body).encode("ascii")
        stale_sig = build_webhook_signature_header(primary, now - 600, body).encode("ascii")

        async def downstream(_scope: dict[str, Any], _receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        # 1. Dual-secret rotation: primary AND previous_webhook_secret both accepted
        mw_rot = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=primary,
            previous_webhook_secret=previous,
            paths=("/webhooks/paymos",),
            tolerance_seconds=300,
            now_provider=lambda: now,
        )
        for sig_hdr in (valid_sig, prev_sig):
            st, _, _, _ = await _run_asgi(
                mw_rot,
                _http_scope(
                    path="/webhooks/paymos",
                    raw_path=b"/webhooks/paymos",
                    headers=[(b"x-webhook-signature", sig_hdr)],
                ),
                [{"type": "http.request", "body": body, "more_body": False}],
            )
            assert st == 200

        # 2. Zero secret-presence oracle: valid secret, empty secret, None, invalid secret, raising resolver
        #    ALL emit byte-for-byte identical 401 RFC 9457 responses AND run dummy HMAC on fresh well-formed headers!
        resolver_calls = 0

        def _raising_resolver(_req: Any) -> str:
            nonlocal resolver_calls
            resolver_calls += 1
            raise RuntimeError("KMS unreachable")

        middlewares = [
            mw_rot,
            PaymosWebhookMiddleware(downstream, webhook_secret="", max_body_bytes=256, now_provider=lambda: now),
            PaymosWebhookMiddleware(downstream, webhook_secret=None, max_body_bytes=256, now_provider=lambda: now),
            PaymosWebhookMiddleware(downstream, webhook_secret="not_whsec", max_body_bytes=256, now_provider=lambda: now),
            PaymosWebhookMiddleware(downstream, webhook_secret=_raising_resolver, max_body_bytes=256, now_provider=lambda: now),
        ]

        observed_401_bodies: set[bytes] = set()
        for mw in middlewares:
            for hdrs_in in (
                [],
                [(b"x-webhook-signature", b"malformed")],
                [(b"x-webhook-signature", b"t=0,v1=" + (b"a" * 64))],
                [(b"x-webhook-signature", stale_sig)],
                [(b"x-webhook-signature", wrong_sig)],
            ):
                st, hdrs, resp_body, _ = await _run_asgi(
                    mw,
                    _http_scope(path="/webhooks/paymos", raw_path=b"/webhooks/paymos", headers=hdrs_in),
                    [{"type": "http.request", "body": body, "more_body": False}],
                )
                prob = _assert_problem_response(st, hdrs, resp_body, 401)
                assert prob["code"] == "invalid_signature"
                observed_401_bodies.add(resp_body)

        # Every auth failure across all 5 secret states returned the EXACT same body!
        assert len(observed_401_bodies) == 1
        # Raising resolver was ONLY called once (for the 1 fresh well-formed wrong_sig, NEVER for missing/malformed/stale!)
        assert resolver_calls == 1

        # 3. Verify dummy HMAC-SHA256 runs when secret is empty & syntax/skew valid, and NOT when stale
        mw_empty = middlewares[1]
        hmac_calls = 0
        st, _, _, _ = await _run_asgi(
            mw_empty,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", stale_sig)],
            ),
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st == 401
        assert hmac_calls == 0

        st, _, _, _ = await _run_asgi(
            mw_empty,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", wrong_sig)],
            ),
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st == 401
        assert hmac_calls == 1  # Constant-work dummy HMAC executed!

        # 4. Body cap & Content-Encoding validated BEFORE checking empty secret -> 413 & 415 even with secret=""!
        st_413, _, _, _ = await _run_asgi(
            mw_empty,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", wrong_sig)],
            ),
            [{"type": "http.request", "body": b"x" * 300, "more_body": False}],
        )
        assert st_413 == 413

        st_415, _, _, _ = await _run_asgi(
            mw_empty,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[
                    (b"content-encoding", b"gzip"),
                    (b"x-webhook-signature", wrong_sig),
                ],
            ),
            [{"type": "http.request", "body": body, "more_body": False}],
        )
        assert st_415 == 415

    asyncio.run(_run())


def test_asgi_replay_store_dedup_eviction_and_rollback_on_5xx_and_exception() -> None:
    async def _run() -> None:
        now_clock = [100.0]
        store = InMemoryReplayStore(max_entries=2, ttl_seconds=60.0, clock=lambda: now_clock[0])
        assert isinstance(store, PaymosReplayStore)

        # Bounded eviction preserves fresh events even if old event is replayed
        assert await store.acquire("evt_old") is True
        now_clock[0] = 110.0
        assert await store.acquire("evt_fresh") is True
        assert await store.acquire("evt_old") is False  # Replay MUST NOT refresh insertion order
        now_clock[0] = 120.0
        assert await store.acquire("evt_newest") is True
        assert await store.seen("evt_old") is False
        assert await store.seen("evt_fresh") is True
        assert await store.seen("evt_newest") is True

        # TTL expiration
        now_clock[0] = 181.0
        assert await store.seen("evt_newest") is False
        assert await store.acquire("evt_newest") is True

        # Middleware rollback on 5xx, unhandled exception, StarletteHTTPException(502),
        # and NO rollback on 200 / 204 / StarletteHTTPException(400)
        secret = "whsec_replay_rollback"
        ts = 1700000000
        mw_store = InMemoryReplayStore(max_entries=100, ttl_seconds=300.0)
        mode = ["500"]
        observed_dups: list[bool] = []

        async def downstream(scope: dict[str, Any], _receive: Any, send: Any) -> None:
            ev: PaymosWebhookEvent = scope["state"]["paymos_webhook_event"]
            observed_dups.append(ev.is_duplicate)
            if mode[0] == "500":
                await send({"type": "http.response.start", "status": 500, "headers": []})
                await send({"type": "http.response.body", "body": b"err", "more_body": False})
            elif mode[0] == "exc":
                raise RuntimeError("transient db error")
            elif mode[0] == "http502":
                raise StarletteHTTPException(status_code=502, detail="upstream down")
            elif mode[0] == "http400":
                raise StarletteHTTPException(status_code=400, detail="bad order")
            else:
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            replay_store=mw_store,
            now_provider=lambda: ts,
        )

        body = _event_body("evt_retry_1", ts)
        sig = build_webhook_signature_header(secret, ts, body).encode("ascii")

        def _req() -> tuple[dict[str, Any], list[dict[str, Any]]]:
            return (
                _http_scope(
                    path="/webhooks/paymos",
                    raw_path=b"/webhooks/paymos",
                    headers=[(b"x-webhook-signature", sig)],
                ),
                [{"type": "http.request", "body": body, "more_body": False}],
            )

        # 1. Downstream 500 -> rolled back
        st, _, _, _ = await _run_asgi(mw, *_req())
        assert st == 500
        assert await mw_store.seen("evt_retry_1") is False

        # 2. Downstream unhandled exception -> rolled back
        mode[0] = "exc"
        with pytest.raises(RuntimeError, match="transient db error"):
            await _run_asgi(mw, *_req())
        assert await mw_store.seen("evt_retry_1") is False

        # 3. Downstream StarletteHTTPException(502) -> rolled back
        mode[0] = "http502"
        with pytest.raises(StarletteHTTPException):
            await _run_asgi(mw, *_req())
        assert await mw_store.seen("evt_retry_1") is False

        # 4. Downstream 200 -> committed!
        mode[0] = "200"
        st, _, _, _ = await _run_asgi(mw, *_req())
        assert st == 200
        assert await mw_store.seen("evt_retry_1") is True
        assert observed_dups == [False, False, False, False]

        # 5. Subsequent delivery -> marked is_duplicate=True; even if duplicate returns 500, lock stays held!
        mode[0] = "500"
        st, _, _, _ = await _run_asgi(mw, *_req())
        assert st == 500
        assert observed_dups[-1] is True
        assert await mw_store.seen("evt_retry_1") is True

        # 6. Downstream StarletteHTTPException(400) keeps event marked (non-5xx)
        body2 = _event_body("evt_400_keep", ts)
        sig2 = build_webhook_signature_header(secret, ts, body2).encode("ascii")
        mode[0] = "http400"
        with pytest.raises(StarletteHTTPException):
            await _run_asgi(
                mw,
                _http_scope(
                    path="/webhooks/paymos",
                    raw_path=b"/webhooks/paymos",
                    headers=[(b"x-webhook-signature", sig2)],
                ),
                [{"type": "http.request", "body": body2, "more_body": False}],
            )
        assert await mw_store.seen("evt_400_keep") is True

        # 7. reject_replays=True returns 409 Conflict RFC 9457
        mw_reject = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            replay_store=mw_store,
            reject_replays=True,
            now_provider=lambda: ts,
        )
        st, hdrs, resp_body, _ = await _run_asgi(mw_reject, *_req())
        prob = _assert_problem_response(st, hdrs, resp_body, 409)
        assert prob["code"] == "duplicate_event"

        # 8. Broken replay store returns 503 RFC 9457 without leaking exception text
        class _BrokenStore:
            async def acquire(self, _event_id: str, ttl_seconds: float | None = None) -> bool:
                raise ConnectionError("redis://secret-host:6379 refused")

            async def release(self, _event_id: str) -> None:
                return

        mw_broken = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            replay_store=_BrokenStore(),
            now_provider=lambda: ts,
        )
        st, hdrs, resp_body, _ = await _run_asgi(mw_broken, *_req())
        prob = _assert_problem_response(st, hdrs, resp_body, 503)
        assert prob["code"] == "replay_store_unavailable"
        assert "secret-host" not in resp_body.decode("utf-8")

    asyncio.run(_run())


def test_webhook_tolerance_and_strict_json_edges() -> None:
    secret = "whsec_tol_secret"
    ts = 1700000000
    body = _event_body("evt_tol", ts)
    sig = build_webhook_signature_header(secret, ts, body)

    # Tolerance 0 and 86400 explicitly allowed; -1 and 86401 rejected
    assert verify_webhook_signature(body, sig, secret, tolerance_seconds=0, now_seconds=ts) is True
    assert verify_webhook_signature(body, sig, secret, tolerance_seconds=0, now_seconds=ts + 1) is False
    assert verify_webhook_signature(body, sig, secret, tolerance_seconds=86400, now_seconds=ts + 86400) is True
    assert verify_webhook_signature_detailed(body, sig, secret, tolerance_seconds=86401, now_seconds=ts).reason == "invalid_tolerance"
    assert verify_webhook_signature_detailed(body, sig, secret, tolerance_seconds=-1, now_seconds=ts).reason == "invalid_tolerance"

    # t=0 rejected
    sig_hex = sign_webhook_payload(secret, ts, body)
    assert verify_webhook_signature_detailed(body, f"t=0,v1={sig_hex}", secret, now_seconds=ts).reason == "malformed_header"

    # Duplicate JSON keys & excessive nesting depth rejected
    dup_json = '{"event_id":"e1","event_id":"e2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(dup_json, build_webhook_signature_header(secret, ts, dup_json), secret, now_seconds=ts)

    deep_json = '{"event_id":"ed","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":' + '{"a":' * 35 + "1" + "}" * 35 + "}"
    with pytest.raises(WebhookPayloadError):
        parse_webhook_event(deep_json, build_webhook_signature_header(secret, ts, deep_json), secret, now_seconds=ts)


def test_asgi_explicit_prefix_environment_parity_before_replay_store() -> None:
    """R10-A5-07: Enforce whsec_live_/whsec_test_ matched secret vs strict boolean data.is_test before replay_store.acquire."""

    async def _run() -> None:
        live_primary = "whsec_live_asgi_primary_1"
        live_previous = "whsec_live_asgi_previous_0"
        test_secret = "whsec_test_asgi_sandbox_1"
        generic_secret = "whsec_generic_asgi_legacy_1"
        now = 1700000000
        downstream_hits: list[str] = []

        async def downstream(scope: dict[str, Any], _receive: Any, send: Any) -> None:
            ev: PaymosWebhookEvent = scope["state"]["paymos_webhook_event"]
            downstream_hits.append(ev.event_id)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        def _body(event_id: str, data: dict[str, Any]) -> bytes:
            return json.dumps(
                {
                    "event_id": event_id,
                    "event_type": "invoice.paid",
                    "version": 1,
                    "occurred_at": now,
                    "data": data,
                },
                separators=(",", ":"),
            ).encode("utf-8")

        live_store = InMemoryReplayStore(max_entries=100, ttl_seconds=300.0)
        mw_live = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=live_primary,
            previous_webhook_secret=live_previous,
            paths=("/webhooks/paymos",),
            replay_store=live_store,
            now_provider=lambda: now,
        )

        # 1. whsec_live_* rejects sandbox is_test=True (primary & rotated previous) with 403 BEFORE replay_store.acquire
        sb_body = _body("evt_asgi_live_1", {"invoice_id": "inv_1", "is_test": True})
        for sec in (live_primary, live_previous):
            sig = build_webhook_signature_header(sec, now, sb_body).encode("ascii")
            st, hdrs, resp_body, _ = await _run_asgi(
                mw_live,
                _http_scope(
                    path="/webhooks/paymos",
                    raw_path=b"/webhooks/paymos",
                    headers=[(b"x-webhook-signature", sig)],
                ),
                [{"type": "http.request", "body": sb_body, "more_body": False}],
            )
            prob = _assert_problem_response(st, hdrs, resp_body, 403)
            assert prob["code"] == "environment_mismatch"
            assert sec not in resp_body.decode("utf-8")
        assert await live_store.seen("evt_asgi_live_1") is False
        assert downstream_hits == []

        # 2. Matching is_test=False with same event_id succeeds and acquires replay slot
        live_body = _body("evt_asgi_live_1", {"invoice_id": "inv_1", "is_test": False})
        sig_prev = build_webhook_signature_header(live_previous, now, live_body).encode("ascii")
        st_ok, _, _, _ = await _run_asgi(
            mw_live,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", sig_prev)],
            ),
            [{"type": "http.request", "body": live_body, "more_body": False}],
        )
        assert st_ok == 200
        assert await live_store.seen("evt_asgi_live_1") is True
        assert downstream_hits == ["evt_asgi_live_1"]

        # 3. whsec_test_* rejects is_test=False and accepts is_test=True
        test_store = InMemoryReplayStore(max_entries=100, ttl_seconds=300.0)
        mw_test = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=test_secret,
            paths=("/webhooks/paymos",),
            replay_store=test_store,
            now_provider=lambda: now,
        )
        prod_body = _body("evt_asgi_test_1", {"invoice_id": "inv_2", "is_test": False})
        st_t403, hdrs_t403, b_t403, _ = await _run_asgi(
            mw_test,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", build_webhook_signature_header(test_secret, now, prod_body).encode("ascii"))],
            ),
            [{"type": "http.request", "body": prod_body, "more_body": False}],
        )
        assert _assert_problem_response(st_t403, hdrs_t403, b_t403, 403)["code"] == "environment_mismatch"
        assert await test_store.seen("evt_asgi_test_1") is False

        test_ok_body = _body("evt_asgi_test_1", {"invoice_id": "inv_2", "is_test": True})
        st_tok, _, _, _ = await _run_asgi(
            mw_test,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", build_webhook_signature_header(test_secret, now, test_ok_body).encode("ascii"))],
            ),
            [{"type": "http.request", "body": test_ok_body, "more_body": False}],
        )
        assert st_tok == 200
        assert await test_store.seen("evt_asgi_test_1") is True

        # 4. Mixed rotation (generic primary + whsec_live_ previous): generic stays backwards compatible
        mixed_store = InMemoryReplayStore(max_entries=100, ttl_seconds=300.0)
        mw_mixed = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=generic_secret,
            previous_webhook_secret=live_previous,
            paths=("/webhooks/paymos",),
            replay_store=mixed_store,
            now_provider=lambda: now,
        )
        no_flag = _body("evt_asgi_mixed_1", {"invoice_id": "inv_3"})
        st_m403, hdrs_m403, b_m403, _ = await _run_asgi(
            mw_mixed,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", build_webhook_signature_header(live_previous, now, no_flag).encode("ascii"))],
            ),
            [{"type": "http.request", "body": no_flag, "more_body": False}],
        )
        assert _assert_problem_response(st_m403, hdrs_m403, b_m403, 403)["code"] == "environment_mismatch"
        assert await mixed_store.seen("evt_asgi_mixed_1") is False

        st_mok, _, _, _ = await _run_asgi(
            mw_mixed,
            _http_scope(
                path="/webhooks/paymos",
                raw_path=b"/webhooks/paymos",
                headers=[(b"x-webhook-signature", build_webhook_signature_header(generic_secret, now, no_flag).encode("ascii"))],
            ),
            [{"type": "http.request", "body": no_flag, "more_body": False}],
        )
        assert st_mok == 200
        assert await mixed_store.seen("evt_asgi_mixed_1") is True

    asyncio.run(_run())
