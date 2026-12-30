"""Round-2 security regression tests covering R2-H1, R2-H2, R2-H3, R2-M1, and OSC-embedded secrets."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import StreamingResponse
from starlette.routing import Route

from starlette_paymos import (
    REDACTED,
    PaymosWebhookMiddleware,
    build_problem_details,
    build_webhook_signature_header,
    get_paymos_event,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
)


def _event_body(event_id: str = "evt_r2_1", ts: int = 1700000000) -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": ts,
            "data": {"invoice_id": "inv_r2_1", "status": "paid", "is_test": True},
        },
        separators=(",", ":"),
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# [HIGH] R2-H1: StreamingResponse concurrent disconnect listener (no busy loop)
# ---------------------------------------------------------------------------


def test_r2_h1_streaming_response_disconnect_listener_suspends_and_receives_disconnect() -> None:
    async def _run() -> None:
        secret = "whsec_r2_h1_stream"
        now = 1700000000
        body = _event_body("evt_r2_h1", now)
        valid_sig = build_webhook_signature_header(secret, now, body).encode("ascii")

        disconnect_gate = asyncio.Event()
        upstream_receive_calls = 0
        listener_iterations = 0
        observed_disconnect = False

        async def streaming_handler(request: Request) -> StreamingResponse:
            ev = get_paymos_event(request)
            raw = await request.body()
            assert raw == ev.raw_body

            async def _gen():
                yield b"chunk1:"
                await asyncio.sleep(0.05)
                yield ev.event_id.encode("ascii")

            return StreamingResponse(_gen(), media_type="text/plain")

        app = Starlette(
            routes=[Route("/webhooks/paymos", streaming_handler, methods=["POST"])],
            middleware=[
                Middleware(
                    PaymosWebhookMiddleware,
                    webhook_secret=secret,
                    paths=("/webhooks/paymos",),
                    now_provider=lambda: now,
                )
            ],
        )

        # Part A: Real Starlette StreamingResponse (which runs listen_for_disconnect concurrently)
        # MUST NOT spin in a busy loop and must complete cleanly with real chunks.
        async def uvicorn_receive_a() -> dict[str, Any]:
            nonlocal upstream_receive_calls
            upstream_receive_calls += 1
            if upstream_receive_calls == 1:
                return {"type": "http.request", "body": body, "more_body": False}
            await disconnect_gate.wait()
            return {"type": "http.disconnect"}

        sent_a: list[dict[str, Any]] = []

        async def send_a(msg: dict[str, Any]) -> None:
            sent_a.append(msg)

        await asyncio.wait_for(
            app(
                {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "scheme": "https",
                    "method": "POST",
                    "root_path": "",
                    "path": "/webhooks/paymos",
                    "raw_path": b"/webhooks/paymos",
                    "query_string": b"",
                    "headers": [(b"x-webhook-signature", valid_sig)],
                },
                uvicorn_receive_a,
                send_a,
            ),
            timeout=2.0,
        )
        assert sent_a[0]["status"] == 200
        out_bytes = b"".join(m.get("body", b"") for m in sent_a if m.get("type") == "http.response.body")
        assert out_bytes == b"chunk1:evt_r2_h1"
        # Upstream receive was called once for body read and at most once for disconnect listener!
        assert upstream_receive_calls <= 2

        # Part B: Direct raw ASGI StreamingResponse-style concurrent listener receives real http.disconnect
        disconnect_gate_b = asyncio.Event()
        upstream_calls_b = 0

        async def downstream_with_listener(_scope: dict[str, Any], receive: Any, send: Any) -> None:
            # Call 1: read replayed body
            m1 = await receive()
            assert m1 == {"type": "http.request", "body": body, "more_body": False}

            # Concurrent disconnect listener (exact Starlette StreamingResponse.listen_for_disconnect loop)
            async def listen_for_disconnect() -> None:
                nonlocal listener_iterations, observed_disconnect
                while True:
                    listener_iterations += 1
                    msg = await receive()
                    if msg["type"] == "http.disconnect":
                        observed_disconnect = True
                        return

            task = asyncio.create_task(listen_for_disconnect())
            await asyncio.sleep(0.03)
            # Listener must have suspended cleanly on call 3 (NOT spun hundreds/thousands of times!)
            assert listener_iterations <= 2, f"Busy-loop detected: {listener_iterations} iterations"
            assert not task.done()
            # Trigger real client disconnect -> listener observes http.disconnect and exits cleanly!
            disconnect_gate_b.set()
            await asyncio.wait_for(task, timeout=1.0)
            assert observed_disconnect is True

            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream_with_listener,
            webhook_secret=secret,
            paths=("/webhooks/paymos",),
            now_provider=lambda: now,
        )

        async def uvicorn_receive_b() -> dict[str, Any]:
            nonlocal upstream_calls_b
            upstream_calls_b += 1
            if upstream_calls_b == 1:
                return {"type": "http.request", "body": body, "more_body": False}
            await disconnect_gate_b.wait()
            return {"type": "http.disconnect"}

        sent_b: list[dict[str, Any]] = []

        async def send_b(msg: dict[str, Any]) -> None:
            sent_b.append(msg)

        await asyncio.wait_for(
            mw(
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/webhooks/paymos",
                    "raw_path": b"/webhooks/paymos",
                    "headers": [(b"x-webhook-signature", valid_sig)],
                },
                uvicorn_receive_b,
                send_b,
            ),
            timeout=2.0,
        )
        assert sent_b[0]["status"] == 200
        assert observed_disconnect is True
        assert listener_iterations == 2
        assert upstream_calls_b == 2

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# [HIGH] R2-H2: Combined prefix-gluing + mid-token ANSI/NUL splice
# ---------------------------------------------------------------------------


def test_r2_h2_combined_prefix_gluing_and_mid_token_ansi_nul_splice() -> None:
    pocs: list[tuple[str, tuple[str, ...]]] = [
        ("error\x1b[31msk_\x1b[0mtest_SECRET999", ("SECRET999",)),
        ("error\x1b[31msk_test_PART1\x1b[0mPART2", ("PART1", "PART2")),
        ("error\x1b[31mwhsec_\x1b[0mSECRET999", ("SECRET999",)),
        ("error\x00sk_\x00test_SECRET999", ("SECRET999",)),
        ("foo\x1b[31mBas" + "ic dX\x1b[0mNlcjpwYXNzMTIz", ("NlcjpwYXNzMTIz",)),
        ("foo\x1b[31mv1=" + ("a" * 8) + "\x1b[0m" + ("b" * 56), ("a" * 8, "b" * 56)),
        ("foo\x1b[31mBear" + "er eyJ\x1b[0mhbGciOiJIUzI1NiJ9.a.b", ("hbGciOiJIUzI1NiJ9",)),
    ]
    for raw, needles in pocs:
        pd_detail = build_problem_details(400, "validation", raw).detail
        out_r = redact_secrets(raw)
        out_s = sanitize_for_display(raw)
        out_t = redact_and_truncate(raw, 100)
        for label, out in (
            ("ProblemDetails.detail", pd_detail),
            ("redact_secrets", out_r),
            ("sanitize_for_display", out_s),
            ("redact_and_truncate", out_t),
        ):
            assert REDACTED in out, f"{label} missing REDACTED for {raw!r} -> {out!r}"
            for needle in needles:
                assert needle not in out, f"{label} leaked {needle!r} for {raw!r} -> {out!r}"

    # Zero false positives on normal English resource identifiers
    for safe_id in ("task_live_1", "orders_live_1", "inv_orders_live_1", "work_test_42"):
        assert redact_secrets(safe_id) == safe_id
        assert sanitize_for_display(safe_id) == safe_id


# ---------------------------------------------------------------------------
# [HIGH] R2-H3 & Extra Check: O(N) OSC DoS defense + secrets INSIDE terminated OSC
# ---------------------------------------------------------------------------


def test_r2_h3_osc_dos_strict_linear_time_and_secrets_inside_terminated_osc() -> None:
    for label, adv in (
        ("unterm_25k", "\x1b]" * 25_000),
        ("unterm_25k_bel", ("\x1b]" * 25_000) + "\x07"),
        ("unterm_10char_5k", ("\x1b]" + ("a" * 10)) * 5_000),
        ("unterm_10char_5k_bel", (("\x1b]" + ("a" * 10)) * 5_000) + "\x07"),
    ):
        t0 = time.perf_counter()
        _ = redact_secrets(adv)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.5, f"OSC redaction exceeded 0.5s budget for {label}: {elapsed:.3f}s"

    # Terminated OSC wrapping control-spliced secrets MUST be redacted (both BEL and ST terminators)
    osc_inside_pocs = (
        ("err \x1b]0;sk\x00_test_IN_TERM_OSC\x07 end", "IN_TERM_OSC"),
        ("err \x1b]0;sk\x00_test_IN_ST_OSC\x1b\\ end", "IN_ST_OSC"),
        ("err \x1b]0;whsec\x00_IN_TERM_OSC\x07 end", "IN_TERM_OSC"),
        ("err \x1b]0;v1=" + ("a" * 16) + "\x00" + ("b" * 48) + "\x07 end", "b" * 48),
        ("err \x1b]0;Bas" + "ic dX\x00NlcjpwYXNzMTIz\x07 end", "NlcjpwYXNzMTIz"),
        ("err \x1b]0;Bear" + "er eyJ\x00hbGciOiJIUzI1NiJ9.a.b\x07 end", "hbGciOiJIUzI1NiJ9"),
    )
    for raw, needle in osc_inside_pocs:
        out_r = redact_secrets(raw)
        out_s = sanitize_for_display(raw)
        assert REDACTED in out_r and needle not in out_r, f"Leaked {needle!r} in redact: {out_r!r}"
        assert needle not in out_s, f"Leaked {needle!r} in sanitize: {out_s!r}"


# ---------------------------------------------------------------------------
# [MEDIUM] R2-M1: \r/\r\n extra_secrets, C1 CSI \x9b, possessive/unclosed single quote
# ---------------------------------------------------------------------------


def test_r2_m1_crlf_extra_secrets_c1_csi_and_possessive_single_quote() -> None:
    # 1. \r and \r\n extra_secrets redacted directly in both redact_secrets and sanitize_for_display
    for raw, sec in (
        ("my\x00\rsecret", "my\rsecret"),
        ("my\x00\r\nsecret", "my\r\nsecret"),
    ):
        assert redact_secrets(raw, (sec,)) == REDACTED
        assert sanitize_for_display(raw, (sec,)) == REDACTED

    # 2. 8-bit C1 CSI (\x9b), C1 OSC (\x9d with BEL/ST/C1-ST), and DCS/SOS/PM/APC (\x1bP/\x1bX)
    for raw, needle in (
        ("sk_\x9b0mtest_SECRET999", "SECRET999"),
        ("error\x9b31msk_\x9b0mtest_SECRET999", "SECRET999"),
        ("whsec_\x9b38;5;196mC1_SECRET99", "C1_SECRET99"),
        ("sk_\x9d0;title\x07test_C1_OSC_BEL", "C1_OSC_BEL"),
        ("sk_\x9d0;title\x1b\\test_C1_OSC_ST7", "C1_OSC_ST7"),
        ("sk_\x9d0;title\x9ctest_C1_OSC_ST8", "C1_OSC_ST8"),
        ("err \x9d0;sk\x00_test_IN_C1_OSC\x07 end", "IN_C1_OSC"),
        ("err \x9d0;sk\x00_test_IN_C1_ST7\x1b\\ end", "IN_C1_ST7"),
        ("err \x9d0;sk\x00_test_IN_C1_ST8\x9c end", "IN_C1_ST8"),
        ("sk_\x1bPpayload\x1b\\test_DCS_SPLICE", "DCS_SPLICE"),
        ("sk_\x1bXpayload\x1b\\test_SOS_SPLICE", "SOS_SPLICE"),
        ("err \x1bPsk\x00_test_IN_DCS\x1b\\ end", "IN_DCS"),
        ("err \x1bXsk\x00_test_IN_SOS\x9c end", "IN_SOS"),
        ("err \x9d0;unterminated sk_test_AFTER_C1_OSC", "AFTER_C1_OSC"),
        ("err \x1bPunterminated sk_test_AFTER_DCS", "AFTER_DCS"),
        ("err \x1bPsk_test_DIRECT_UNTERM_DCS", "DIRECT_UNTERM_DCS"),
        ("err \x1bXsk_test_DIRECT_UNTERM_SOS", "DIRECT_UNTERM_SOS"),
    ):
        out_r = redact_secrets(raw)
        out_s = sanitize_for_display(raw)
        assert REDACTED in out_r and needle not in out_r, f"Leaked {needle!r} in redact: {out_r!r}"
        assert needle not in out_s, f"Leaked {needle!r} in sanitize: {out_s!r}"

    # Repeated unterminated C1 OSC / DCS / SOS also remain strictly O(N)
    for adv in ("\x9d" * 25_000, "\x1bP" * 25_000, "\x1bX" * 25_000):
        t0 = time.perf_counter()
        _ = redact_secrets(adv)
        assert (time.perf_counter() - t0) < 0.5

    # 3. Possessive & unclosed single quotes before Basic realm=" redact cleanly while preserving RFC 9110
    for raw in (
        'users\' header="Authorization: Bas' + 'ic realm="status="401"',
        'error: \'unterminated header="Authorization: Bas' + 'ic realm="status="401"',
    ):
        out = redact_secrets(raw)
        assert "realm=" not in out, f"Leaked realm= in {raw!r} -> {out!r}"
        assert REDACTED in out

    assert redact_secrets('WWW-Authenticate: Basic realm="Paymos"') == 'WWW-Authenticate: Basic realm="Paymos"'
    assert redact_secrets('users\' Basic realm="Paymos"') == 'users\' Basic realm="Paymos"'


# ---------------------------------------------------------------------------
# [HIGH] R3-H1 & [MEDIUM] R3-M1: CSI/C1-CSI inside terminated control strings,
# double-JSON escaped challenges, and asymmetric open_squote under open_dquote
# ---------------------------------------------------------------------------


def test_r3_h1_csi_and_c1_csi_inside_terminated_osc_dcs_sos() -> None:
    pocs = (
        ("err \x1b]0;sk_\x1b[0mtest_CSI_OSC\x07 end", "CSI_OSC"),
        ("err \x1b]0;sk_test_PART1\x1b[0mPART2_OSC\x07 end", "PART2_OSC"),
        ("err \x1b]0;sk_\x9b0mtest_C1CSI_OSC\x07 end", "C1CSI_OSC"),
        ("err \x1bPsk_\x1b[0mtest_CSI_DCS\x1b\\ end", "CSI_DCS"),
        ("err \x1bPsk_test_PART1\x1b[0mPART2_DCS\x1b\\ end", "PART2_DCS"),
        ("err \x1bXsk_\x1b[0mtest_CSI_SOS\x1b\\ end", "CSI_SOS"),
        ("err \x9d0;sk_\x1b[0mtest_C1OSC_CSI\x9c end", "C1OSC_CSI"),
        ("err \x90sk_\x1b[0mtest_C1DCS_CSI\x9c end", "C1DCS_CSI"),
        ("err \x1b]0;Bas" + "ic dX\x1b[0mNlcjpwYXNzMTIz\x07 end", "NlcjpwYXNzMTIz"),
        ("err \x1bPv1=" + ("a" * 8) + "\x1b[0m" + ("b" * 56) + "\x1b\\ end", "b" * 56),
        ("err \x1b]0;sk_\x1b(Btest_NF_OSC\x07 end", "NF_OSC"),
    )
    for raw, needle in pocs:
        out_r = redact_secrets(raw)
        out_s = sanitize_for_display(raw)
        assert REDACTED in out_r and needle not in out_r, f"R3-H1 redact leaked {needle!r}: {out_r!r}"
        assert needle not in out_s, f"R3-H1 sanitize leaked {needle!r}: {out_s!r}"


def test_r3_m1_double_json_challenges_and_asymmetric_single_quote() -> None:
    # Double-JSON escaped RFC 9110 challenges MUST be preserved
    dbl_json_literal = r'{"h":"Basic realm=\\\"Paymos\\\""}'
    dbl_json_nested = json.dumps({"nested": json.dumps({"h": 'Basic realm="Paymos"'})})
    for safe in (
        dbl_json_literal,
        dbl_json_nested,
        'WWW-Authenticate: Basic realm="Paymos"',
        "users' Basic realm=\"Paymos\"",
    ):
        assert redact_secrets(safe) == safe

    # Unclosed triple-escaped attacks and asymmetric open_squote under open_dquote MUST redact
    for bad in (
        r'{"msg":"Authorization: Bas' + r'ic realm=\\\"","status":"401"}',
        json.dumps({"nested": json.dumps({"msg": "Authorization: Bas" + "ic realm=", "status": "401"})}),
        'error: "unterminated header=\'Authorization: Bas' + "ic realm='status='401'",
    ):
        out = redact_secrets(bad)
        assert "realm=" not in out, f"R3-M1 leaked realm= in {bad!r} -> {out!r}"
        assert REDACTED in out


def test_r10_a5_07_non_boolean_missing_and_ambiguous_is_test_rejected_before_replay() -> None:
    """R10-A5-07: Strict type(raw_is_test) is bool enforced in Starlette ASGI middleware before replay store."""
    from starlette_paymos.webhook import (
        WebhookEnvironmentMismatchError,
        classify_webhook_secret_environment,
        validate_webhook_secret_environment_parity,
        verify_webhook_signature_with_matched_secrets,
    )

    assert classify_webhook_secret_environment("whsec_live_1") is False
    assert classify_webhook_secret_environment("whsec_test_1") is True
    assert classify_webhook_secret_environment("whsec_plain_1") is None

    for bad_data in (
        {},
        {"is_test": None},
        {"is_test": 1},
        {"is_test": 0},
        {"is_test": "true"},
        {"is_test": "false"},
        {"is_test": []},
    ):
        try:
            validate_webhook_secret_environment_parity(bad_data, "whsec_live_r10")
            raise AssertionError(f"Expected mismatch for {bad_data!r}")
        except WebhookEnvironmentMismatchError:
            pass
        try:
            validate_webhook_secret_environment_parity(bad_data, "whsec_test_r10")
            raise AssertionError(f"Expected mismatch for {bad_data!r}")
        except WebhookEnvironmentMismatchError:
            pass

    async def _run() -> None:
        live_secret = "whsec_live_r10_st_1"
        test_secret = "whsec_test_r10_st_2"
        now = 1700000000
        acquire_calls = 0
        downstream_calls = 0

        class _SpyReplayStore:
            async def acquire(self, _event_id: str, ttl_seconds: float | None = None) -> bool:
                nonlocal acquire_calls
                acquire_calls += 1
                return True

            async def release(self, _event_id: str) -> None:
                return

        async def downstream(_scope: dict[str, Any], _receive: Any, send: Any) -> None:
            nonlocal downstream_calls
            downstream_calls += 1
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = PaymosWebhookMiddleware(
            downstream,
            webhook_secret=live_secret,
            previous_webhook_secret=test_secret,
            paths=("/webhooks/paymos",),
            replay_store=_SpyReplayStore(),
            now_provider=lambda: now,
        )

        async def _call(body: bytes, sig: str) -> tuple[int, dict[str, str], bytes]:
            sent: list[dict[str, Any]] = []
            delivered = False

            async def receive() -> dict[str, Any]:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}

            async def send(msg: dict[str, Any]) -> None:
                sent.append(msg)

            await mw(
                {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "method": "POST",
                    "scheme": "https",
                    "path": "/webhooks/paymos",
                    "raw_path": b"/webhooks/paymos",
                    "query_string": b"",
                    "headers": [(b"x-webhook-signature", sig.encode("ascii"))],
                },
                receive,
                send,
            )
            start = next(m for m in sent if m.get("type") == "http.response.start")
            hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in start.get("headers", [])}
            raw_out = b"".join(m.get("body", b"") for m in sent if m.get("type") == "http.response.body")
            return start["status"], hdrs, raw_out

        bad_payload_datas: list[dict[str, Any]] = [
            {"invoice_id": "inv_missing"},
            {"invoice_id": "inv_none", "is_test": None},
            {"invoice_id": "inv_1", "is_test": 1},
            {"invoice_id": "inv_0", "is_test": 0},
            {"invoice_id": "inv_str_t", "is_test": "true"},
            {"invoice_id": "inv_str_f", "is_test": "false"},
        ]
        for idx, data in enumerate(bad_payload_datas):
            body = json.dumps(
                {
                    "event_id": f"evt_st_r10_{idx}",
                    "event_type": "invoice.paid",
                    "version": 1,
                    "occurred_at": now,
                    "data": data,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            for sec in (live_secret, test_secret):
                sig = build_webhook_signature_header(sec, now, body)
                st, hdrs, raw_out = await _call(body, sig)
                assert st == 403
                assert hdrs["content-type"] == "application/problem+json; charset=utf-8"
                assert hdrs["x-content-type-options"] == "nosniff"
                assert hdrs["cache-control"] == "no-store"
                assert sec not in raw_out.decode("utf-8")
                prob = json.loads(raw_out.decode("utf-8"))
                assert prob["code"] == "environment_mismatch"
                assert prob["status"] == 403

        # Dual-v1 matching BOTH whsec_live_* and whsec_test_* fails closed 403
        dual_body = json.dumps(
            {
                "event_id": "evt_st_dual_ambig",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": now,
                "data": {"invoice_id": "inv_dual", "is_test": False},
            },
            separators=(",", ":"),
        ).encode("utf-8")
        dual_sig = build_webhook_signature_header(live_secret, now, dual_body, secondary_secret=test_secret)
        res_dual, matched_dual = verify_webhook_signature_with_matched_secrets(
            dual_body,
            dual_sig,
            live_secret,
            previous_webhook_secret=test_secret,
            now_seconds=now,
        )
        assert res_dual.valid is True
        assert set(matched_dual) == {live_secret, test_secret}
        st_dual, _, out_dual = await _call(dual_body, dual_sig)
        assert st_dual == 403
        assert json.loads(out_dual.decode("utf-8"))["code"] == "environment_mismatch"

        assert acquire_calls == 0
        assert downstream_calls == 0

    asyncio.run(_run())

