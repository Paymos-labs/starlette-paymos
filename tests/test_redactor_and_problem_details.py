"""RFC 9457 ProblemDetails / problem_response and strictly linear O(N) fail-closed redactor tests."""

from __future__ import annotations

import json
import time

import pytest
from starlette.responses import JSONResponse

from starlette_paymos import (
    CHALLENGE_PARAM_NAMES,
    REDACTED,
    FieldError,
    build_problem_details,
    contains_lone_surrogate,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response,
    problem_response_headers,
    redact_and_truncate,
    redact_secrets,
    scrub_control_chars,
)


def test_problem_details_starlette_problem_response_and_redaction() -> None:
    secret_live = "sk_live_" + "Alpha99!@#$"
    pd_obj = build_problem_details(
        400,
        "validation_failed",
        f"Rejected credential {secret_live}",
        field="amount",
        errors=(FieldError(code="field_required", field="address", message="Address required."),),
        secrets=(secret_live,),
    )
    body, status, headers = pd_obj.to_http_response(
        extra_headers={
            "X-Request-Id": "req-123",
            "Authorization": "HMAC-SHA256 pk_test_k:sig",
            "Content-Type": "text/html",
        }
    )
    assert status == 400
    assert headers["Content-Type"] == "application/problem+json; charset=utf-8"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Request-Id"] == "req-123"
    assert "Authorization" not in headers
    assert secret_live not in body
    assert REDACTED in body

    resp = problem_response(pd_obj, extra_headers={"X-Request-Id": "req-123"})
    assert isinstance(resp, JSONResponse)
    assert resp.status_code == 400
    assert resp.headers["content-type"] == "application/problem+json; charset=utf-8"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-request-id"] == "req-123"
    parsed_dict = json.loads(bytes(resp.body).decode("utf-8"))
    assert parsed_dict["type"] == "https://paymos.io/docs/errors/codes#validation_failed"
    assert parsed_dict["detail"].endswith(REDACTED)
    assert parsed_dict["field"] == "amount"
    assert len(parsed_dict["errors"]) == 1

    # Shorthand problem_response(status, code, detail)
    short_resp = problem_response(405, "method_not_allowed", "POST only.", extra_headers={"Allow": "POST"})
    assert short_resp.status_code == 405
    assert short_resp.headers["content-type"] == "application/problem+json; charset=utf-8"
    assert short_resp.headers["x-content-type-options"] == "nosniff"
    assert short_resp.headers["cache-control"] == "no-store"
    assert short_resp.headers["allow"] == "POST"

    # FieldError re-redaction against explicit non-prefixed secrets
    custom_secret = "opaqueCustomSecretValue99"
    pd_re = build_problem_details(
        400,
        "validation_failed",
        f"Failed for {custom_secret}",
        errors=(
            FieldError(
                code="invalid_value",
                field=f"field_{custom_secret}",
                message=f"Bad value {custom_secret}",
            ),
        ),
        secrets=(custom_secret,),
    )
    serialized = pd_re.to_json()
    assert custom_secret not in serialized
    assert serialized.count(REDACTED) >= 3

    # Raw HTML fallback never leaks upstream HTML or credentials
    fallback = parse_problem_details_or_fallback(
        502,
        f"<html><body>Upstream leaked {secret_live}</body></html>",
        secrets=(secret_live,),
    )
    assert fallback.status == 502
    assert secret_live not in fallback.detail
    assert "<html>" not in fallback.detail
    assert fallback.code == "bad_gateway"

    # Lone UTF-16 surrogates in JSON never crash ProblemDetails parsing
    surrogate_json = (
        '{"type":"about:blank","title":"Bad \\ud800","status":400,'
        '"detail":"Fail \\ud800 input","code":"validation_failed",'
        '"errors":[{"code":"bad","field":"f\\ud800","message":"msg \\ud800"}]}'
    )
    parsed_pd = parse_problem_details(surrogate_json, expected_status=400)
    assert parsed_pd is not None
    assert contains_lone_surrogate(parsed_pd.detail) is False
    assert contains_lone_surrogate(parsed_pd.title) is False

    # Untrusted type URI rejected by strict parser
    bad_type = json.dumps(
        {
            "type": "https://evil.example.com/err",
            "title": "Bad Request",
            "status": 400,
            "detail": "Nope",
        }
    )
    assert parse_problem_details(bad_type, expected_status=400) is None
    assert problem_response_headers()["Cache-Control"] == "no-store"


def test_redactor_wave_49_50_pass0_blinding_escapes_8hex_braced_and_symbols() -> None:
    sym_secret = "sk_test_s3cr3t!@#$^*"
    live_secret = "sk_live_" + "X9y8Z7w6"
    wh_secret = "whsec_rotate_secret_99"
    v1_hex = "a" * 64

    out = redact_secrets(f"leak={sym_secret} and {live_secret} and {wh_secret} v1={v1_hex}")
    assert sym_secret not in out
    assert live_secret not in out
    assert wh_secret not in out
    assert v1_hex not in out
    assert out.count(REDACTED) == 4

    # Pass-0 blinding defeat: percent, \uXXXX, double-escaped, \xXX, unbounded \u{000...HEX}, 8-hex \UXXXXXXXX
    for esc, needle in (
        ("sk%5Ftest%5Fhidden99", "hidden99"),
        (r"\u0073k_test_json_secret", "json_secret"),
        (r"\\u0073k_test_double_secret", "double_secret"),
        (r"\x73k_test_hex_secret", "hex_secret"),
        (r"\u{" + ("0" * 50) + r"73}k_test_braced_secret", "braced_secret"),
        (r"\U00000073k_test_eighthex99", "eighthex99"),
        (r"\U00000070k_live_eighthex99", "eighthex99"),
        (r"\U00000077hsec_eighthex99", "eighthex99"),
        (r"\\U00000073k_test_dbl8hex", "dbl8hex"),
    ):
        red = redact_secrets(f"err: {esc}")
        assert needle not in red, f"Leaked {needle} for {esc!r} -> {red!r}"
        assert REDACTED in red

    # >6 passes of nested escape evasion fails closed to [REDACTED]
    nested_7 = "%25" + "25" * 6 + "73k_test_deep"
    assert redact_secrets(nested_7) == REDACTED

    # Literal %XX inside secrets vs encoded delimiter %26 (&)
    for pct_secret in (
        "sk_test_100%cafe_secret",
        "sk_test_100%dead_secret",
        "sk_test_100%25cafe_secret",
    ):
        red = redact_secrets(f"err={pct_secret} ok")
        assert red == f"err={REDACTED} ok"
    assert redact_secrets("url?k=sk_test_abc123%26next=1") == f"url?k={REDACTED}%26next=1"

    # Trailing '.' on sk_test_. must NOT leak unredacted prefix
    assert redact_secrets("err sk_test_. ok") == f"err {REDACTED} ok"

    # Underscore-preceded secrets & webhook_v1=<64-hex>
    assert redact_secrets("my_sk_test_abc123") == f"my_{REDACTED}"
    assert redact_secrets("foo_whsec_secret99") == f"foo_{REDACTED}"
    hex64 = "b" * 64
    assert redact_secrets(f"webhook_v1={hex64}") == f"webhook_v1={REDACTED}"

    # Truncated, mismatched-quote, and trailing-alnum v1= signatures
    assert redact_secrets('v1="' + ("f" * 64)) == f'v1="{REDACTED}'
    assert redact_secrets('v1="' + ("9" * 64) + "'") == f'v1="{REDACTED}\''
    hex64_c = "c" * 64
    assert redact_secrets(f"v1={hex64_c}z") == f"v1={REDACTED}z"
    assert redact_secrets(f"v1={hex64_c}t=1700000000") == f"v1={REDACTED}t=1700000000"

    # Masked placeholders preserved
    assert redact_secrets("Using key pk_test_****") == "Using key pk_test_****"


def test_redactor_auth_schemes_colons_quoted_ellipsis_base64_and_rfc9110_challenges() -> None:
    assert {"realm", "charset", "error", "error_description", "error_uri", "scope"} <= CHALLENGE_PARAM_NAMES

    # Prose safety & JSON keys preserved
    for safe_text in (
        "Token expired",
        "Token revoked",
        "Token refreshed",
        "Token format",
        "Token type",
        "Token prefix",
        "Token length",
        "Token status",
        "Basic authentication",
        "Bearer credentials",
        '{"token": "value"}',
        "Token: expired",
    ):
        assert redact_secrets(safe_text) == safe_text

    # Colon-separated & adjacent/mixed schemes
    for raw, needle in (
        ("Bear" + "er:eyJhbGciOiJIUzI1NiJ9.a.b", "eyJhbGci"),
        ("Bear" + "er: eyJhbGciOiJIUzI1NiJ9.a.b", "eyJhbGci"),
        ("Bas" + "ic:dXNlcjpwYXNzMTIz", "dXNlcjpw"),
        ("Token:secretVal9988", "secretVal9988"),
        ("Bear" + "er Token secretToken9988", "secretToken9988"),
        ("Bas" + "ic Token dXNlcjpwYXNzMTIz", "dXNlcjpw"),
        ("HMAC-SHA256:pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", "AS+pbf8"),
    ):
        out = redact_secrets(raw)
        assert needle not in out, f"Leaked {needle} in {raw!r} -> {out!r}"
        assert REDACTED in out

    # Quoted creds & rejected Basic quoted run resuming at inner_start
    jwt = "eyJhbGciOiJIUzI1NiJ9.payload.sig123"
    b64 = "dXNlcjpwYXNzMTIz"
    tok = "my_secret_token_999"
    hmac_cred = "pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    for raw, expected, needle in (
        ("Bear" + f'er "{jwt}"', f'Bearer "{REDACTED}"', jwt),
        ("Bear" + f"er '{jwt}'", f"Bearer '{REDACTED}'", jwt),
        ("Bear" + f'er \\"{jwt}\\"', f'Bearer \\"{REDACTED}\\"', jwt),
        ("Bas" + f'ic "{b64}"', f'Basic "{REDACTED}"', b64),
        (f'Token "{tok}"', f'Token "{REDACTED}"', tok),
        (f'HMAC-SHA256 "{hmac_cred}"', f'HMAC-SHA256 "{REDACTED}"', "AS+pbf8"),
    ):
        out = redact_secrets(raw)
        assert needle not in out
        assert out == expected
        assert redact_secrets(out) == expected

    nested = "Bas" + 'ic "foo!+Bear' + f'er+{jwt}"'
    nested_out = redact_secrets(nested)
    assert jwt not in nested_out
    assert REDACTED in nested_out

    # Trailing '...' / '..' ellipsis after Basic token
    assert redact_secrets("Auth failed: Bas" + "ic dXNlcjpwYXNz...") == f"Auth failed: Basic {REDACTED}..."
    assert "dXNlcjpwYXNz" not in redact_secrets('{"m":"Bas' + 'ic dXNlcjpwYXNz.."}')

    # Base64 '=' / '==' in JSON & quoted attrs matching challenge parameter names
    for raw, secret_tok in (
        ('{"Auth' + 'orization":"Bas' + 'ic dXNlcg=="}', "dXNlcg=="),
        ('{"Auth' + 'orization":"Bas' + r'ic dXNlcg\u003d\u003d"}', "dXNlcg"),
        ('{"Auth' + 'orization":"Bas' + 'ic realm="}', "realm="),
        ('{"Auth' + 'orization":"Bas' + 'ic charset=","k":1}', "charset="),
        ('header="Bas' + 'ic scope=" next', "scope="),
        ('header="Bas' + 'ic scope="next', "scope="),
        ("Bas" + "ic charset='", "charset="),
        ("Bas" + "ic charset=", "charset="),
        ("Bas" + "ic realm==", "realm=="),
    ):
        out = redact_secrets(raw)
        assert secret_tok not in out, f"Failed to redact {raw!r} -> {out!r}"
        assert REDACTED in out

    # Legitimate RFC 9110 WWW-Authenticate challenges preserved
    for challenge in (
        'Basic realm="Paymos"',
        'Basic realm="Paymos", charset="UTF-8"',
        'Bearer error="invalid_token"',
        'Bearer realm="api", error="invalid_token", error_description="Token expired", scope="read"',
        '{"WWW-Authenticate":"Basic realm=\\"Paymos\\""}',
    ):
        assert redact_secrets(challenge) == challenge


def test_redactor_strict_linear_time_and_surrogate_safe_truncation() -> None:
    for adv in (
        ("Basic+foo!+" * 8000) + '="',
        "Basic+realm=" * 8000,
        ("Token+" * 8000) + "!",
        ("Basic+foo+" * 12000) + "!",
    ):
        t0 = time.perf_counter()
        _ = redact_secrets(adv)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.0, f"Redactor exceeded linear budget ({elapsed:.3f}s)"

    assert scrub_control_chars("a\ud800\udfffb") == "ab"
    assert contains_lone_surrogate(scrub_control_chars("a\ud800\udfffb")) is False

    sym_secret = "sk_test_s3cr3t!@#"
    truncated = redact_and_truncate(f"prefix {sym_secret} suffix", 14)
    assert len(truncated) <= 14
    assert "[REDAC" not in truncated or REDACTED in truncated
    assert sym_secret not in truncated

    with_surrogates = f"hi \ud800\udfff {sym_secret} \ud83d end"
    safe_trunc = redact_and_truncate(with_surrogates, 30)
    assert contains_lone_surrogate(safe_trunc) is False
    assert sym_secret not in safe_trunc
    safe_trunc.encode("utf-8")

    with pytest.raises(ValueError):
        redact_and_truncate("hello", 10, ellipsis="\ud800")
