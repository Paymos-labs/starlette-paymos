"""Canonical Catalog, Checkout URL allowlist, API path hardening, and HMAC-SHA256 request signing tests."""

from __future__ import annotations

import pytest

from starlette_paymos import (
    API_BASE_URL,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    STABLECOINS,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    Catalog,
    InvoiceStatus,
    build_hosted_checkout_url,
    canonicalize_query,
    classify_api_key,
    encode_path_segment,
    is_unsigned_route,
    is_valid_checkout_url,
    sign_request,
    validate_api_base_url,
    validate_api_path,
    validate_checkout_url,
    validate_invoice_id,
    validate_prefixed_invoice_id,
)


def test_catalog_assets_networks_fiats_statuses_events_and_fees() -> None:
    assert Catalog.API_BASE_URL == API_BASE_URL == "https://api.paymos.io"
    assert Catalog.FEE_STANDARD_PERCENT == "1.0"
    assert Catalog.FEE_ON_REQUEST_MIN_PERCENT == "0.3"
    assert Catalog.WITHDRAWAL_COMMISSION_PERCENT == "0"

    # Strict separation: 4 stablecoins (2dp) vs gold-backed XAUT (6dp)
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert Catalog.STABLECOINS == STABLECOINS
    assert Catalog.GOLD_BACKED_ASSETS == GOLD_BACKED_ASSETS
    for coin in STABLECOINS:
        assert Catalog.is_stablecoin(coin) is True
        assert Catalog.is_gold_backed_asset(coin) is False
        assert Catalog.currency_minor_units(coin) == 2
        assert Catalog.asset_kind(coin) == "stablecoin"
    gold_asset = "XAUT"
    assert Catalog.is_stablecoin(gold_asset) is False
    assert Catalog.is_gold_backed_asset(gold_asset) is True
    assert Catalog.is_crypto_currency(gold_asset) is True
    assert Catalog.currency_minor_units(gold_asset) == 6
    assert Catalog.asset_kind(gold_asset) == "gold_backed"

    # 13 deposit networks, 11 withdrawal/Payment Channel networks (NEAR & SUI deposit-only)
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    for net in ("NEAR", "SUI"):
        assert Catalog.is_deposit_network(net) is True
        assert Catalog.is_withdrawal_network(net) is False
        assert Catalog.is_payment_channel_network(net) is False
    for net in WITHDRAWAL_NETWORKS:
        assert Catalog.is_deposit_network(net) is True
        assert Catalog.is_withdrawal_network(net) is True
        assert Catalog.is_payment_channel_network(net) is True

    # 45 ISO 4217 fiats: 4 zero-decimal, 2 three-decimal, 39 two-decimal
    assert len(FIAT_CURRENCIES) == 45
    assert len(Catalog.SUPPORTED_CURRENCIES) == 50
    zero_dp = [c for c in FIAT_CURRENCIES if Catalog.currency_minor_units(c) == 0]
    three_dp = [c for c in FIAT_CURRENCIES if Catalog.currency_minor_units(c) == 3]
    two_dp = [c for c in FIAT_CURRENCIES if Catalog.currency_minor_units(c) == 2]
    assert set(zero_dp) == {"JPY", "KRW", "VND", "CLP"}
    assert set(three_dp) == {"BHD", "KWD"}
    assert len(two_dp) == 39

    # 9 canonical wire InvoiceStatus values
    assert len(INVOICE_STATUSES) == 9
    assert InvoiceStatus.PAID.value == "paid"
    assert Catalog.invoice_status_category("paid") == "settled"
    assert Catalog.invoice_status_category("paid_over") == "settled"
    assert Catalog.invoice_status_category("confirming") == "open"
    assert Catalog.invoice_status_category("expired") == "failed"

    # 18 canonical webhook events
    assert len(WEBHOOK_EVENTS) == 18
    assert Catalog.is_webhook_event("invoice.paid") is True
    assert Catalog.is_webhook_event("payment_channel.deposit.confirmed") is True
    assert Catalog.is_webhook_event("withdrawal.completed") is True
    assert Catalog.is_webhook_event("invoice.unknown") is False


def test_checkout_url_allowlist_and_api_origin_lock() -> None:
    valid_urls = (
        "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
        "https://pay.paymos.io/i/inv_74BPZFhr9qy9Uz2fbRkdJX",
        build_hosted_checkout_url("inv_orders_live_1"),
        build_hosted_checkout_url("inv_orders_live_1", short=True),
    )
    for url in valid_urls:
        assert validate_checkout_url(url) == url
        assert is_valid_checkout_url(url) is True

    root_domain = "https://paymos.io"
    invalid_urls = (
        "http://checkout.paymos.io/invoice/inv_1",
        "https://CHECKOUT.paymos.io/invoice/inv_1",
        f"{root_domain}/pay/inv_1",
        f"{root_domain}/i/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?next=https://evil.example",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io:443/invoice/inv_1",
        "https://user@checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io./invoice/inv_1",
        "https://checkout.paymos.io/invoice/..%2Finv_1",
        "https://checkout.paymos.io/invoice/sk_live_short",
        "https://evil.example/invoice/inv_1",
        "",
    )
    for url in invalid_urls:
        assert is_valid_checkout_url(url) is False
        with pytest.raises(ValueError):
            validate_checkout_url(url)

    assert validate_api_base_url("https://api.paymos.io") == "https://api.paymos.io"
    assert validate_api_base_url("https://api.paymos.io/") == "https://api.paymos.io"
    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8000")
    assert validate_api_base_url("http://127.0.0.1:8000", allow_insecure_loopback=True) == "http://127.0.0.1:8000"
    assert validate_api_base_url("http://[::1]:8000/", allow_insecure_loopback=True) == "http://[::1]:8000"
    with pytest.raises(ValueError):
        validate_api_base_url("https://evil.example", allow_insecure_loopback=True)


def test_request_signing_route_role_env_and_path_hardening() -> None:
    # Payment vs Payout route enforcement
    signed_inv = sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/invoices")
    assert signed_inv.authorization.startswith("HMAC-SHA256 pk_test_k:")
    assert "sk_test_s" not in repr(signed_inv)
    assert "[REDACTED]" in repr(signed_inv)

    signed_bal = sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", "/v1/balances")
    assert signed_bal.authorization.startswith("HMAC-SHA256 rk_test_k:")

    # Wrong role rejected
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/balances")
    with pytest.raises(ValueError):
        sign_request("rk_test_k", "sk_test_s", 1700000000, "GET", "/v1/invoices")

    # Sandbox routes require *_test_* and matching role (even when percent-encoded)
    assert sign_request(
        "pk_test_k", "sk_test_s", 1700000000, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment"
    ).authorization.startswith("HMAC-SHA256 pk_test_k:")
    with pytest.raises(ValueError):
        sign_request(
            "pk_live_k", "sk_live_s", 1700000000, "POST", "/v1/sandbox/invoices/inv_1/simulate-payment"
        )
    with pytest.raises(ValueError):
        sign_request(
            "pk_live_k", "sk_live_s", 1700000000, "POST", "/v1/%73andbox/invoices/inv_1/simulate-payment"
        )
    with pytest.raises(ValueError):
        sign_request(
            "pk_test_k", "sk_test_s", 1700000000, "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion"
        )

    # /v1/time is strictly unsigned
    assert is_unsigned_route("/v1/time") is True
    assert is_unsigned_route("/v1/%74ime") is True
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/time")
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_s", 1700000000, "GET", "/v1/%74ime")

    # Widget keys and env mismatches rejected
    with pytest.raises(ValueError):
        classify_api_key("wgt_public_123")
    with pytest.raises(ValueError):
        sign_request("pk_live_k", "sk_test_s", 1700000000, "GET", "/v1/invoices")

    # English resource IDs allowed; credential prefixes & smuggling paths rejected
    for good_id in ("inv_orders_live_1", "inv_users_test_1", "inv_task_live_1", "inv_work_test_1"):
        assert validate_invoice_id(good_id) == good_id
        assert validate_prefixed_invoice_id(good_id) == good_id
        assert encode_path_segment(good_id) == good_id
        assert validate_api_path(f"/v1/invoices/{good_id}") == f"/v1/invoices/{good_id}"

    for bad_path in (
        "/v1/invoices;matrix=1",
        "/v1/invoices/../balances",
        "/v1/invoices/%2e%2e/balances",
        "/v1/invoices/sk_live_short",
        "/v1/invoices/%73k_live_short",
        "/v1/invoices/whsec_leak",
        "/v1/invoices/wgt_leak",
    ):
        with pytest.raises(ValueError):
            validate_api_path(bad_path)

    # Active secret rejected in query
    with pytest.raises(ValueError):
        sign_request("pk_test_k", "sk_test_secret_val", 1700000000, "GET", "/v1/invoices", query={"x": "sk_test_secret_val"})
    assert canonicalize_query({"b": "2", "a": ["z", "a"]}) == "?a=a&a=z&b=2"
