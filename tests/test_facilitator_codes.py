"""Offline settle comparisons. The reference is the wire contract of 376831d."""
from __future__ import annotations

import itertools
import json
from typing import Any

import httpx
import pytest

from tests.test_transaction_already_submitted import PRICE, _facilitator, x_payment
from uvd_x402_sdk.client import (
    PAYMENT_REJECTED,
    PAYMENT_TRANSIENT,
    PAYMENT_UNCONFIRMED,
    _undelivered_response,
    payment_failure_verdict,
)
from uvd_x402_sdk.exceptions import FacilitatorError, PaymentSettlementError, X402Error

REF = " (ref: 550e8400-e29b-41d4-a716-446655440000)"
CODE = "transaction_already_submitted"
TX = "0x" + "12" * 32
FIELDS = ("error", "errorReason", "invalidReason")
CODES = (CODE, "invalid_address", "settlement_in_progress", "authorization_in_flight",
         "broadcast_uncertain", "forward_unconfirmed", "future_token")
STATUSES = (200, 202, 400, 403, 409, 429, 502)


def observe(status: int, body: dict[str, Any], timeout: bool = False) -> tuple[Any, ...]:
    answer = (status, body, {})
    steps: list[Any] = [answer] * 3
    if timeout:
        steps.insert(0, httpx.ReadTimeout)
    client, keys = _facilitator(*steps)
    try:
        client.settle_payment(client.extract_payload(x_payment()), PRICE, retry=True)
    except X402Error as exc:
        verdict = payment_failure_verdict(exc)
        response = _undelivered_response(exc)
        return (
            verdict.kind, verdict.may_ask_new_payment, bool(getattr(exc, "retryable", False)),
            len(keys), response[0] if response else None,
        )
    raise AssertionError("expected settle to fail")


# Rows captured by running observe() against main (376831d). Each group
# follows CODES. Columns are plain, reference, transaction, both.
# The letter encodes (verdict, may ask for another payment, retryable, POSTs).
BASELINE = {
    (200, "error"): "AABB AABB AABB AABB AABB AABB AABB",
    (200, "errorReason"): "BABB AABB AABB CACB AABB AABB AABB",
    (200, "invalidReason"): "AABB AABB AABB AABB AABB AABB AABB",
    (202, "error"): "BABB AABB DADB CACB AABB AABB AABB",
    (202, "errorReason"): "AABB AABB AABB AABB AABB AABB AABB",
    (202, "invalidReason"): "AABB AABB AABB AABB AABB AABB AABB",
    (400, "error"): "BBBB AABB BBBB CBCB BBBB BBBB BBBB",
    (400, "errorReason"): "BBBB BBBB BBBB BBBB BBBB BBBB BBBB",
    (400, "invalidReason"): "BBBB BBBB BBBB BBBB BBBB BBBB BBBB",
    (403, "error"): "BABB AABB AABB CACB AABB AABB AABB",
    (403, "errorReason"): "AABB AABB AABB AABB AABB AABB AABB",
    (403, "invalidReason"): "AABB AABB AABB AABB AABB AABB AABB",
    (409, "error"): "BBBB AABB BBBB EBEB BBBB BBBB BBBB",
    (409, "errorReason"): "BBBB BBBB BBBB BBBB BBBB BBBB BBBB",
    (409, "invalidReason"): "BBBB BBBB BBBB BBBB BBBB BBBB BBBB",
    (429, "error"): "FEBC EECC EECC EECC EECC EECC EECC",
    (429, "errorReason"): "EECC EECC EECC EECC EECC EECC EECC",
    (429, "invalidReason"): "EECC EECC EECC EECC EECC EECC EECC",
    (502, "error"): "GDBB DDBB DDBB DDCB DDBB DDBB DDBB",
    (502, "errorReason"): "DDBB DDBB DDBB DDBB DDBB DDBB DDBB",
    (502, "invalidReason"): "DDBB DDBB DDBB DDBB DDBB DDBB DDBB",
}
OUTCOMES = {
    "A": (PAYMENT_REJECTED, True, False, 1),
    "B": (PAYMENT_UNCONFIRMED, False, False, 1),
    "C": (PAYMENT_TRANSIENT, False, False, 1),
    "D": (PAYMENT_TRANSIENT, False, True, 3),
    "E": (PAYMENT_TRANSIENT, False, True, 1),
    "F": (PAYMENT_UNCONFIRMED, False, True, 1),
    "G": (PAYMENT_UNCONFIRMED, False, True, 3),
}


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("uvd_x402_sdk.client.time.sleep", lambda seconds: None)


@pytest.mark.parametrize("status, field", list(BASELINE))
def test_settle_never_relaxes_main(status: int, field: str) -> None:
    reference = BASELINE[status, field].split()
    assert len(reference) == len(CODES)
    for code, columns in zip(CODES, reference):
        for index, (tx, suffix) in enumerate(itertools.product((False, True), ("", REF))):
            body: dict[str, Any] = {field: code + suffix}
            if status == 200:
                body["success"] = False
            if tx:
                body["transaction"] = TX
            before, allowed, retry, posts = OUTCOMES[columns[index]]
            kind, ask, retryable, count, http = observe(status, body)
            assert kind in (before, PAYMENT_UNCONFIRMED), body
            assert ask <= allowed and retryable <= retry and count <= posts, body
            if tx or code in (CODE, "broadcast_uncertain", "forward_unconfirmed"):
                assert (kind, ask, retryable, count) == (PAYMENT_UNCONFIRMED, False, False, 1), body
                assert http in (409, 500)
            else:
                assert (kind, ask, retryable, count) == (before, allowed, retry, posts), body
                assert http == {PAYMENT_REJECTED: None, PAYMENT_TRANSIENT: 503,
                                PAYMENT_UNCONFIRMED: 500}[kind]


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("raw", ["invalid_address", "invalid_address" + REF, " invalid_address ",
                                 "INVALID_ADDRESS", "future_token", "receipt_other"])
def test_request_refusal(field: str, raw: str) -> None:
    exc = FacilitatorError("x", 400, json.dumps({field: raw}), operation="settle")
    assert exc.error_code == raw
    answer = _undelivered_response(exc)
    verdict = payment_failure_verdict(exc)
    if field == "error" and raw in ("invalid_address", "invalid_address" + REF, "receipt_other"):
        assert verdict.kind == PAYMENT_REJECTED and verdict.may_ask_new_payment
        assert answer is None
    else:
        assert verdict.kind == PAYMENT_UNCONFIRMED and not verdict.may_ask_new_payment
        assert answer and answer[0] == 500


@pytest.mark.parametrize("status", [200, 202, 429, 502])
@pytest.mark.parametrize("signal", [{"transaction": TX}, {"reason": "forward_unconfirmed" + REF}])
@pytest.mark.parametrize("field", ["error", "errorReason"])
def test_progress_with_evidence(status: int, signal: dict[str, str], field: str) -> None:
    data = {field: "settlement_in_progress", **signal}
    if status == 200:
        data["success"] = False
    assert observe(status, data) == (PAYMENT_UNCONFIRMED, False, False, 1, 500)
    assert observe(status, data, timeout=True) == (PAYMENT_UNCONFIRMED, False, False, 2, 500)


@pytest.mark.parametrize("success", ["false", False, None])
def test_timeout_transaction_stops_the_outer_loop(success: Any) -> None:
    result = observe(200, {"success": success, "transaction": TX}, timeout=True)
    assert result == (PAYMENT_UNCONFIRMED, False, False, 2, 500)


def test_only_exact_poll_reuses_binding() -> None:
    pending = (202, {"error": "settlement_in_progress"}, {})
    settled = (200, {"success": True, "network": "arc"}, {})
    client, keys = _facilitator(pending, settled)
    payload = client.extract_payload(x_payment())
    assert client.settle_payment(payload, PRICE, retry=True).success
    assert len(keys) == 2 and keys[0] and keys[0] == keys[1]


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("raw", [CODE + REF, CODE.upper(), "  " + CODE, "transaction-already-submitted"])
def test_diagnostic_code(field: str, raw: str) -> None:
    client, _ = _facilitator((200, {"success": False, field: raw}, {}))
    with pytest.raises(PaymentSettlementError) as caught:
        client.settle_payment(client.extract_payload(x_payment()), PRICE)
    assert caught.value.error_reason == raw
    assert payment_failure_verdict(caught.value).kind == PAYMENT_UNCONFIRMED


def test_mixed_diagnostics_do_not_reopen_a_retry() -> None:
    body = {"error": "invalid_address", "errorReason": CODE + REF, "safeToRetry": True}
    exc = FacilitatorError("x", 502, json.dumps(body), operation="settle")
    assert exc.error_code == CODE + REF
    assert exc.retryable is False and exc.safe_to_retry is False
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED



def _escrow() -> tuple[Any, Any]:
    pytest.importorskip("web3")
    from tests.test_settle_error_never_empty import _pi
    from uvd_x402_sdk.advanced_escrow import AdvancedEscrowClient

    client = object.__new__(AdvancedEscrowClient)
    client.chain_id = 8453
    client.payer = "0x" + "11" * 20
    client.facilitator_url = "https://facilitator.invalid"
    client.contracts = dict.fromkeys(["token_collector", "escrow", "operator", "usdc"], client.payer)
    return client, _pi()


@pytest.mark.parametrize("value", [{}, [], False, 0, "", None, CODE + REF])
def test_escrow_uses_key_presence(monkeypatch: pytest.MonkeyPatch, value: Any) -> None:
    client, info = _escrow()
    body = {"error": value}
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: httpx.Response(200, json=body))
    with pytest.raises(RuntimeError, match=CODE if value == CODE + REF else "Escrow state"):
        client.query_escrow_state(info)
    body.clear()
    body["amount"] = 7
    assert client.query_escrow_state(info) == body
