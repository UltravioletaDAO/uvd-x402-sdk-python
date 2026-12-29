"""Facilitator code fields across verify, re-validation and settle."""
from __future__ import annotations

import json
from decimal import Decimal
from typing import Any

import httpx
import pytest

from tests.test_settle_extras import Facilitator, client_for, evm_payload, recorded, with_body
from uvd_x402_sdk.client import (
    PAYMENT_REJECTED,
    PAYMENT_TRANSIENT,
    PAYMENT_UNCONFIRMED,
    _undelivered_response,
    is_transient_error,
    payment_failure_verdict,
    spent_nonce_evidence,
)
from uvd_x402_sdk.exceptions import (
    FacilitatorError,
    PaymentSettlementError,
    PaymentVerificationError,
)

REF = " (ref: 550e8400-e29b-41d4-a716-446655440000)"
CODE = "transaction_already_submitted"


@pytest.mark.parametrize("suffix", ["", REF], ids=["plain", "reference"])
@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason"])
@pytest.mark.parametrize("status", [200, 400, 403, 409, 502])
@pytest.mark.parametrize("code", [CODE, "future_token"])
def test_settle_code(status: int, field: str, suffix: str, code: str) -> None:
    raw = code + suffix
    answer = {"status": status, "body": json.dumps({"success": False, field: raw})}
    client = client_for(Facilitator(answer))
    with pytest.raises((PaymentSettlementError, FacilitatorError)) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    exc = caught.value
    if isinstance(exc, FacilitatorError):
        assert exc.error_code == raw
        assert exc.safe_to_retry is (False if code == CODE else None)
    else:
        assert exc.error_reason == raw
    assert spent_nonce_evidence(exc) == ("structured" if code == CODE else None)
    verdict = payment_failure_verdict(exc)
    if code == CODE:
        assert verdict.kind == PAYMENT_UNCONFIRMED
    elif status == 502:
        assert verdict.kind == PAYMENT_TRANSIENT
    elif status in (400, 409):
        assert verdict.kind == PAYMENT_UNCONFIRMED
    else:
        assert verdict.kind == PAYMENT_REJECTED


@pytest.mark.parametrize("verify", [True, False])
@pytest.mark.parametrize("field", ["invalidReason", "errorReason", "error"])
@pytest.mark.parametrize("other", [None, {}, [CODE], 42, False, "", " ", "invalid_signature"])
def test_verify_code(verify: bool, field: str, other: Any) -> None:
    body = {"isValid": False, "invalidReason": other, field: CODE + REF}
    client = client_for(Facilitator({"status": 200, "body": json.dumps(body)}))
    call = client.verify_payment if verify else client.settle_payment
    with pytest.raises(PaymentVerificationError if verify else PaymentSettlementError) as caught:
        call(evm_payload(), Decimal("0.01"))
    assert caught.value.error_reason == CODE + REF
    assert payment_failure_verdict(caught.value).kind == PAYMENT_UNCONFIRMED


@pytest.mark.parametrize("other", [None, {}, [CODE], 42, False, "", " ", "invalid_scheme"])
def test_settle_fields(other: Any) -> None:
    body = {"success": False, "errorReason": other, "error": CODE}
    client = client_for(Facilitator({"status": 200, "body": json.dumps(body)}))
    result = client.try_settle_payment(evm_payload(), Decimal("0.01"))
    assert result["error_code"] == CODE
    assert result["safe_to_retry"] is False


@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason"])
@pytest.mark.parametrize("value", [None, {}, [CODE], 42, False, "", " "])
def test_code_type(field: str, value: Any) -> None:
    exc = FacilitatorError("x", 403, json.dumps({field: value}))
    assert exc.error_code is None
    assert spent_nonce_evidence(exc) is None


@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason"])
@pytest.mark.parametrize("status,code", [(202, "settlement_in_progress"), (409, "authorization_in_flight")])
def test_receipt_code(field: str, status: int, code: str) -> None:
    exc = FacilitatorError("x", status, json.dumps({field: code + REF}))
    assert exc.retryable
    assert exc.safe_to_retry is False
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_TRANSIENT
    assert verdict.body and verdict.body["reason"] == code


@pytest.mark.parametrize("code", [
    "settlement_unconfirmed", "broadcast_uncertain", "receipt_pending", "receipt_response_unreadable",
])
@pytest.mark.parametrize("status", [200, 403])
def test_settle_tokens(code: str, status: int) -> None:
    body = {"success": False, "error": "invalid_scheme", "errorReason": code + REF}
    client = client_for(Facilitator({"status": status, "body": json.dumps(body)}))
    with pytest.raises((FacilitatorError, PaymentSettlementError)) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    assert payment_failure_verdict(caught.value).kind == PAYMENT_UNCONFIRMED


@pytest.mark.parametrize("code", [CODE.upper(), "nonce_already_used", "transaction-already-submitted"])
def test_code_priority(code: str) -> None:
    body = {"success": False, "errorReason": "invalid_scheme", "error": code + REF}
    client = client_for(Facilitator({"status": 200, "body": json.dumps(body)}))
    with pytest.raises(PaymentSettlementError) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    assert caught.value.error_reason == code + REF
    assert spent_nonce_evidence(caught.value) == "structured"


def test_writer_code() -> None:
    body = {"errorReason": "broadcast_uncertain" + REF, "reason": "holder_unknown", "safeToRetry": True}
    exc = FacilitatorError("x", 502, json.dumps(body), reason="holder_unknown")
    assert exc.safe_to_retry is False
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_UNCONFIRMED
    assert verdict.body and verdict.body["safeToReplay"] is False


@pytest.mark.parametrize("value", [CODE + "_extra", "0x" + CODE, "0X" + CODE, "α" + CODE + "x", CODE + " (ref: open"])
def test_code_boundaries(value: str) -> None:
    exc = FacilitatorError("x", 403, json.dumps({"errorReason": value}))
    assert exc.safe_to_retry is None
    assert spent_nonce_evidence(exc) is None


def _escrow() -> tuple[Any, Any]:
    """An escrow client that signs nothing, and a payment to ask it about."""
    pytest.importorskip("web3")
    from tests.test_settle_error_never_empty import _pi
    from uvd_x402_sdk.advanced_escrow import AdvancedEscrowClient

    client = object.__new__(AdvancedEscrowClient)
    client.chain_id = 8453
    client.payer = "0x" + "11" * 20
    client.facilitator_url = "https://facilitator.invalid"
    client.contracts = dict.fromkeys(["token_collector", "escrow", "operator", "usdc"], client.payer)
    return client, _pi()


def test_escrow_code(monkeypatch: pytest.MonkeyPatch) -> None:
    client, info = _escrow()
    monkeypatch.setattr(client, "_compute_nonce", lambda info: "nonce")
    monkeypatch.setattr(client, "_sign_erc3009", lambda auth: "signature")
    body = {"success": False, "errorReason": 42, "error": CODE + REF}
    response = httpx.Response(400, json=body)
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: response)
    assert client.authorize(info).error == CODE + REF
    assert client.release_via_facilitator(info).error == CODE + REF
    with pytest.raises(RuntimeError, match=CODE):
        client.query_escrow_state(info)
    for data in ({"error": None}, {"error": 42}, {"error": {"message": "unavailable"}}, []):
        response = httpx.Response(400, json=data)
        with pytest.raises(RuntimeError, match="HTTP 400"):
            client.query_escrow_state(info)
    response = httpx.Response(502, text="Gateway unavailable")
    with pytest.raises(RuntimeError, match="HTTP 502"):
        client.query_escrow_state(info)
    response = httpx.Response(200, content=b"null")
    with pytest.raises(TypeError, match="JSON object"):
        client.query_escrow_state(info)
    response = httpx.Response(200, text="Unreadable")
    with pytest.raises(ValueError):
        client.query_escrow_state(info)
    body = {"error": None, "capturableAmount": "10000"}
    response = httpx.Response(200, json=body)
    assert client.query_escrow_state(info) == body


@pytest.mark.parametrize("other", [{"reason": [CODE]}, [{"message": CODE}], None, 0, False, ""])
@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason"])
def test_code_values(field: str, other: Any) -> None:
    answer = {"success": False, field: other}
    client = client_for(Facilitator({"status": 200, "body": json.dumps(answer)}))
    with pytest.raises(PaymentSettlementError) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    assert caught.value.error_reason is None
    assert spent_nonce_evidence(caught.value) is None
    exc = FacilitatorError("x", 403, json.dumps(answer))
    assert spent_nonce_evidence(exc) is None


@pytest.mark.parametrize("code", ["settlement_in_progress", "authorization_in_flight"])
def test_receipt_form(code: str) -> None:
    body = {"success": False, "error": code + REF}
    client = client_for(Facilitator({"status": 200, "body": json.dumps(body)}))
    with pytest.raises(PaymentSettlementError) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    verdict = payment_failure_verdict(caught.value)
    assert verdict.kind == PAYMENT_TRANSIENT
    assert verdict.body and verdict.body["reason"] == code


@pytest.mark.parametrize("code", ["authorization_already_settled", "receipt_request_conflict"])
def test_authorization_form(code: str) -> None:
    exc = FacilitatorError("x", 409, json.dumps({"errorReason": code + REF}))
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_UNCONFIRMED
    assert verdict.body and verdict.body["reason"] == code


@pytest.mark.parametrize("code", [CODE.upper(), "  " + CODE, CODE + "  "])
def test_code_spelling(code: str) -> None:
    exc = FacilitatorError("x", 403, json.dumps({"errorReason": code + REF}))
    assert exc.safe_to_retry is False
    assert spent_nonce_evidence(exc) == "structured"


@pytest.mark.parametrize("status", [200, 400])
def test_primary_code(status: int) -> None:
    body = {"success": False, "errorReason": "scheme", "error": "other"}
    client = client_for(Facilitator({"status": status, "body": json.dumps(body)}))
    with pytest.raises((FacilitatorError, PaymentSettlementError)) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    exc = caught.value
    if isinstance(exc, FacilitatorError):
        assert exc.error_code == "other"
    else:
        assert exc.error_reason == "scheme"


def test_payment_progress_code() -> None:
    body = {"errorReason": "settlement_in_progress" + REF}
    exc = FacilitatorError("x", 403, json.dumps(body), operation="settle")
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED


@pytest.mark.parametrize("code", ["transaction-already-submitted", "TransactionAlreadySubmitted"])
def test_settle_spelling(code: str) -> None:
    body = {"errorReason": code + REF, "safeToRetry": True}
    exc = FacilitatorError("x", 502, json.dumps(body))
    assert exc.safe_to_retry is False


@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason"])
def test_settle_status(field: str) -> None:
    body = {"success": False, field: "settlement_in_progress".upper() + REF}
    client = client_for(Facilitator({"status": 200, "body": json.dumps(body)}))
    with pytest.raises(PaymentSettlementError) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    assert payment_failure_verdict(caught.value).kind == PAYMENT_TRANSIENT


@pytest.mark.parametrize("field", ["code", "errorCode", "error_code", "error", "reason", "status"])
@pytest.mark.parametrize("as_list", [False, True])
@pytest.mark.parametrize("suffix", ["", REF])
@pytest.mark.parametrize("code", [CODE, "idempotency_key_conflict"])
def test_nested_http_code(field: str, as_list: bool, suffix: str, code: str) -> None:
    detail = {field: code + suffix}
    body = {"error": [detail] if as_list else detail}
    client = client_for(Facilitator({"status": 403, "body": json.dumps(body)}))
    with pytest.raises(FacilitatorError) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    exc = caught.value
    assert exc.error_code == code + suffix
    assert spent_nonce_evidence(exc) == "structured"
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_UNCONFIRMED
    assert verdict.may_ask_new_payment is False
    answer = _undelivered_response(exc)
    assert answer and answer[0] == 409
    assert answer[1]["reason"] == code + suffix
    assert answer[1]["safeToReplay"] is False


@pytest.mark.parametrize("value", [None, 0, False, {}, [CODE], "", " ", "future_token"])
def test_nested_code_type(value: Any) -> None:
    exc = FacilitatorError("x", 403, json.dumps({"error": [{"code": value}]}))
    assert exc.error_code is None
    assert spent_nonce_evidence(exc) is None
    assert payment_failure_verdict(exc).kind == PAYMENT_REJECTED


@pytest.mark.parametrize("suffix", ["", REF])
@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason"])
@pytest.mark.parametrize("other", ["broadcast_uncertain", CODE, "future_token"])
def test_mixed_writer_codes(field: str, other: str, suffix: str) -> None:
    body = {
        "error": other + suffix,
        "errorReason": other + suffix,
        "reason": "holder_unknown",
        "safeToRetry": True,
    }
    body[field] = "idempotency_key_conflict" + suffix
    answer = {"status": 502, "body": json.dumps(body)}
    client = client_for(Facilitator(answer, answer))
    with pytest.raises(FacilitatorError) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    assert caught.value.safe_to_retry is False
    result = client.try_settle_payment(evm_payload(), Decimal("0.01"))
    assert result["safe_to_retry"] is False
    verdict = payment_failure_verdict(caught.value)
    assert verdict.kind == PAYMENT_UNCONFIRMED
    assert verdict.may_ask_new_payment is False
    response = _undelivered_response(caught.value)
    assert response and response[0] == 409
    assert response[1]["safeToReplay"] is False


@pytest.mark.parametrize("suffix", ["", REF])
@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason"])
@pytest.mark.parametrize("status", [200, 400, 403, 429, 502])
@pytest.mark.parametrize("code", [
    "settlement_unconfirmed", "broadcast_uncertain", "receipt_pending",
    "receipt_response_unreadable", "future_token",
])
def test_verify_outcome(code: str, status: int, field: str, suffix: str) -> None:
    body = {"isValid": False, field: code + suffix}
    if code == "future_token" and status == 502:
        body["retryable"] = False
    client = client_for(Facilitator({"status": status, "body": json.dumps(body)}))
    with pytest.raises((PaymentVerificationError, FacilitatorError)) as caught:
        client.verify_payment(evm_payload(), Decimal("0.01"))
    exc = caught.value
    verdict = payment_failure_verdict(exc)
    response = _undelivered_response(exc)
    if code == "future_token" and status == 429:
        assert verdict.kind == PAYMENT_TRANSIENT
        assert verdict.may_ask_new_payment is False
        assert response and response[0] == 503
    elif code == "future_token":
        assert verdict.kind == PAYMENT_REJECTED
        assert verdict.may_ask_new_payment is True
        assert (response[0] if response else None) == (500 if status == 502 else None)
    else:
        assert verdict.kind == PAYMENT_UNCONFIRMED
        assert verdict.may_ask_new_payment is False
        assert response and response[0] == 500
        assert response[1]["safeToReplay"] is False
        assert response[1]["retryable"] is False


def test_verify_without_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    def unreadable() -> dict[str, Any]:
        raise ValueError("unreadable")

    exc = FacilitatorError("x", 403, json.dumps({"error": "receipt_pending"}), operation="verify")
    monkeypatch.setattr(exc, "to_dict", unreadable)
    verdict = payment_failure_verdict(exc)
    assert verdict.body is None
    assert verdict.kind == PAYMENT_UNCONFIRMED
    assert verdict.may_ask_new_payment is False


@pytest.mark.parametrize("other", ["nonce_used", "duplicate_payment", "already_processed"])
def test_retry_across_fields(other: str) -> None:
    body = {"error": other, "invalidReason": "receipt_pending", "safeToRetry": True}
    exc = FacilitatorError("x", 502, json.dumps(body))
    assert exc.safe_to_retry is False
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED


@pytest.mark.parametrize("suffix", ["", REF])
def test_key_conflict_retry(suffix: str) -> None:
    body = {"errorReason": "idempotency_key_conflict" + suffix, "safeToRetry": True}
    exc = FacilitatorError("x", 502, json.dumps(body))
    assert exc.safe_to_retry is False


@pytest.mark.parametrize("value", [{"code": CODE}, [{"errorCode": "idempotency_key_conflict"}]])
def test_nested_retry(value: Any) -> None:
    body = {"error": value, "invalidReason": "unknown", "safeToRetry": True}
    answer = {"status": 502, "body": json.dumps(body)}
    client = client_for(Facilitator(answer, answer))
    with pytest.raises(FacilitatorError) as caught:
        client.settle_payment(evm_payload(), Decimal("0.01"))
    assert caught.value.safe_to_retry is False
    assert client.try_settle_payment(evm_payload(), Decimal("0.01"))["safe_to_retry"] is False


@pytest.mark.parametrize("other", ["settlement_in_progress", "authorization_in_flight"])
@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason"])
def test_verify_mixed_outcome(other: str, field: str) -> None:
    body = {"error": other, "errorReason": other}
    body[field] = "receipt_pending" + REF
    exc = FacilitatorError("x", 403, json.dumps(body), operation="verify")
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED
    response = _undelivered_response(exc)
    assert response and response[0] == 500


@pytest.mark.parametrize("flag", ["isValid", "success"])
def test_boolean_string(flag: str) -> None:
    body = {flag: "false", "error": "broadcast_uncertain"}
    client = client_for(Facilitator({"status": 200, "body": json.dumps(body)}))
    call = client.verify_payment if flag == "isValid" else client.settle_payment
    with pytest.raises((PaymentVerificationError, PaymentSettlementError)) as caught:
        call(evm_payload(), Decimal("0.01"))
    assert payment_failure_verdict(caught.value).kind == PAYMENT_UNCONFIRMED


@pytest.mark.parametrize("value", [
    [{"message": CODE}], {"error": [CODE]}, {"reason": "future_token"}, {"status": None},
    {"code": "0x" + CODE}, {"errorCode": "0X" + CODE}, {"code": "α" + CODE + "x"},
])
def test_nested_diagnostics(value: Any) -> None:
    exc = FacilitatorError("x", 403, json.dumps({"error": value}))
    assert exc.error_code is None
    assert spent_nonce_evidence(exc) is None
    assert _undelivered_response(exc) is None


def test_nested_detail() -> None:
    raw = "  " + CODE.upper() + REF
    body = {"error": {"details": [[{"code": raw}]]}, "errorReason": "receipt_pending"}
    exc = FacilitatorError("x", 403, json.dumps(body))
    assert spent_nonce_evidence(exc) == "structured"
    response = _undelivered_response(exc)
    assert response and response[0] == 409 and response[1]["reason"] == raw


@pytest.mark.parametrize("field", ["code", "errorCode", "reason", "status"])
def test_http_code_fields(field: str) -> None:
    exc = FacilitatorError("x", 502, json.dumps({field: CODE + REF}))
    assert exc.error_code == CODE + REF
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED


def test_nested_verify_outcome() -> None:
    body = {"error": [{"code": "receipt_pending" + REF}]}
    exc = FacilitatorError("x", 403, json.dumps(body), operation="verify")
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED
    response = _undelivered_response(exc)
    assert response and response[0] == 500


def test_root_http_list_preserves_nested_code() -> None:
    raw = CODE + REF
    answer = {"status": 403, "body": json.dumps([{"error": {"reason": raw}}])}
    client = client_for(Facilitator(answer))
    with pytest.raises(FacilitatorError) as caught:
        client.verify_payment(evm_payload(), Decimal("0.01"))
    verdict = payment_failure_verdict(caught.value)
    assert verdict.kind == PAYMENT_UNCONFIRMED
    assert verdict.may_ask_new_payment is False
    assert verdict.error_code == raw
    assert verdict.body and verdict.body["reason"] == raw


def test_verify_in_progress_http() -> None:
    raw = "settlement_in_progress" + REF
    answer = {"status": 403, "body": json.dumps({"errorReason": raw})}
    client = client_for(Facilitator(answer))
    with pytest.raises(FacilitatorError) as caught:
        client.verify_payment(evm_payload(), Decimal("0.01"))
    verdict = payment_failure_verdict(caught.value)
    assert verdict.kind == PAYMENT_UNCONFIRMED
    assert verdict.may_ask_new_payment is False
    assert verdict.error_code == raw
    assert verdict.body and verdict.body["safeToReplay"] is False


def test_verify_unknown_retryable_http() -> None:
    answer = {"status": 502, "body": json.dumps({"errorReason": "future_token"})}
    client = client_for(Facilitator(answer))
    with pytest.raises(FacilitatorError) as caught:
        client.verify_payment(evm_payload(), Decimal("0.01"))
    verdict = payment_failure_verdict(caught.value)
    assert verdict.kind == PAYMENT_TRANSIENT
    assert verdict.may_ask_new_payment is False
    assert verdict.error_code == "future_token"


def test_settle_code_veto_survives_hash_opt_out() -> None:
    exc = FacilitatorError("x", 502, json.dumps({"error": "receipt_pending" + REF}))
    assert is_transient_error(exc, anti_double_settle=False) is False


@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason", "detail"])
def test_legacy_settle_http_sends_once(monkeypatch: pytest.MonkeyPatch, field: str) -> None:
    raw = "receipt_pending" + REF
    value = [{"status": raw}] if field == "detail" else raw
    body = {field: value, "safeToRetry": True}
    answer = {"status": 502, "body": json.dumps(body)}
    facilitator = Facilitator(answer, answer, answer)
    client = client_for(facilitator)
    monkeypatch.setattr("uvd_x402_sdk.client.time.sleep", lambda seconds: None)

    result = client.try_settle_payment(evm_payload(), Decimal("0.01"), retry=True)

    assert len(facilitator.requests) == 1
    assert result["success"] is False
    assert result["error_code"] == raw
    assert result["safe_to_retry"] is False


def test_admitted_settle_http_reuses_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    pending = {"status": 202, "body": json.dumps({"errorReason": "settlement_in_progress" + REF})}
    settled = {"status": 200, "body": json.dumps({"success": True, "network": "base"})}
    facilitator = Facilitator(pending, settled)
    client = client_for(facilitator)
    monkeypatch.setattr("uvd_x402_sdk.client.time.sleep", lambda seconds: None)

    result = client.settle_payment(evm_payload(), Decimal("0.01"), retry=True, idempotency_key="purchase-1")

    assert result.success is True
    first, replay = facilitator.requests
    assert first.headers["Idempotency-Key"] == replay.headers["Idempotency-Key"] == "purchase-1"
    assert first.content == replay.content


@pytest.mark.parametrize("field", ["error", "errorReason", "invalidReason"])
def test_verdict_field_type(field: str) -> None:
    body = {"isValid": False, field: {"code": CODE}}
    client = client_for(Facilitator({"status": 200, "body": json.dumps(body)}))
    with pytest.raises(PaymentVerificationError) as caught:
        client.verify_payment(evm_payload(), Decimal("0.01"))
    assert caught.value.error_reason is None
    # Only `invalidReason` is the reason of a verify: there, it is unreadable.
    kind = PAYMENT_UNCONFIRMED if field == "invalidReason" else PAYMENT_REJECTED
    assert payment_failure_verdict(caught.value).kind == kind
    assert payment_failure_verdict(caught.value, settle_attempted=False).kind == kind


@pytest.mark.parametrize("reason", [42, {"message": "unavailable"}, ["unavailable"]], ids=repr)
def test_escrow_authorize_reports_a_reason_that_is_not_text(
    monkeypatch: pytest.MonkeyPatch, reason: Any
) -> None:
    client, info = _escrow()
    monkeypatch.setattr(client, "_sign_erc3009", lambda *args: "0xab")
    body = {"success": False, "errorReason": reason}
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: httpx.Response(200, json=body))
    result = client.authorize(info)
    assert result.success is False and result.error == reason


STATE = {"capturableAmount": "10000", "refundableAmount": "0", "hasCollectedPayment": True}


@pytest.mark.parametrize("body", [
    {"success": False}, {"success": False, "error": None}, {"success": False, "errorReason": 42},
    {"success": False, "error": {"message": "unavailable"}}, {"success": False, "error": " "},
    {"success": False, **STATE}, {"success": "false"}, {"success": 0},
    {"error": {"message": "unavailable"}, **STATE}, {"errorReason": 42, **STATE},
], ids=repr)
def test_escrow_state_refused_without_a_code(monkeypatch: pytest.MonkeyPatch, body: Any) -> None:
    client, info = _escrow()
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: httpx.Response(200, json=body))
    with pytest.raises(RuntimeError, match=r"no error code \(HTTP 200, body keys: ") as caught:
        client.query_escrow_state(info)
    assert all(key in str(caught.value) for key in body)


@pytest.mark.parametrize("extra", [
    {}, {"error": None}, {"errorReason": None}, {"error": ""}, {"success": None}, {"success": True},
], ids=repr)
def test_escrow_state_is_returned_as_sent(monkeypatch: pytest.MonkeyPatch, extra: Any) -> None:
    client, info = _escrow()
    body = {**STATE, **extra}
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: httpx.Response(200, json=body))
    assert client.query_escrow_state(info) == body


# -- the writer's reason --------------------------------------------------------


def _settle_with_retries(
    monkeypatch: pytest.MonkeyPatch, answer: dict[str, Any]
) -> tuple[FacilitatorError, int]:
    monkeypatch.setattr("uvd_x402_sdk.client.time.sleep", lambda seconds: None)
    facilitator = Facilitator(answer, answer, answer)
    with pytest.raises(FacilitatorError) as caught:
        client_for(facilitator).settle_payment(evm_payload(), Decimal("0.01"), retry=True)
    return caught.value, len(facilitator.requests)


@pytest.mark.parametrize("reason", [
    "forward_unconfirmed", "forward_unconfirmed" + REF, " FORWARD_UNCONFIRMED ",
])
def test_a_write_its_holder_received_is_not_sent_again(
    monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    """Derived: the recorded answer without its ``retryable: false``."""
    answer = with_body("forward_unconfirmed", retryable=None, reason=reason)
    exc, posts = _settle_with_retries(monkeypatch, answer)
    assert posts == 1
    assert exc.retryable is False and exc.safe_to_retry is False
    assert is_transient_error(exc) is False
    assert is_transient_error(exc, anti_double_settle=False) is False
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_UNCONFIRMED and not verdict.may_ask_new_payment


def test_the_recorded_forward_unconfirmed_is_sent_once(monkeypatch: pytest.MonkeyPatch) -> None:
    answer = recorded("forward_unconfirmed")
    exc, posts = _settle_with_retries(monkeypatch, answer)
    assert posts == 1
    assert exc.retryable is False and exc.safe_to_retry is False
    # The diagnostic is still the facilitator's `error`, not its `reason`.
    assert exc.error_code == json.loads(answer["body"])["error"]
    assert exc.reason == "forward_unconfirmed"
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED


@pytest.mark.parametrize("reason", ["forward_failed", "forward_failed" + REF])
def test_a_hop_that_failed_is_sent_again(monkeypatch: pytest.MonkeyPatch, reason: str) -> None:
    """Ambiguous for the caller, and its answer still asks for the resend."""
    exc, posts = _settle_with_retries(monkeypatch, with_body("forward_failed", reason=reason))
    assert posts == 3
    assert exc.retryable is True and exc.safe_to_retry is False
    assert payment_failure_verdict(exc).kind == PAYMENT_TRANSIENT


@pytest.mark.parametrize("reason", [
    "forward_unconfirmed_extra", "0xforward_unconfirmed", "forward_unconfirmed (ref: open",
    "", " ", 42, None, ["forward_unconfirmed"], {"reason": "forward_unconfirmed"},
], ids=repr)
def test_an_unknown_writer_reason_keeps_the_status_verdict(
    monkeypatch: pytest.MonkeyPatch, reason: Any
) -> None:
    answer = {"status": 502, "body": json.dumps({"error": "text", "reason": reason})}
    exc, posts = _settle_with_retries(monkeypatch, answer)
    assert posts == 3
    assert exc.retryable is True and exc.safe_to_retry is None


def test_only_the_exact_reason_says_nothing_was_sent() -> None:
    """The reference is dropped to veto a resend, never to call one safe."""
    def said(reason: str) -> bool | None:
        return FacilitatorError("x", 503, json.dumps({"reason": reason})).safe_to_retry

    assert said("holder_unknown") is True
    assert said("holder_unknown" + REF) is None


def test_the_raisers_reason_reaches_every_verdict() -> None:
    exc = FacilitatorError("x", 502, reason="forward_unconfirmed" + REF, operation="verify")
    assert exc.retryable is False and exc.safe_to_retry is False
    assert is_transient_error(exc, anti_double_settle=False) is False
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED


def test_the_bodys_reason_is_read_when_the_raiser_gave_none() -> None:
    body = json.dumps({"reason": "forward_unconfirmed" + REF})
    exc = FacilitatorError("x", 502, body, operation="verify")
    assert exc.reason is None and exc.retryable is False
    assert is_transient_error(exc, anti_double_settle=False) is False
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED
