"""The resend after a settle times out: what its answer replaces, and what it does not.

A settle that times out is sent once more under the same purchase binding. Its
answer is read by the reader of a direct settle, with one difference: a refusal
of the RESEND does not say what became of the settle that timed out, so it never
becomes a rejection. The timeout stands, and the same payment is presented again.

* an answer that names a payment that may be in (a recognized code, a
  transaction, the writer's reason) is raised as the direct settle raises it,
  after two POSTs under one key, with ``retry=False`` and with ``retry=True``;
* one that names none (an unknown code, with or without ``retryable: false``)
  or that is only transient leaves the timeout, as it always did;
* a ``202`` under the binding is polled, and only a success or an answer that
  names a payment takes its place;
* with ``retry=True`` the same holds between attempts: a refusal that follows an
  attempt without a verdict does not replace it.

Offline: an ``httpx.MockTransport`` that raises the timeout and serves the rest.
"""
from __future__ import annotations

from typing import Any

import httpx
import pytest

import uvd_x402_sdk.client as client_module
from tests.receipt_rail import _receipt, x_payment
from tests.test_integrations_replay import PRICE
from tests.test_integrations_undelivered import Answer
from tests.test_transaction_already_submitted import CODE, _facilitator, _raised
from uvd_x402_sdk import (
    PAYMENT_REJECTED,
    PAYMENT_TRANSIENT,
    PAYMENT_UNCONFIRMED,
    X402Client,
    payment_failure_verdict,
)
from uvd_x402_sdk.exceptions import FacilitatorError, PaymentSettlementError, X402Error
from uvd_x402_sdk.exceptions import TimeoutError as X402TimeoutError

REF = " (ref: 550e8400-e29b-41d4-a716-446655440000)"
TX = "0x" + "ab" * 32
SETTLED: Answer = (200, {"success": True, "network": "base", "transaction": TX}, {})
IN_FLIGHT: Answer = (202, {"error": "settlement_in_progress"}, {})
RETRY = pytest.mark.parametrize("retry", [False, True], ids=["retry=False", "retry=True"])


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module.time, "sleep", lambda seconds: None)


def ok(body: Any) -> Answer:
    return 200, body, {}


def settle(client: X402Client, retry: bool) -> X402Error:
    payload = client.extract_payload(x_payment())
    return _raised(lambda: client.settle_payment(payload, PRICE, retry=retry))


def one_key(keys: list[str | None], posts: int) -> bool:
    return len(keys) == posts and keys[0] is not None and len(set(keys)) == 1


def evidence(exc: X402Error) -> dict[str, Any]:
    """Everything a caller can read off the failure, and its verdict."""
    verdict = payment_failure_verdict(exc)
    fields = ("status_code", "error_reason", "response_body", "tx_hash", "reason", "network")
    return {
        "type": type(exc),
        "dict": exc.to_dict(),
        "verdict": verdict,
        **{name: getattr(exc, name, None) for name in fields},
    }


# -- a 200 that is not a success ------------------------------------------------

NAMED_200: dict[str, tuple[Any, str]] = {
    "errorReason": ({"success": False, "errorReason": CODE}, PAYMENT_UNCONFIRMED),
    "error": ({"success": False, "error": CODE}, PAYMENT_UNCONFIRMED),
    "with a reference": ({"success": False, "error": CODE + REF}, PAYMENT_UNCONFIRMED),
    "next to an unknown code": (
        {"success": False, "errorReason": "future_token", "error": CODE}, PAYMENT_UNCONFIRMED),
    "re-validation": ({"isValid": False, "invalidReason": CODE}, PAYMENT_UNCONFIRMED),
    "key conflict": (
        {"success": False, "errorReason": "idempotency_key_conflict"}, PAYMENT_UNCONFIRMED),
    "send without a verdict": (
        {"success": False, "errorReason": "receipt_pending" + REF}, PAYMENT_UNCONFIRMED),
    "a transaction": (
        {"success": False, "errorReason": "future_token", "transaction": TX}, PAYMENT_UNCONFIRMED),
    "wording": (
        {"success": False, "message": "authorization is used or canceled"}, PAYMENT_UNCONFIRMED),
}


@RETRY
@pytest.mark.parametrize("name", list(NAMED_200))
def test_a_200_that_names_a_payment_reads_as_the_direct_settle(name: str, retry: bool) -> None:
    body, kind = NAMED_200[name]
    direct_client, direct_keys = _facilitator(ok(body), ok(body), ok(body))
    direct = settle(direct_client, retry)
    client, keys = _facilitator(httpx.ReadTimeout, ok(body), ok(body), ok(body))

    exc = settle(client, retry)

    assert one_key(direct_keys, 1) and one_key(keys, 2)
    assert isinstance(exc, PaymentSettlementError)
    assert evidence(exc) == evidence(direct)
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == kind and not verdict.may_ask_new_payment


@RETRY
def test_the_code_of_an_earlier_take_reaches_try_settle(retry: bool) -> None:
    again = ok({"success": False, "errorReason": CODE})
    client, keys = _facilitator(httpx.ReadTimeout, again, again)

    result = client.try_settle_payment(client.extract_payload(x_payment()), PRICE, retry=retry)

    assert result["success"] is False
    assert result["error_code"] == CODE and result["safe_to_retry"] is False
    assert one_key(keys, 2)


NO_OUTCOME = {"success": False, "receipt": _receipt("pending", None, None)}


@pytest.mark.parametrize(
    "answer",
    [
        ok({"success": False, "error": "settlement_in_progress" + REF}),
        ok({"success": False, "error": "authorization_in_flight"}),
        ok(NO_OUTCOME),
        (202, NO_OUTCOME, {}),
    ],
    ids=["in progress", "in flight", "receipt", "202 receipt"],
)
def test_a_transient_answer_leaves_the_timeout_to_the_next_attempt(answer: Answer) -> None:
    """It says no more than the timeout, and raising it would end ``retry=True``
    before the attempt that gets the settle back."""
    client, keys = _facilitator(httpx.ReadTimeout, answer)
    assert isinstance(settle(client, retry=False), X402TimeoutError) and one_key(keys, 2)

    client, keys = _facilitator(httpx.ReadTimeout, answer, SETTLED)
    assert client.settle_payment(client.extract_payload(x_payment()), PRICE, retry=True).success
    assert one_key(keys, 3)


REFUSED_200: list[Any] = [
    {"success": False, "errorReason": "future_token"},
    {"success": False, "errorReason": "insufficient_funds"},
    {"isValid": False, "invalidReason": "invalid_scheme"},
    {"success": False}, {"success": False, "error": None},
]


@pytest.mark.parametrize(
    "body", [*REFUSED_200, {"success": False, "error": [CODE]}, {}, [], None, "text", 0], ids=repr
)
def test_a_200_that_names_no_payment_leaves_the_timeout(body: Any) -> None:
    """The direct settle reads the first five as a rejection. The resend must not:
    the settle that timed out may be the reason it was refused."""
    client, keys = _facilitator(httpx.ReadTimeout, ok(body))

    exc = settle(client, retry=False)

    assert isinstance(exc, X402TimeoutError) and one_key(keys, 2)
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_TRANSIENT and not verdict.may_ask_new_payment


def test_the_same_refusal_on_a_direct_settle_is_a_rejection() -> None:
    client, _ = _facilitator(ok({"success": False, "errorReason": "insufficient_funds"}))
    assert payment_failure_verdict(settle(client, retry=False)).kind == PAYMENT_REJECTED


@RETRY
def test_a_resend_that_settled_is_the_settle(retry: bool) -> None:
    status, body, _ = SETTLED
    client, keys = _facilitator(httpx.ReadTimeout, (status, body, {"Idempotent-Replayed": "true"}))

    result = client.settle_payment(client.extract_payload(x_payment()), PRICE, retry=retry)

    assert result.success and result.get_transaction_hash() == TX
    assert result.idempotent_replayed is True
    assert result.idempotency_key == keys[0] and one_key(keys, 2)


# -- a 202 under the binding that admitted the payment ---------------------------


@pytest.mark.parametrize("receipt", [None, "pending", "unknown"])
def test_a_payment_in_flight_is_awaited_under_its_binding(receipt: str | None) -> None:
    """Its receipt, which has no outcome yet, does not end the wait either."""
    body = {"error": "settlement_in_progress"}
    if receipt is not None:
        body["receipt"] = _receipt(receipt, None, None)
    client, keys = _facilitator(httpx.ReadTimeout, (202, body, {}), (202, body, {}), SETTLED)

    assert client.settle_payment(client.extract_payload(x_payment()), PRICE).success

    assert one_key(keys, 4)


@pytest.mark.parametrize(
    "body",
    [
        {"success": False, "errorReason": "future_token"},
        {"success": False, "error": "settlement_in_progress"},
        {"success": False, "error": "authorization_in_flight"},
        {},
    ],
    ids=repr,
)
def test_a_200_without_an_outcome_does_not_replace_the_202(body: Any) -> None:
    client, keys = _facilitator(httpx.ReadTimeout, IN_FLIGHT, ok(body))

    exc = settle(client, retry=False)

    assert isinstance(exc, FacilitatorError) and exc.status_code == 202
    assert exc.retryable and payment_failure_verdict(exc).kind == PAYMENT_TRANSIENT
    assert one_key(keys, 3)


def test_a_200_that_names_the_payment_replaces_the_202() -> None:
    client, keys = _facilitator(
        httpx.ReadTimeout, IN_FLIGHT, ok({"success": False, "errorReason": CODE}))

    exc = settle(client, retry=False)

    assert isinstance(exc, PaymentSettlementError) and exc.error_reason == CODE
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED
    assert one_key(keys, 3)


# -- an HTTP error on the resend ------------------------------------------------


@pytest.mark.parametrize("raw", ["future_token", "future_token" + REF])
@pytest.mark.parametrize(
    "flag, retry, error, kind, posts",
    [
        ({}, False, X402TimeoutError, PAYMENT_TRANSIENT, 2),
        ({}, True, FacilitatorError, PAYMENT_TRANSIENT, 4),
        ({"retryable": False}, False, X402TimeoutError, PAYMENT_TRANSIENT, 2),
        ({"retryable": False}, True, FacilitatorError, PAYMENT_UNCONFIRMED, 3),
    ],
    ids=["unflagged-once", "unflagged-retry", "final-once", "final-retry"],
)
def test_an_unknown_502_keeps_its_contract(
    raw: str, flag: dict[str, bool], retry: bool, error: type[X402Error], kind: str, posts: int
) -> None:
    """What the resend of an unknown code answered before 0.118.2, unchanged."""
    client, keys = _facilitator(httpx.ReadTimeout, *[(502, {"error": raw, **flag}, {})] * 3)

    exc = settle(client, retry)

    assert type(exc) is error and one_key(keys, posts)
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == kind and not verdict.may_ask_new_payment
    assert verdict.error_code == (raw if error is FacilitatorError else None)


NAMED_HTTP: dict[str, Answer] = {
    "403 code": (403, {"error": CODE + REF}, {}),
    "409 code": (409, {"errorReason": CODE}, {}),
    "409 key conflict": (409, {"error": "idempotency_key_conflict"}, {}),
    "429 code": (429, {"error": "receipt_pending"}, {}),
    "502 code": (502, {"error": "receipt_pending" + REF}, {}),
    "502 a transaction": (502, {"error": "future_token", "transaction": TX}, {}),
    "502 the writer's reason": (
        502, {"error": "text", "reason": "forward_unconfirmed" + REF}, {}),
    "502 a payment id": (502, {
        "error": "future_token", "retryable": False, "paymentId": "0x" + "cd" * 8}, {}),
    "502 wording": (502, {"error": "authorization is used", "retryable": False}, {}),
    "502 a receipt without an outcome": (
        502,
        {"error": "future_token", "retryable": False, "receipt": _receipt("unknown", None, None)},
        {},
    ),
    "400 wording": (400, {"error": "authorization is used or canceled"}, {}),
}


@RETRY
@pytest.mark.parametrize("name", list(NAMED_HTTP))
def test_an_http_error_that_names_a_payment_replaces_the_timeout(name: str, retry: bool) -> None:
    answer = NAMED_HTTP[name]
    client, keys = _facilitator(httpx.ReadTimeout, answer, answer, answer)

    exc = settle(client, retry)

    assert isinstance(exc, FacilitatorError) and exc.status_code == answer[0]
    assert one_key(keys, 2)
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_UNCONFIRMED and not verdict.may_ask_new_payment
    assert verdict.transaction == answer[1].get("transaction")


@pytest.mark.parametrize(
    "answer",
    [
        (400, {"error": "contract_call_failed" + REF}, {}),
        (403, {"error": "future_token"}, {}),
        (429, {"error": "future_token"}, {}),
        (503, {"error": "text", "reason": "forward_failed"}, {}),
    ],
    ids=["400", "403", "429", "503 forward_failed"],
)
def test_an_http_error_that_names_no_payment_leaves_the_timeout(answer: Answer) -> None:
    client, keys = _facilitator(httpx.ReadTimeout, answer)

    exc = settle(client, retry=False)

    assert isinstance(exc, X402TimeoutError) and one_key(keys, 2)
    assert payment_failure_verdict(exc).kind == PAYMENT_TRANSIENT


# -- retry=True: a refusal after an attempt without a verdict --------------------

BLOCKED: Answer = (403, {"error": "Address blocked"}, {})
WITHOUT_A_VERDICT: dict[str, tuple[Any, type[X402Error], int | None]] = {
    "timeout": (httpx.ReadTimeout, X402TimeoutError, None),
    "transport": (httpx.ReadError, FacilitatorError, None),
    "202": (IN_FLIGHT, FacilitatorError, 202),
    "502": ((502, {"error": "text"}, {}), FacilitatorError, 502),
    "502 receipt": (
        (502, {"error": "text", "receipt": _receipt("unknown", None, None)}, {}),
        FacilitatorError, 502),
    "503 forward_failed": (
        (503, {"error": "text", "reason": "forward_failed"}, {}), FacilitatorError, 503),
}


@pytest.mark.parametrize("refusal", [*map(ok, REFUSED_200), BLOCKED], ids=lambda a: repr(a[1]))
@pytest.mark.parametrize("name", list(WITHOUT_A_VERDICT))
def test_a_refusal_does_not_replace_an_attempt_without_a_verdict(
    name: str, refusal: Answer
) -> None:
    """The first attempt may have settled, and the refusal may be its effect."""
    first, error, status = WITHOUT_A_VERDICT[name]
    client, keys = _facilitator(first, refusal, refusal)

    exc = settle(client, retry=True)

    assert type(exc) is error and getattr(exc, "status_code", None) == status
    # A timeout is resent once inside its own attempt.
    assert one_key(keys, 3 if name == "timeout" else 2)
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_TRANSIENT and not verdict.may_ask_new_payment
    # What the resend was refused for is still there to read.
    assert payment_failure_verdict(exc.__cause__).kind == PAYMENT_REJECTED


def test_a_refusal_two_attempts_later_does_not_replace_it_either() -> None:
    """A write that was not attempted settles nothing about the one before it."""
    not_sent: Answer = (503, {"error": "text", "reason": "holder_unknown"}, {})
    client, keys = _facilitator(httpx.ReadError, not_sent, ok(REFUSED_200[1]))

    exc = settle(client, retry=True)

    assert payment_failure_verdict(exc).kind == PAYMENT_TRANSIENT and one_key(keys, 3)


def test_a_refusal_after_a_write_that_was_not_attempted_is_a_rejection() -> None:
    not_sent: Answer = (503, {"error": "text", "reason": "holder_unknown"}, {})
    client, keys = _facilitator(not_sent, ok(REFUSED_200[1]))

    exc = settle(client, retry=True)

    assert isinstance(exc, PaymentSettlementError) and exc.error_reason == "insufficient_funds"
    assert payment_failure_verdict(exc).kind == PAYMENT_REJECTED and one_key(keys, 2)


@pytest.mark.parametrize("name", list(WITHOUT_A_VERDICT))
def test_a_rejected_receipt_replaces_an_attempt_without_a_verdict(name: str) -> None:
    """Under the binding of both attempts, it is how the payment ended."""
    body = {"success": False, "receipt": _receipt("rejected", None, None)}
    refusal: Answer = (200, body, {"Idempotent-Replayed": "true"})
    client, keys = _facilitator(WITHOUT_A_VERDICT[name][0], refusal, refusal)

    exc = settle(client, retry=True)

    assert isinstance(exc, PaymentSettlementError) and exc.receipt.status == "rejected"
    assert payment_failure_verdict(exc).kind == PAYMENT_REJECTED
    assert one_key(keys, 3 if name == "timeout" else 2)


def test_a_code_to_reconcile_replaces_an_attempt_without_a_verdict() -> None:
    client, keys = _facilitator(httpx.ReadError, ok({"success": False, "errorReason": CODE}))

    exc = settle(client, retry=True)

    assert isinstance(exc, PaymentSettlementError) and exc.error_reason == CODE
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED and one_key(keys, 2)


# -- a reason that is not text --------------------------------------------------


@pytest.mark.parametrize("reason", [{"code": CODE}, [CODE], 42, True, 0, False, [], {}], ids=repr)
@pytest.mark.parametrize("field", ["errorReason", "invalidReason"])
@pytest.mark.parametrize("padding", ["", "x" * 5000], ids=["whole", "cut"])
def test_a_reason_that_is_not_text_is_not_a_rejection(
    field: str, reason: Any, padding: str
) -> None:
    """Read from the whole body, not from the part the exception keeps."""
    body = {"isValid": False} if field == "invalidReason" else {"success": False}
    client, keys = _facilitator(ok({**body, field: reason, "message": padding}))

    exc = settle(client, retry=False)

    assert isinstance(exc, PaymentSettlementError) and one_key(keys, 1)
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_UNCONFIRMED and not verdict.may_ask_new_payment


@pytest.mark.parametrize(
    "fields",
    [
        {"errorReason": None}, {"errorReason": ""}, {"errorReason": " "},
        {"error": {"message": "insufficient funds"}}, {"errorReason": None, "error": 42},
        {"errorReason": 42, "error": "insufficient_funds"},
    ],
    ids=repr,
)
def test_an_absent_reason_or_a_code_next_to_it_is_a_rejection(fields: dict[str, Any]) -> None:
    client, _ = _facilitator(ok({"success": False, **fields}))
    assert payment_failure_verdict(settle(client, retry=False)).kind == PAYMENT_REJECTED
