"""``transaction_already_submitted`` on a settle: the payment may have moved.

A facilitator answers it when an earlier settle already took the same signed
transaction. This settle sent nothing and the answer names no transaction, so
the code is all there is to read. Read as a rejection, the seller asks the buyer
to sign a second payment for one that may already be in.

What is pinned, against a fake facilitator and with no network:

* as ``200 success: false`` and as an HTTP error, with ``retry=True`` and with
  ``retry=False``: ``unconfirmed``, never a new payment, and the retry policy
  sends exactly what it sent before;
* the same code from ``/verify`` and from the settle's own re-validation;
* the spellings the comparison normalises, and the look-alikes it must not take;
* the paths where the code arrives after an attempt that gave no verdict;
* the mutations: without its entry in each list, the code reads as before.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Union

import httpx
import pytest

import uvd_x402_sdk.client as client_module
import uvd_x402_sdk.exceptions as exceptions_module
from tests.receipt_rail import PAYER, RECIPIENT, x_payment
from tests.test_integrations_replay import PRICE
from tests.test_integrations_undelivered import VERIFIED, Answer, scripted  # noqa: F401
from uvd_x402_sdk import (
    PAYMENT_REJECTED,
    PAYMENT_TRANSIENT,
    PAYMENT_UNCONFIRMED,
    X402Client,
    payment_failure_verdict,
    spent_nonce_evidence,
)
from uvd_x402_sdk.bindings import InMemoryBindingStore, process_payment_bound
from uvd_x402_sdk.exceptions import FacilitatorError, PaymentSettlementError, X402Error
from uvd_x402_sdk.exceptions import TimeoutError as X402TimeoutError

CODE = "transaction_already_submitted"


def _not_settled(reason: str) -> Answer:
    return 200, {"success": False, "errorReason": reason, "network": "arc", "payer": PAYER,
                 "transaction": None}, {}


def _not_valid(reason: str) -> Answer:
    return 200, {"isValid": False, "invalidReason": reason, "payer": PAYER}, {}


def _http(status: int, code: str = CODE) -> Answer:
    return status, {"error": code}, {}


#: The answers of a ``/settle`` that carry the code.
SETTLE_ANSWERS: dict[str, Answer] = {
    "200 success:false": _not_settled(CODE),
    "200 isValid:false": _not_valid(CODE),
    "400": _http(400),
    "403": _http(403),
    "409": _http(409),
    "500": _http(500),
    "502": _http(502),
    "503": _http(503),
}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module.time, "sleep", lambda seconds: None)


def _raised(call: Callable[[], Any]) -> X402Error:
    with pytest.raises(X402Error) as caught:
        call()
    return caught.value


def _settle(url: str, retry: bool) -> X402Error:
    client = X402Client(recipient_address=RECIPIENT, facilitator_url=url)
    payload = client.extract_payload(x_payment())
    return _raised(lambda: client.settle_payment(payload, PRICE, retry=retry))


def _assert_unconfirmed(exc: X402Error) -> None:
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_UNCONFIRMED
    assert verdict.may_have_moved and not verdict.may_ask_new_payment
    assert verdict.transaction is None
    assert spent_nonce_evidence(exc) == "structured"
    answer = client_module._undelivered_response(exc)
    assert answer is not None
    status, body, headers = answer
    assert status == 409
    assert body["reason"] == CODE
    assert body["retryable"] is False and body["safeToReplay"] is False
    assert "do not sign another" in body["message"]
    assert "Retry-After" not in headers


@pytest.mark.parametrize("retry", [False, True], ids=["retry=False", "retry=True"])
@pytest.mark.parametrize("name", list(SETTLE_ANSWERS))
def test_a_settle_that_answers_it_is_unconfirmed(
    scripted, name: str, retry: bool  # noqa: F811
) -> None:
    rail = scripted(settle=SETTLE_ANSWERS[name])

    _assert_unconfirmed(_settle(rail.url, retry))

    assert rail.calls == ["/settle"]


@pytest.mark.parametrize(
    "answer", [_not_valid(CODE), _http(400), _http(409)], ids=["200 isValid:false", "400", "409"]
)
def test_a_verify_that_answers_it_is_unconfirmed(scripted, answer: Answer) -> None:  # noqa: F811
    rail = scripted(verify=answer)
    client = X402Client(recipient_address=RECIPIENT, facilitator_url=rail.url)

    _assert_unconfirmed(_raised(lambda: client.process_payment(x_payment(), PRICE)))

    assert rail.calls == ["/verify"]


@pytest.mark.parametrize("status", [400, 409, 500, 502, 503])
def test_an_http_error_with_it_says_the_payment_may_be_in(
    scripted, status: int  # noqa: F811
) -> None:
    """``safe_to_retry`` reads its own list (``SETTLE_MAY_HAVE_SENT_ERRORS``)."""
    rail = scripted(settle=_http(status))
    client = X402Client(recipient_address=RECIPIENT, facilitator_url=rail.url)

    result = client.try_settle_payment(client.extract_payload(x_payment()), PRICE)

    assert result["success"] is False and result["tx_hash"] is None
    assert result["error_code"] == CODE
    assert result["safe_to_retry"] is False


# -- how the code is compared ---------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        CODE,
        "TRANSACTION_ALREADY_SUBMITTED",
        "transaction-already-submitted",
        "transactionAlreadySubmitted",
        "TransactionAlreadySubmitted",
        "Transaction already submitted",
        "transaction.already.submitted",
        f"  {CODE}\n",
    ],
)
def test_the_spellings_the_comparison_normalises(code: str) -> None:
    exc = PaymentSettlementError("not settled", network="arc", reason=code)
    assert spent_nonce_evidence(exc) == "structured"
    assert payment_failure_verdict(exc).kind == PAYMENT_UNCONFIRMED


@pytest.mark.parametrize(
    "code",
    [
        "transaction_submitted",
        "transaction_not_submitted",
        "already_submitted",
        "submitted",
        "transaction_already_submitted_twice",
        "not_transaction_already_submitted",
        "transactions_already_submitted",
        "transaction_already_expired",
        "transactlon_already_submitted",
        # Another script's look-alike letter: dropped, not folded into "a".
        "tr\u0430nsaction_already_submitted",
        "the signed transaction_already_submitted code",
        "",
    ],
)
def test_a_code_that_only_looks_like_it_is_still_a_rejection(code: str) -> None:
    exc = PaymentSettlementError("not settled", network="arc", reason=code)
    assert spent_nonce_evidence(exc) is None
    assert payment_failure_verdict(exc).kind == PAYMENT_REJECTED


# -- after an attempt that gave no verdict ----------------------------------------

Step = Union[Answer, type[Exception]]


def _facilitator(*settles: Step) -> tuple[X402Client, list[str | None]]:
    """A client whose facilitator answers each ``/settle`` with the next step,
    and the ``Idempotency-Key`` of every one that arrived."""
    pending = list(settles)
    keys: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/verify":
            return httpx.Response(200, json=VERIFIED[1])
        keys.append(request.headers.get("Idempotency-Key"))
        step = pending.pop(0)
        if isinstance(step, type):
            raise step("no answer", request=request)  # type: ignore[call-arg]
        status, body, headers = step
        return httpx.Response(status, json=body, headers=headers)

    client = X402Client(
        recipient_address=RECIPIENT,
        facilitator_url="http://facilitator.invalid",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    return client, keys


@pytest.mark.parametrize(
    "first", [_http(502, "upstream_rpc_unavailable"), httpx.ConnectError],
    ids=["502", "no connection"],
)
def test_the_retry_that_meets_it_does_not_turn_the_payment_into_a_rejection(first: Step) -> None:
    client, keys = _facilitator(first, _not_settled(CODE))
    payload = client.extract_payload(x_payment())

    _assert_unconfirmed(_raised(lambda: client.settle_payment(payload, PRICE, retry=True)))

    assert len(keys) == 2 and keys[0] is not None and len(set(keys)) == 1


def test_a_timeout_whose_check_meets_it_never_asks_for_a_new_payment() -> None:
    """The resend after a timeout reads only a success or a payment in flight,
    so the timeout stands: the same payment later, not another one."""
    client, keys = _facilitator(httpx.ReadTimeout, _not_settled(CODE))
    payload = client.extract_payload(x_payment())

    exc = _raised(lambda: client.settle_payment(payload, PRICE))

    assert isinstance(exc, X402TimeoutError) and len(keys) == 2
    verdict = payment_failure_verdict(exc)
    assert verdict.kind == PAYMENT_TRANSIENT and not verdict.may_ask_new_payment


def test_a_timeout_then_a_retry_that_meets_it_is_unconfirmed() -> None:
    again = _not_settled(CODE)
    client, keys = _facilitator(httpx.ReadTimeout, again, again)
    payload = client.extract_payload(x_payment())

    _assert_unconfirmed(_raised(lambda: client.settle_payment(payload, PRICE, retry=True)))

    assert len(keys) == 3 and len(set(keys)) == 1


@pytest.mark.parametrize("code, attempts", [("receipt_pending (ref: example)", 2), ("future_token", 3)])
@pytest.mark.parametrize("retry", [False, True])
def test_a_timeout_preserves_the_retry_verdict_of_the_follow_up(code: str, attempts: int, retry: bool) -> None:
    refusal = _http(502, code)
    reply = refusal if attempts == 2 else (200, {"success": True, "network": "base"}, {})
    client, keys = _facilitator(httpx.ReadTimeout, refusal, reply, reply)
    payload = client.extract_payload(x_payment())

    if attempts == 2:
        exc = _raised(lambda: client.settle_payment(payload, PRICE, retry=retry))
        verdict = payment_failure_verdict(exc)
        assert verdict.kind == PAYMENT_UNCONFIRMED and verdict.error_code == code
    elif retry:
        assert client.settle_payment(payload, PRICE, retry=True).success
    else:
        with pytest.raises(X402TimeoutError):
            client.settle_payment(payload, PRICE, retry=False)
    assert len(keys) == (attempts if retry else 2) and keys[0] is not None and len(set(keys)) == 1


def test_with_a_binding_store_neither_presentation_is_a_rejection() -> None:
    again = _not_settled(CODE)
    client, keys = _facilitator(again, again)
    store = InMemoryBindingStore()

    for _ in range(2):
        _assert_unconfirmed(_raised(
            lambda: process_payment_bound(client, store, x_payment(), PRICE, "GET /report")
        ))

    assert len(keys) == 2 and len(set(keys)) == 1


# -- the mutations: without its entry, each list reads the code as before ---------


@pytest.mark.parametrize("retry", [False, True], ids=["retry=False", "retry=True"])
def test_without_its_entry_the_seller_asks_for_another_payment(
    scripted, monkeypatch, retry: bool  # noqa: F811
) -> None:
    codes = client_module._SPENT_NONCE_CODES
    monkeypatch.setattr(
        client_module, "_SPENT_NONCE_CODES", codes - {client_module._normalised_code(CODE)}
    )

    exc = _settle(scripted(settle=_not_settled(CODE)).url, retry)

    assert payment_failure_verdict(exc).may_ask_new_payment
    assert client_module._undelivered_response(exc) is None


def test_without_its_entry_safe_to_retry_says_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    def verdict() -> bool | None:
        body = json.dumps({"error": CODE})
        return FacilitatorError("x", status_code=409, response_body=body).safe_to_retry

    assert verdict() is False
    errors = exceptions_module.SETTLE_MAY_HAVE_SENT_ERRORS
    monkeypatch.setattr(exceptions_module, "SETTLE_MAY_HAVE_SENT_ERRORS", errors - {CODE})
    assert verdict() is None
