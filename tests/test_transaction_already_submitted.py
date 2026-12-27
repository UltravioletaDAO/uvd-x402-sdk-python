"""``transaction_already_submitted`` on a settle: the payment may have moved.

The submission signal belongs to one purchase, even when an attempt fails
without a final verdict. Exercise the client with a fake facilitator.

What is pinned, against a fake facilitator and with no network:

* as ``200 success: false`` and as an HTTP error, with ``retry=True`` and with
  ``retry=False``: ``unconfirmed``, never a new payment, and the retry policy
  uses the same purchase key;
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
from tests.receipt_rail import PAYER, RECIPIENT, _receipt, x_payment
from tests.test_integrations_replay import PRICE
from tests.test_integrations_undelivered import VERIFIED, Answer, scripted  # noqa: F401
from uvd_x402_sdk import (
    PAYMENT_REJECTED,
    PAYMENT_UNCONFIRMED,
    X402Client,
    payment_failure_verdict,
    spent_nonce_evidence,
)
from uvd_x402_sdk.bindings import InMemoryBindingStore, process_payment_bound
from uvd_x402_sdk.exceptions import FacilitatorError, PaymentSettlementError, X402Error

CODE = "transaction_already_submitted"


def _not_settled(reason: str) -> Answer:
    return 200, {"success": False, "errorReason": reason, "network": "arc", "payer": PAYER,
                 "transaction": None}, {}


def _not_valid(reason: str) -> Answer:
    return 200, {"isValid": False, "invalidReason": reason, "payer": PAYER}, {}


def _http(status: int, code: str = CODE) -> Answer:
    return status, {"error": code}, {}


#: The answers of a ``/settle`` that carry the code, and how many settles the
#: client sends for each with ``retry=True``: only a 5xx is sent again.
SETTLE_ANSWERS: dict[str, tuple[Answer, int]] = {
    "200 success:false": (_not_settled(CODE), 1),
    "200 isValid:false": (_not_valid(CODE), 1),
    "400": (_http(400), 1),
    "403": (_http(403), 1),
    "409": (_http(409), 1),
    "500": (_http(500), 3),
    "502": (_http(502), 3),
    "503": (_http(503), 3),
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
    answer, attempts = SETTLE_ANSWERS[name]
    rail = scripted(settle=answer)

    _assert_unconfirmed(_settle(rail.url, retry))

    assert rail.calls == ["/settle"] * (attempts if retry else 1)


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


def _facilitator(*settles: Step, verify: Answer = VERIFIED) -> tuple[X402Client, list[str | None]]:
    """A client whose facilitator answers each ``/settle`` with the next step,
    and the ``Idempotency-Key`` of every one that arrived."""
    pending = list(settles)
    keys: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/verify":
            return httpx.Response(verify[0], json=verify[1])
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


_ATTEMPTS = [
    pytest.param([_http(503)], id="busy"),
    pytest.param([httpx.ReadTimeout, _not_settled(CODE)], id="check-business"),
    pytest.param([httpx.ReadTimeout, (200, {"success": 0, "error": CODE}, {})], id="check-zero"),
    pytest.param([httpx.ReadTimeout, _http(409)], id="check-http"),
    pytest.param([httpx.ReadTimeout, _not_valid(CODE)], id="check-revalidation"),
]


@pytest.mark.parametrize("retry", [False, True])
@pytest.mark.parametrize("steps", _ATTEMPTS)
@pytest.mark.parametrize("last", [_not_settled("invalid_signature"), _http(403, "denied")])
def test_submission_evidence_survives_a_refusal(
    steps: list[Step], last: Answer, retry: bool
) -> None:
    client, keys = _facilitator(*steps, last)
    payload = client.extract_payload(x_payment())

    _assert_unconfirmed(_raised(lambda: client.settle_payment(payload, PRICE, retry=retry)))

    assert len(keys) == len(steps) + int(retry)
    assert keys[0] and len(set(keys)) == 1


@pytest.mark.parametrize("steps", _ATTEMPTS)
def test_confirmation_resolves_an_earlier_submission(steps: list[Step]) -> None:
    confirmed = 200, {"success": True, "transaction": "0x1234"}, {"Idempotent-Replayed": "true"}
    client, keys = _facilitator(*steps, confirmed)
    response = client.settle_payment(client.extract_payload(x_payment()), PRICE, retry=True)
    assert response.success and response.transaction == "0x1234"
    assert response.idempotent_replayed and response.idempotency_key
    assert keys == [response.idempotency_key] * (len(steps) + 1)


def test_submission_is_scoped_to_one_handling() -> None:
    refusal = _not_settled("invalid_signature")
    client, keys = _facilitator(_http(503), httpx.ConnectError, refusal, refusal)
    payload = client.extract_payload(x_payment())
    _assert_unconfirmed(_raised(lambda: client.settle_payment(payload, PRICE, retry=True)))
    later = _raised(lambda: client.settle_payment(payload, PRICE))
    assert payment_failure_verdict(later).may_ask_new_payment
    assert len(set(keys[:3])) == 1 and keys[3] != keys[0]


@pytest.mark.parametrize("other", ["nonce_used", "transaction_submitted", "upstream_rpc_unavailable"])
def test_other_codes_keep_the_final_verdict(other: str) -> None:
    client, _ = _facilitator(_http(503, other), _not_settled("invalid_signature"))
    payload = client.extract_payload(x_payment())
    failure = _raised(lambda: client.settle_payment(payload, PRICE, retry=True))
    assert payment_failure_verdict(failure).kind == PAYMENT_REJECTED


@pytest.mark.parametrize("field", ["error", "reason", "errorReason", "invalidReason"])
@pytest.mark.parametrize("status", [200, 403, 503])
@pytest.mark.parametrize("verify", [True, False])
def test_structured_submission_code(field: str, status: int, verify: bool) -> None:
    body = {"isValid": False} if verify else {"success": False}
    answer = status, {**body, field: CODE}, {}
    client, keys = _facilitator(answer, verify=answer)
    payload = client.extract_payload(x_payment())
    if verify:
        exc = _raised(lambda: client.verify_payment(payload, PRICE))
        assert keys == []
    else:
        exc = _raised(lambda: client.settle_payment(payload, PRICE))
    _assert_unconfirmed(exc)
    if isinstance(exc, FacilitatorError):
        assert exc.safe_to_retry is False


@pytest.mark.parametrize("field", ["error", "reason", "errorReason", "invalidReason", "code"])
@pytest.mark.parametrize("value", [CODE, " TRANSACTION-ALREADY-SUBMITTED ", "transactionAlreadySubmitted"])
def test_submission_overrides_a_positive_retry_hint(field: str, value: str) -> None:
    client, _ = _facilitator((503, {field: value, "safeToRetry": True}, {}))
    result = client.try_settle_payment(client.extract_payload(x_payment()), PRICE)
    assert result["success"] is False and result["safe_to_retry"] is False


@pytest.mark.parametrize("body", [
    {"error": "transaction_submitted"}, {"errorReason": "nonce_used"},
    {"invalidReason": "already_settled"}, {"error": [CODE]}, {"error": None},
    {"message": CODE}, {"payer": CODE}, {"error": "0X" + CODE}, {"error": "tr\u0430nsaction_already_submitted"},
    {"error": "0x" + CODE}, {"error": "see " + CODE}, {"error": ""}, {"error": "  "},
])
def test_unrelated_fields_and_values_keep_their_retry_hint(body: dict[str, Any]) -> None:
    exc = FacilitatorError("x", status_code=503, response_body=json.dumps({**body, "safeToRetry": True}))
    assert exc.safe_to_retry is True
    assert spent_nonce_evidence(exc) != "structured"


@pytest.mark.parametrize("body", [
    {"error": "nonce_used"}, {"error": "transaction_submitted"}, {"message": CODE},
    {"payer": CODE}, {"error": [CODE]}, {"error": None}, {"error": "denied: " + CODE},
])
def test_failed_settle_only_extends_the_structured_verdict_for_submission(body: dict[str, Any]) -> None:
    client, _ = _facilitator((200, {"success": False, **body}, {}))
    payload = client.extract_payload(x_payment())
    exc = _raised(lambda: client.settle_payment(payload, PRICE))
    assert payment_failure_verdict(exc).kind == PAYMENT_REJECTED


def test_a_business_failure_exposes_submission_to_the_non_raising_api() -> None:
    client, _ = _facilitator((200, {"success": False, "error": CODE}, {}))
    result = client.try_settle_payment(client.extract_payload(x_payment()), PRICE)
    assert result["safe_to_retry"] is False and result["error_code"] == CODE


def test_a_neighbour_keeps_the_existing_nested_comparison() -> None:
    exc = FacilitatorError("x", status_code=403, response_body=json.dumps({"error": ["already_settled"]}))
    assert spent_nonce_evidence(exc) == "structured"


@pytest.mark.parametrize("field", ["code", "invalidReason", "errorReason"])
def test_nested_http_code_and_verdict_agree(field: str) -> None:
    client, _ = _facilitator((503, {"issues": [{field: CODE}], "safeToRetry": True}, {}))
    payload = client.extract_payload(x_payment())
    exc = _raised(lambda: client.settle_payment(payload, PRICE))
    _assert_unconfirmed(exc)
    assert isinstance(exc, FacilitatorError) and exc.safe_to_retry is False


def test_a_failed_settle_preserves_a_later_transaction() -> None:
    refusal = 200, {"success": False, "transaction": "0x1234"}, {}
    client, _ = _facilitator(_http(503), refusal)
    payload = client.extract_payload(x_payment())
    exc = _raised(lambda: client.settle_payment(payload, PRICE, retry=True))
    verdict = payment_failure_verdict(exc)
    assert verdict.transaction == "0x1234" and not verdict.may_ask_new_payment


def test_a_transaction_is_available_for_reconciliation() -> None:
    failure = 503, {"transaction": "0x1234", "paymentId": "abc"}, {}
    client, _ = _facilitator(_http(503), failure)
    result = client.try_settle_payment(client.extract_payload(x_payment()), PRICE, retry=True)
    assert result["tx_hash"] == "0x1234" and result["payment_id"] == "abc"
    assert result["safe_to_retry"] is False


def test_a_revalidation_keeps_the_receipt_for_reconciliation() -> None:
    receipt = _receipt("pending", None, None)
    check = 200, {"isValid": False, "invalidReason": CODE, "receipt": receipt}, {}
    client, _ = _facilitator(httpx.ReadTimeout, check)
    payload = client.extract_payload(x_payment())
    exc = _raised(lambda: client.settle_payment(payload, PRICE))
    _assert_unconfirmed(exc)
    assert exc.receipt is not None and exc.receipt.status == "pending"


def test_submission_survives_invalid_optional_metadata() -> None:
    check = 200, {"success": False, "error": CODE, "message": {}}, {}
    client, _ = _facilitator(httpx.ReadTimeout, check)
    payload = client.extract_payload(x_payment())
    _assert_unconfirmed(_raised(lambda: client.settle_payment(payload, PRICE)))


def test_fallback_does_not_override_an_explicit_success() -> None:
    success = 200, {"success": True, "error": CODE, "transaction": "0x5678"}, {}
    client, keys = _facilitator(httpx.ReadTimeout, success)
    result = client.settle_payment(client.extract_payload(x_payment()), PRICE)
    assert result.transaction == "0x5678" and keys == [result.idempotency_key] * 2


def test_an_unreadable_answer_cannot_clear_submission_evidence() -> None:
    client, _ = _facilitator(_http(503), (200, {}, {}))
    payload = client.extract_payload(x_payment())
    _assert_unconfirmed(_raised(lambda: client.settle_payment(payload, PRICE, retry=True)))


def test_a_check_keeps_facilitator_metadata_private() -> None:
    check = 409, {"errorReason": CODE, "operatorId": "private-operator"}, {}
    client, _ = _facilitator(httpx.ReadTimeout, check)
    payload = client.extract_payload(x_payment())
    exc = _raised(lambda: client.settle_payment(payload, PRICE))
    _assert_unconfirmed(exc)
    assert "private-operator" not in json.dumps(payment_failure_verdict(exc).body)


def test_the_broadcast_path_keeps_internal_metadata_private() -> None:
    failure = 503, {"error": CODE, "operatorId": "private-operator", "transaction": "0x1234"}, {}
    client, _ = _facilitator(failure)
    payload = client.extract_payload(x_payment())
    exc = _raised(lambda: client.settle_payment(payload, PRICE))
    verdict = payment_failure_verdict(exc)
    assert verdict.transaction == "0x1234" and not verdict.may_ask_new_payment
    assert "private-operator" not in json.dumps(verdict.body)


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
