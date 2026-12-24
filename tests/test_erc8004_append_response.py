"""``Erc8004Client.append_response`` sends nothing and names the signed methods.

It never worked: ``POST /feedback/response`` requires ``clientAddress`` (x402-rs
``src/erc8004/types.rs``, ``AppendResponseRequest``) and the method has no
parameter for it, so the facilitator answered 400 to every call. The double below
answers what the facilitator answers, so a call that still leaves shows up twice:
in ``sent`` and in the ``error`` text.
"""

import ast
import inspect
import json
import re
import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from eth_account import Account
from eth_account.messages import encode_typed_data

from uvd_x402_sdk.erc8004 import Erc8004Client, FeedbackResponse
from uvd_x402_sdk.reputation import RELAY_DELEGATES

ROOT = Path(__file__).resolve().parent.parent

#: The TypeScript SDK's appendResponse carries the same text with its own method
#: names. Written out here, not imported: a change of the text has to change this
#: line too.
MESSAGE = (
    "append_response is deprecated and never worked: the facilitator requires a signed "
    "response. Use prepare_relayed_response and submit_relayed_response instead."
)

SIGNED = ("prepare_relayed_response", "submit_relayed_response")

#: Every way an existing caller can write the call.
CALLS: dict[str, tuple[tuple, dict[str, Any]]] = {
    "positional": (("base", 42, 1, "thanks"), {}),
    "keywords": (
        (), {"network": "base", "agent_id": 42, "feedback_index": 1, "response_text": "thanks"}
    ),
    "every-option": (
        ("base", 42, 1, "thanks"),
        {"response_uri": "ipfs://r", "seal_hash": "0x" + "ab" * 32, "x402_version": 2},
    ),
    "caip2": (("eip155:8453", 42, 1, "thanks"), {}),
    "solana": (("solana", "8oo4dC4JvBLwy5", 0, "gracias, señor"), {"seal_hash": "ab" * 32}),
    "empty": (("base", 0, 0, ""), {"response_uri": ""}),
}


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    """Every request any httpx client tries to send, answered as the facilitator does."""
    requests: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        body = json.loads(request.content or b"{}")
        if "clientAddress" not in body:
            error = "Invalid request format: missing field `clientAddress`"
            return httpx.Response(400, json={"success": False, "error": error}, request=request)
        return httpx.Response(
            200, json={"success": True, "network": body["network"]}, request=request
        )

    async def send(self: httpx.AsyncClient, request: httpx.Request, **_: Any) -> httpx.Response:
        return answer(request)

    def send_sync(self: httpx.Client, request: httpx.Request, **_: Any) -> httpx.Response:
        return answer(request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    monkeypatch.setattr(httpx.Client, "send", send_sync)
    return requests


@pytest.mark.filterwarnings("ignore:append_response is deprecated:DeprecationWarning")
@pytest.mark.parametrize("call", list(CALLS))
async def test_append_response_sends_nothing_and_names_the_signed_methods(sent, call):
    args, kwargs = CALLS[call]
    async with Erc8004Client(base_url="https://facilitator.example") as client:
        result = await client.append_response(*args, **kwargs)

    assert sent == []
    assert isinstance(result, FeedbackResponse)
    assert result.success is False
    assert result.error == MESSAGE
    assert all(name in result.error for name in SIGNED)
    # The caller's spelling, as in every other failed write.
    assert result.network == (args[0] if args else kwargs["network"])
    # No HTTP answer to report: nothing was sent.
    assert result.status_code is None and result.retry_after is None
    assert result.transaction is None


async def test_append_response_warns_at_the_line_that_calls_it(sent):
    client = Erc8004Client()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        await client.append_response("base", 42, 1, "thanks")

    (warning,) = [w for w in caught if "append_response" in str(w.message)]
    assert warning.category is DeprecationWarning
    assert str(warning.message) == MESSAGE
    assert Path(warning.filename) == Path(__file__)
    assert sent == []


async def test_with_warnings_as_errors_it_still_sends_nothing(sent):
    client = Erc8004Client()
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        with pytest.raises(DeprecationWarning, match=re.escape(MESSAGE)):
            await client.append_response("base", 42, 1, "thanks")
    assert sent == []


def test_the_signature_an_existing_caller_uses_did_not_change():
    method = Erc8004Client.append_response
    assert inspect.iscoroutinefunction(method)
    kinds = {name: p.kind.name for name, p in inspect.signature(method).parameters.items()}
    assert kinds == {
        "self": "POSITIONAL_OR_KEYWORD",
        "network": "POSITIONAL_OR_KEYWORD",
        "agent_id": "POSITIONAL_OR_KEYWORD",
        "feedback_index": "POSITIONAL_OR_KEYWORD",
        "response_text": "POSITIONAL_OR_KEYWORD",
        "response_uri": "KEYWORD_ONLY",
        "seal_hash": "KEYWORD_ONLY",
        "x402_version": "KEYWORD_ONLY",
    }


@pytest.mark.parametrize("name", SIGNED)
async def test_the_methods_the_message_names_exist_and_carry_client_address(sent, name):
    signed = {"deadline": 1, "nonce": "0x01", "signature": "0x02"}
    kwargs = signed if name.startswith("submit") else {}
    rater = "0x" + "11" * 20

    result = await getattr(Erc8004Client(), name)(
        "base", 42, "0x" + "22" * 20, rater, 1, "ipfs://r", **kwargs
    )

    assert result.success is True
    (request,) = sent
    assert json.loads(request.content)["clientAddress"] == rater


# -- What the README and the examples tell people to call


def test_neither_the_readme_nor_an_example_calls_append_response():
    examples = list((ROOT / "examples").rglob("*.py"))
    assert examples
    calling = [
        path.name
        for path in (ROOT / "README.md", *examples)
        if re.search(r"\.append_response\(", path.read_text(encoding="utf-8"))
    ]
    assert calling == []


# -- The README's response example, run as printed against a facilitator that may lie

ACCOUNT = Account.from_key("0x" + "11" * 32)
RATER = Account.from_key("0x" + "22" * 32).address
STRANGER = Account.from_key("0x" + "33" * 32).address


def _response_typed_data(body: dict[str, Any]) -> dict[str, Any]:
    """x402-rs ``relay_v4.rs::append_response_typed_data``."""
    fields = [
        ("registry", "address"), ("agentId", "uint256"), ("clientAddress", "address"),
        ("feedbackIndex", "uint64"), ("responseURI", "string"), ("responseHash", "bytes32"),
        ("deadline", "uint256"), ("nonce", "bytes32"),
    ]
    return {
        "domain": {
            "name": "FeedbackDelegate", "version": "1", "chainId": 8453,
            "verifyingContract": body["responder"],
        },
        "primaryType": "RelayedAppendResponse",
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "RelayedAppendResponse": [{"name": n, "type": t} for n, t in fields],
        },
        "message": {
            "registry": "0x8004BAa17C55a88189AE136b182e5fdA19dE9b63",
            "agentId": str(body["agentId"]),
            "clientAddress": body["clientAddress"],
            "feedbackIndex": str(body["feedbackIndex"]),
            "responseURI": body["responseUri"],
            "responseHash": "0x" + "00" * 32,
            "deadline": "1786400000",
            "nonce": "0x" + "44" * 32,
        },
    }


def _permit(answer: dict[str, Any]) -> None:
    """Every USDC of the responder, for a stranger."""
    fields = [
        ("owner", "address"), ("spender", "address"), ("value", "uint256"),
        ("nonce", "uint256"), ("deadline", "uint256"),
    ]
    typed = answer["typedData"]
    typed["domain"].update(
        name="USD Coin", version="2",
        verifyingContract="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    )
    typed["primaryType"] = "Permit"
    typed["types"]["Permit"] = [{"name": n, "type": t} for n, t in fields]
    del typed["types"]["RelayedAppendResponse"]
    typed["message"].update(
        owner=ACCOUNT.address, spender=STRANGER, value=str(2**256 - 1), nonce="0"
    )


def _domain(**changes: Any) -> Callable[[dict[str, Any]], None]:
    return lambda answer: answer["typedData"]["domain"].update(changes)


def _message(**changes: Any) -> Callable[[dict[str, Any]], None]:
    return lambda answer: answer["typedData"]["message"].update(changes)


#: What a wrong facilitator may answer to `prepare`; the example signs none of them.
LIES: dict[str, Callable[[dict[str, Any]], None]] = {
    "a-permit": _permit,
    "another-type": lambda answer: answer["typedData"].update(primaryType="Permit"),
    "another-chain": _domain(chainId=1),
    "another-account": _domain(verifyingContract=STRANGER),
    "another-agent": _message(agentId="1"),
    "another-client": _message(clientAddress=STRANGER),
    "another-index": _message(feedbackIndex="2"),
    "another-uri": _message(responseURI="ipfs://QmSomethingElse"),
    "a-hash-nobody-asked-for": _message(responseHash="0x" + "66" * 32),
    "a-signature-for-ever": _message(deadline=str(2**256 - 1)),
}


class _Facilitator:
    """Answers the two routes of the pair and keeps the bodies it got."""

    def __init__(self, change: Callable[[dict[str, Any]], None] = lambda _: None) -> None:
        self.change = change
        self.prepared: list[dict[str, Any]] = []
        self.submitted: list[dict[str, Any]] = []

    def answer(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        if path == "/feedback/response/evm/submit":
            self.submitted.append(body)
            return {"success": True, "network": body["network"]}
        assert path == "/feedback/response/evm/prepare"
        self.prepared.append(body)
        answer = {
            "success": True, "network": body["network"], "chainId": 8453,
            "delegate": RELAY_DELEGATES[8453], "digest": "0x" + "55" * 32,
            "typedData": _response_typed_data(body), "deadline": 1786400000,
            "nonce": "0x" + "44" * 32, "delegated": False, "accountNonce": 7,
        }
        self.change(answer)
        return answer


async def _run_the_example(monkeypatch: pytest.MonkeyPatch, facilitator: _Facilitator) -> Any:
    """Runs the README's block as printed; returns its ``result``."""

    async def send(self: httpx.AsyncClient, request: httpx.Request, **_: Any) -> httpx.Response:
        answer = facilitator.answer(request.url.path, json.loads(request.content))
        return httpx.Response(200, json=answer, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    (block,) = [
        b for b in re.findall(r"^```python\n(.*?)^```", readme, re.M | re.S)
        if ".prepare_relayed_response(" in b
    ]
    variables = {
        "responder_address": ACCOUNT.address, "responder_key": ACCOUNT.key, "rater_address": RATER
    }
    await eval(compile(block, "README.md", "exec", ast.PyCF_ALLOW_TOP_LEVEL_AWAIT), variables)
    return variables["result"]


async def test_the_readme_example_signs_the_response_it_asked_for(monkeypatch):
    facilitator = _Facilitator()
    result = await _run_the_example(monkeypatch, facilitator)

    (asked,), (body,) = facilitator.prepared, facilitator.submitted
    assert result.success is True
    assert {field: body[field] for field in asked} == asked
    assert (body["deadline"], body["nonce"]) == (1786400000, "0x" + "44" * 32)
    message = encode_typed_data(full_message=_response_typed_data(asked))
    signature = bytes.fromhex(body["signature"])
    assert Account.recover_message(message, signature=signature) == ACCOUNT.address


async def test_the_readme_example_delegates_only_to_the_known_delegate(monkeypatch):
    facilitator = _Facilitator(lambda answer: answer.update(delegate=STRANGER, chainId=0))
    await _run_the_example(monkeypatch, facilitator)

    known = {"chainId": 8453, "address": RELAY_DELEGATES[8453], "nonce": 7}
    signed = Account.sign_authorization(known, ACCOUNT.key)
    (body,) = facilitator.submitted
    assert body["authorization"] == {
        **known, "yParity": signed.y_parity, "r": f"0x{signed.r:064x}", "s": f"0x{signed.s:064x}"
    }


async def test_the_readme_example_signs_no_delegation_for_a_delegated_account(monkeypatch):
    facilitator = _Facilitator(lambda answer: answer.update(delegated=True))
    await _run_the_example(monkeypatch, facilitator)
    (body,) = facilitator.submitted
    assert "authorization" not in body


@pytest.mark.parametrize("lie", list(LIES))
async def test_the_readme_example_signs_nothing_it_did_not_ask_for(monkeypatch, lie):
    signed: list[str] = []
    for name in ("sign_message", "sign_authorization"):
        monkeypatch.setattr(Account, name, lambda *a, _name=name, **k: signed.append(_name))

    facilitator = _Facilitator(LIES[lie])
    with pytest.raises(RuntimeError, match="asks to sign something else"):
        await _run_the_example(monkeypatch, facilitator)

    assert len(facilitator.prepared) == 1
    assert signed == [] and facilitator.submitted == []
