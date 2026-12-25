"""The recipient of an EVM payment is read as the TypeScript SDK reads it.

``uvd_x402_sdk.evm_address.normalize_evm_address`` is the one reading: the
EIP-55 form of the address, or ``ValueError`` when its checksum is wrong,
before anything is signed. What the TypeScript SDK does with the same payment
is in ``tests/fixtures/exact-payment.json``, recorded from it by
``scripts/exact_payment_vectors.mjs`` and never edited by hand.

* ``TestTheReading``: the function alone, with the verdicts of
  ``ethers.getAddress`` and the checksum of ``eth_utils``.
* ``TestTheSamePaymentAsTypeScript``: the header, byte for byte, per network.
* ``TestEveryPathThatSigns``: a wrong checksum signs nothing on any of them.
* ``TestTheOtherFamilies``: one test per non-EVM family; nothing moved there.
* ``TestTheWindowDidNotMove`` and ``TestWhatStaysAsItWas``.
* ``TestGuardMutations``: each guard removed from the source, its case goes through.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import subprocess
import sys
import textwrap
import time
from decimal import Decimal
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest

from uvd_x402_sdk import client as client_module
from uvd_x402_sdk import evm_address
from uvd_x402_sdk import wallet as wallet_module
from uvd_x402_sdk.client import X402Client
from uvd_x402_sdk.escrow_contracts import ESCROW_CONTRACTS, ESCROW_OPERATORS
from uvd_x402_sdk.evm_address import normalize_evm_address
from uvd_x402_sdk.exceptions import UnsupportedNetworkError
from uvd_x402_sdk.models import PaymentPayload
from uvd_x402_sdk.networks import get_network, get_supported_network_names
from uvd_x402_sdk.networks.base import NetworkType

pytest.importorskip("eth_account")

from uvd_x402_sdk import escrow_signing as es  # noqa: E402
from uvd_x402_sdk.wallet import EnvKeyAdapter, OWSWalletAdapter  # noqa: E402

from .ows_double import FakeOws  # noqa: E402
from .test_escrow_signing_registry import PAYER, WORKER, _Wallet, config, table_block  # noqa: E402

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "exact-payment.json").read_text(encoding="utf-8")
)
RECIPIENT: str = VECTORS["recipient"]
SPELLINGS = {s["id"]: s for s in VECTORS["spellings"]}
WRONG: str = SPELLINGS["one letter in the wrong case"]["input"]
#: The fixture's public test key and nonce, built here so no file carries them.
KEY = "0x" + "11" * 32
NONCE = bytes([0x22]) * 32
EVM_NETWORKS = [
    name
    for name in get_supported_network_names()
    if get_network(name).network_type == NetworkType.EVM
]


@pytest.fixture
def pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    """The clock and the nonce the vectors were recorded with."""
    monkeypatch.setattr(time, "time", lambda: float(VECTORS["now"]))
    for module in (client_module, wallet_module):
        monkeypatch.setattr(module.os, "urandom", lambda size: NONCE[:size])


def buyer(network: str = "base", module: Any = client_module) -> X402Client:
    client = module.X402Client(recipient_evm=RECIPIENT, verify_facilitator_support=False)
    client.connect_with_private_key(KEY, chain_name=network)
    return client


def header_of(
    pay_to: Any, network: str = "base", module: Any = client_module, **kwargs: Any
) -> str:
    return buyer(network, module).create_authorization(
        pay_to, Decimal(VECTORS["amount"]), chain_name=network, **kwargs
    )


def decoded(header: str) -> dict[str, Any]:
    return json.loads(base64.b64decode(header))


class TestTheReading:
    @pytest.mark.parametrize("spelling", SPELLINGS.values(), ids=SPELLINGS)
    def test_the_verdict_is_ethers_get_address(self, spelling):
        """``sign_eip3009`` of the vectors is ``ethers.getAddress`` alone."""
        if spelling["id"] == "icap":
            # The one string ethers reads and this does not: no payment uses it.
            assert spelling["sign_eip3009"]["verdict"] == "sign"
            with pytest.raises(ValueError, match="is not an EVM address"):
                normalize_evm_address(spelling["input"])
        elif spelling["sign_eip3009"]["verdict"] == "sign":
            assert normalize_evm_address(spelling["input"]) == spelling["sign_eip3009"]["to"]
        else:
            with pytest.raises(ValueError):
                normalize_evm_address(spelling["input"])

    @pytest.mark.parametrize(
        "address",
        [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ],
    )
    def test_the_examples_of_eip_55(self, address):
        for spelling in (address, address.lower(), "0x" + address[2:].upper()):
            assert normalize_evm_address(spelling) == address

    def test_the_checksum_is_eth_utils_s(self):
        from eth_utils import keccak, to_checksum_address

        for seed in range(500):
            address = "0x" + keccak(seed.to_bytes(4, "big"))[-20:].hex()
            assert normalize_evm_address(address) == to_checksum_address(address)

    def test_keccak_is_eth_utils_s_up_to_one_block(self):
        from eth_utils import keccak

        for size in range(136):
            message = bytes((7 * i + size) % 256 for i in range(size))
            assert evm_address._keccak256(message) == keccak(message), size
        with pytest.raises(ValueError, match="less than one block"):
            evm_address._keccak256(b"\x00" * 136)

    def test_changing_the_case_of_any_letter_is_refused(self):
        letters = [i for i in range(2, 42) if RECIPIENT[i].isalpha()]
        assert len(letters) > 10
        for i in letters:
            wrong = RECIPIENT[:i] + RECIPIENT[i].swapcase() + RECIPIENT[i + 1 :]
            with pytest.raises(ValueError, match="wrong EIP-55 checksum"):
                normalize_evm_address(wrong)

    @pytest.mark.parametrize(
        "value", [None, 0, 1.5, True, bytes(20), bytearray(20), [RECIPIENT], {}]
    )
    def test_what_is_not_a_string_is_refused(self, value):
        with pytest.raises(ValueError, match=f"of type {type(value).__name__} is not an EVM"):
            normalize_evm_address(value)

    @pytest.mark.parametrize("space", ["\n", "\r\n", "\t", " ", "\u00a0", "\u200b", "\x00"])
    def test_whitespace_is_refused_on_either_side_and_never_trimmed(self, space):
        for value in (RECIPIENT + space, space + RECIPIENT, RECIPIENT.lower() + space):
            with pytest.raises(ValueError, match="is not an EVM address"):
                normalize_evm_address(value)

    def test_the_message_names_the_field_and_the_wrong_address(self):
        with pytest.raises(ValueError) as caught:
            normalize_evm_address(WRONG, "pay_to")
        assert str(caught.value).startswith(f"pay_to {WRONG} has a wrong EIP-55 checksum")

    @pytest.mark.parametrize("prefix", ["0x", ""])
    def test_a_private_key_in_the_wrong_field_is_never_shown_whole(self, prefix):
        secret = prefix + "7c" * 32
        with pytest.raises(ValueError) as caught:
            normalize_evm_address(secret)
        assert secret[:8] in str(caught.value)
        assert secret[:9] not in str(caught.value)

    def test_every_address_of_the_sdk_s_tables_is_accepted(self):
        """A row with a wrong checksum would refuse every payment of its chain."""
        rows = [a for row in ESCROW_CONTRACTS.values() for a in row.values()]
        rows += ESCROW_OPERATORS.values()
        for name in EVM_NETWORKS:
            network = get_network(name)
            rows += [network.usdc_address, *(t.address for t in network.tokens.values())]
        assert len(rows) > 80
        for address in rows:
            assert normalize_evm_address(address).lower() == address.lower()


class TestTheSamePaymentAsTypeScript:
    def test_the_vectors_cover_every_evm_network(self):
        recorded = {p["network"]: p["chain_id"] for p in VECTORS["payments"]}
        assert recorded == {name: get_network(name).chain_id for name in EVM_NETWORKS}

    @pytest.mark.parametrize("payment", VECTORS["payments"], ids=lambda p: p["network"])
    @pytest.mark.parametrize("spelling", ["checksum", "lowercase", "uppercase"])
    def test_the_v1_header_is_the_same_byte_for_byte(self, pinned, payment, spelling):
        header = header_of(
            SPELLINGS[spelling]["input"],
            payment["network"],
            valid_duration=VECTORS["valid_seconds"],
        )
        assert header == payment["v1"]

    @pytest.mark.parametrize("payment", VECTORS["payments"], ids=lambda p: p["network"])
    def test_the_v2_payload_is_the_same_byte_for_byte(self, pinned, payment):
        """The signed block. The v2 ENVELOPE around it differs, before and after
        this: Python echoes ``accepted`` / ``resource``, TypeScript's EVM header
        carries ``scheme`` and ``network``."""
        ours = base64.b64decode(
            header_of(
                RECIPIENT.lower(),
                payment["network"],
                valid_duration=VECTORS["valid_seconds"],
                x402_version=2,
                accepted={"scheme": "exact", "payTo": RECIPIENT.lower()},
            )
        ).decode()
        theirs = base64.b64decode(payment["v2"]).decode()
        block = json.dumps(json.loads(theirs)["payload"], separators=(",", ":"))
        assert f'"payload":{block}' in theirs
        assert f'"payload":{block}' in ours

    @pytest.mark.parametrize("spelling", SPELLINGS.values(), ids=SPELLINGS)
    def test_the_client_s_verdict(self, pinned, spelling):
        """The same as TypeScript's ``createPayment`` but for a missing ``0x``,
        which its client refuses and ``ethers.getAddress`` completes; both of
        this SDK's signers complete it."""
        expected = spelling["client"]
        if spelling["id"] in ("no prefix", "no prefix, lowercase"):
            assert expected["verdict"] == "refuse"
            expected = spelling["sign_eip3009"]
        if expected["verdict"] == "sign":
            signed = decoded(header_of(spelling["input"]))["payload"]["authorization"]
            assert signed["to"] == expected["to"]
        else:
            with pytest.raises(ValueError, match="^pay_to "):
                header_of(spelling["input"])

    @pytest.mark.parametrize("version", [1, 2])
    def test_fetch_pays_a_lowercase_seller_with_the_same_header(self, pinned, version):
        network = "base" if version == 1 else "eip155:8453"
        offer = {
            "scheme": "exact",
            "network": network,
            "maxAmountRequired": "10000",
            "amount": "10000",
            "resource": "https://api.example.com/data",
            "payTo": RECIPIENT.lower(),
            "asset": get_network("base").usdc_address,
            "maxTimeoutSeconds": VECTORS["valid_seconds"],
        }
        paid: list[str] = []

        def seller(request: httpx.Request) -> httpx.Response:
            header = request.headers.get("X-PAYMENT") or request.headers.get("PAYMENT-SIGNATURE")
            if header is None:
                return httpx.Response(402, json={"x402Version": version, "accepts": [offer]})
            paid.append(header)
            return httpx.Response(200, json={"ok": True})

        with httpx.Client(transport=httpx.MockTransport(seller)) as http:
            answer = buyer().fetch("https://api.example.com/data", http_client=http)
        assert answer.status_code == 200
        [base] = [p for p in VECTORS["payments"] if p["network"] == "base"]
        if version == 1:
            assert paid == [base["v1"]]
        else:
            assert decoded(paid[0])["payload"] == decoded(base["v2"])["payload"]
            # What the seller offered goes back as it was written.
            assert decoded(paid[0])["accepted"]["payTo"] == RECIPIENT.lower()


def _exact(version: int):
    def sign(address: str, signed: list[Any]) -> None:
        client = X402Client(recipient_evm=RECIPIENT, verify_facilitator_support=False)

        class Signer:
            address = PAYER

            def sign_typed_data(self, domain, types, message):
                signed.append(message)
                return "0x" + "11" * 65

        client.connect_with_signer(Signer(), chain_name="base")
        extra = {"x402_version": 2, "accepted": {"scheme": "exact"}} if version == 2 else {}
        client.create_authorization(address, Decimal("0.01"), chain_name="base", **extra)

    return sign


def _fetch(address: str, signed: list[Any]) -> None:
    client = X402Client(recipient_evm=RECIPIENT, verify_facilitator_support=False)

    class Signer:
        address = PAYER

        def sign_typed_data(self, domain, types, message):
            signed.append(message)
            return "0x" + "11" * 65

    client.connect_with_signer(Signer(), chain_name="base")
    offer = {
        "scheme": "exact",
        "network": "base",
        "maxAmountRequired": "10000",
        "payTo": address,
        "asset": get_network("base").usdc_address,
    }

    def seller(request: httpx.Request) -> httpx.Response:
        if "X-PAYMENT" in request.headers:
            return httpx.Response(200, json={})
        return httpx.Response(402, json={"x402Version": 1, "accepts": [offer]})

    with httpx.Client(transport=httpx.MockTransport(seller)) as http:
        client.fetch("https://api.example.com/data", http_client=http)


def _pre_auth(field: str):
    def sign(address: str, signed: list[Any]) -> None:
        wallet = _Wallet()
        wallet.signed = signed
        block = table_block(8453)
        parties = {"payer": PAYER, "receiver": WORKER}
        if field in parties:
            parties[field] = address
        else:
            block[field] = address
        payment_config = config("base", block)
        es.build_escrow_pre_auth(
            payment_config, "base", parties["payer"], parties["receiver"], "0.25", None, wallet
        )

    return sign


def _payment_info(receiver: str) -> dict[str, Any]:
    block = table_block(8453)
    return {
        "operator": block["operator"],
        "receiver": receiver,
        "token": block["usdc"],
        "maxAmount": "250000",
        "preApprovalExpiry": 1_800_000_000,
        "authorizationExpiry": 1_800_600_000,
        "refundExpiry": 1_801_200_000,
        "minFeeBps": 0,
        "maxFeeBps": 1300,
        "feeReceiver": block["operator"],
        "salt": 7,
    }


def _nonce(address: str, signed: list[Any]) -> None:
    signed.append(
        es.compute_escrow_nonce(
            8453,
            ESCROW_CONTRACTS[8453]["escrow"],
            es.ESCROW_PAYMENT_INFO_TYPEHASH,
            _payment_info(address),
        )
    )


def _lifecycle(address: str, signed: list[Any]) -> None:
    signed.append(
        es.build_lifecycle_typed_data(
            "release", _payment_info(address), PAYER, 250000, 8453, 1_800_000_000, "0x" + "0a" * 32
        )
    )


def _advanced(call: str):
    def sign(address: str, signed: list[Any]) -> None:
        pytest.importorskip("web3")
        from uvd_x402_sdk import advanced_escrow as ae

        client = ae.AdvancedEscrowClient(
            private_key=KEY, chain_id=8453, rpc_url="http://127.0.0.1:9"
        )
        info = _payment_info(address)
        pi = ae.PaymentInfo(
            operator=info["operator"],
            receiver=address,
            token=info["token"],
            max_amount=250000,
            pre_approval_expiry=info["preApprovalExpiry"],
            authorization_expiry=info["authorizationExpiry"],
            refund_expiry=info["refundExpiry"],
            fee_receiver=info["feeReceiver"],
            salt=7,
        )
        client._send_tx = lambda built: signed.append(built)
        sign_authorization = client._sign_erc3009
        client._sign_erc3009 = lambda auth: signed.append(auth) or sign_authorization(auth)
        client._http_post = None
        getattr(client, call)(pi)

    return sign


#: Each path that signs, or builds what gets signed, given the address it pays
#: (or, for the config's rows, commits to) and the list of what it signed.
PATHS = {
    "create_authorization v1": _exact(1),
    "create_authorization v2": _exact(2),
    "fetch": _fetch,
    "escrow pre-auth receiver": _pre_auth("receiver"),
    "escrow pre-auth payer": _pre_auth("payer"),
    "escrow nonce": _nonce,
    "escrow lifecycle order": _lifecycle,
    "AdvancedEscrowClient.release": _advanced("release"),
    "AdvancedEscrowClient.refund_in_escrow": _advanced("refund_in_escrow"),
}


class TestEveryPathThatSigns:
    @pytest.mark.parametrize("path", PATHS.values(), ids=PATHS)
    def test_a_wrong_checksum_signs_nothing(self, path):
        signed: list[Any] = []
        with pytest.raises(ValueError, match="wrong EIP-55 checksum"):
            path(WRONG, signed)
        assert signed == []

    @pytest.mark.parametrize("path", PATHS.values(), ids=PATHS)
    @pytest.mark.parametrize("spelling", ["checksum", "lowercase", "uppercase"])
    def test_the_three_spellings_sign_the_same(self, path, spelling, pinned, monkeypatch):
        monkeypatch.setattr(es.secrets, "token_bytes", lambda size: NONCE[:size])
        monkeypatch.setattr(es.secrets, "token_hex", lambda size: NONCE[:size].hex())
        signed: list[Any] = []
        path(SPELLINGS[spelling]["input"], signed)
        reference: list[Any] = []
        path(RECIPIENT, reference)
        assert len(signed) == 1
        assert repr(_plain(signed)) == repr(_plain(reference))

    @pytest.mark.parametrize("key", ["escrow", "token_collector", "usdc", "operator"])
    def test_a_config_row_with_a_wrong_checksum_signs_nothing(self, key):
        """The right contract, one letter in the wrong case: up to 0.116.1 it signed."""
        wrong = miscased(table_block(8453)[key])
        signed: list[Any] = []
        with pytest.raises(ValueError, match=f"the payment config's {key} .* wrong EIP-55"):
            _pre_auth(key)(wrong, signed)
        assert signed == []

    def test_advanced_escrow_authorize_signs_and_sends_nothing(self, monkeypatch):
        pytest.importorskip("web3")
        from uvd_x402_sdk import advanced_escrow as ae

        def no_request(*_args, **_kwargs):
            raise AssertionError("a request left with a refused recipient")

        monkeypatch.setattr(httpx, "post", no_request)
        client = ae.AdvancedEscrowClient(
            private_key=KEY, chain_id=8453, rpc_url="http://127.0.0.1:9"
        )
        signed: list[Any] = []
        client._sign_erc3009 = signed.append
        with pytest.raises(ValueError, match="PaymentInfo.receiver .* wrong EIP-55 checksum"):
            client.authorize(client.build_payment_info(receiver=WRONG, amount=250000))
        assert signed == []

    def test_advanced_escrow_is_not_built_on_a_miscased_operator(self):
        ae = pytest.importorskip("uvd_x402_sdk.advanced_escrow")
        with pytest.raises(ValueError, match="wrong EIP-55 checksum"):
            ae.AdvancedEscrowClient(
                private_key=KEY,
                chain_id=8453,
                rpc_url="http://127.0.0.1:9",
                operator_address=miscased(ESCROW_OPERATORS[8453]),
            )

    @pytest.mark.parametrize("key", ["operator", "escrow", "usdc", "token_collector"])
    def test_advanced_escrow_contracts_of_the_caller_sign_nothing(self, monkeypatch, key):
        """``contracts=`` with one wrong checksum, the recipient right."""
        pytest.importorskip("web3")
        from uvd_x402_sdk import advanced_escrow as ae

        def no_request(*_args, **_kwargs):
            raise AssertionError("a request left with a refused contract")

        monkeypatch.setattr(httpx, "post", no_request)
        block = table_block(8453)
        contracts = {k: block[k] for k in ("operator", "escrow", "usdc", "token_collector")}
        contracts[key] = miscased(contracts[key])
        wallet = _Wallet()
        with pytest.raises(ValueError, match="wrong EIP-55 checksum"):
            client = ae.AdvancedEscrowClient(
                wallet=wallet, chain_id=8453, rpc_url="http://127.0.0.1:9", contracts=contracts
            )
            client.authorize(client.build_payment_info(receiver=RECIPIENT, amount=250000))
        assert wallet.signed == []

    @pytest.mark.parametrize("signer", ["env", "ows"])
    def test_sign_eip3009(self, pinned, monkeypatch, signer):
        double = FakeOws()
        monkeypatch.setitem(sys.modules, "ows", double)
        wallet = (
            EnvKeyAdapter(private_key=KEY)
            if signer == "env"
            else OWSWalletAdapter(wallet_name="w", network="base")
        )
        for spelling in ("checksum", "lowercase", "uppercase", "no prefix"):
            signed = wallet.sign_eip3009(
                {"to": SPELLINGS[spelling]["input"], "amount_usdc": 0.01, "network": "base"}
            )
            assert signed["to"] == RECIPIENT, spelling
        before = len(double.calls)
        for spelling in ("one letter in the wrong case", "0X prefix", "trailing newline"):
            with pytest.raises(ValueError, match="^'to' "):
                wallet.sign_eip3009(
                    {"to": SPELLINGS[spelling]["input"], "amount_usdc": 0.01, "network": "base"}
                )
        assert [name for name, _ in double.calls[before:] if name == "sign_typed_data"] == []

    def test_an_external_signer_pays_without_the_eth_packages(self):
        """The base install has httpx and pydantic: the checksum needs nothing else."""
        program = textwrap.dedent(
            """
            import base64, json, sys
            for name in ("eth_account", "eth_utils", "eth_abi", "web3", "Crypto", "sha3"):
                sys.modules[name] = None
            from decimal import Decimal
            from uvd_x402_sdk.client import X402Client

            class Signer:
                address = "0x" + "a1" * 20
                def sign_typed_data(self, domain, types, message):
                    return "0x" + "11" * 65

            client = X402Client(recipient_evm=sys.argv[1], verify_facilitator_support=False)
            client.connect_with_signer(Signer(), chain_name="base")
            header = client.create_authorization(sys.argv[1].lower(), Decimal("0.01"))
            print(json.loads(base64.b64decode(header))["payload"]["authorization"]["to"])
            """
        )
        done = subprocess.run(
            [sys.executable, "-c", program, RECIPIENT],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert (done.returncode, done.stdout.strip()) == (0, RECIPIENT), done.stderr[-1500:]


def miscased(address: str) -> str:
    """``address`` with its first letter in the other case."""
    i = next(i for i in range(2, 42) if address[i].isalpha())
    return address[:i] + address[i].swapcase() + address[i + 1 :]


def _plain(signed: list[Any]) -> list[Any]:
    """What was signed, with a contract call reduced to its calldata."""
    return [
        s._encode_transaction_data() if hasattr(s, "_encode_transaction_data") else s
        for s in signed
    ]


#: Per family: its network and a recipient whose case carries meaning. Built
#: here when it looks like a key.
FAMILIES = {
    "solana": ("solana", "4sygZB5YvYQFmDkhKkxHTAnLoyGPj5zAZTbd4KUn9Eam"),
    "near": ("near", "seller.near"),
    "stellar": ("stellar", "G" + "ABCDEFGHJKMNPQRSTUVWXYZ234567ABCDEFGHJKMNPQRSTUVWXYZ234"),
    "sui": ("sui", "0x" + "aB" * 32),
    "algorand": ("algorand", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    "xrpl": ("xrpl", "rrrrrrrrrrrrrrrrrrrrrhoLvTp"),
}


def _family_is_unchanged(family: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The recipient reaches the facilitator as given, and no EVM reading runs."""

    def not_for_this_family(address: Any, what: str = "address") -> str:
        raise AssertionError(f"an EVM reading of a {family} recipient")

    monkeypatch.setattr(client_module, "normalize_evm_address", not_for_this_family)
    network, recipient = FAMILIES[family]
    server = X402Client(recipient_evm=RECIPIENT, verify_facilitator_support=False)
    payment = PaymentPayload(x402Version=1, scheme="exact", network=network, payload={"a": "b"})
    requirements = server._build_payment_requirements(
        payment,
        Decimal("1"),
        pay_to=recipient,
        asset=get_network(network).usdc_address,
        token_decimals=get_network(network).usdc_decimals,
    )
    assert requirements.payTo == recipient
    # The buyer's exact signer is EVM only and says so before reading the address.
    with pytest.raises(UnsupportedNetworkError):
        buyer().create_authorization(recipient, Decimal("0.01"), chain_name=network)


class TestTheOtherFamilies:
    def test_solana(self, monkeypatch):
        _family_is_unchanged("solana", monkeypatch)

    def test_near(self, monkeypatch):
        _family_is_unchanged("near", monkeypatch)

    def test_stellar(self, monkeypatch):
        _family_is_unchanged("stellar", monkeypatch)

    def test_sui(self, monkeypatch):
        _family_is_unchanged("sui", monkeypatch)

    def test_algorand(self, monkeypatch):
        _family_is_unchanged("algorand", monkeypatch)

    def test_xrpl(self, monkeypatch):
        _family_is_unchanged("xrpl", monkeypatch)


class TestTheWindowDidNotMove:
    """3600 s here, 300 s in TypeScript: the owner's decision, not this module's."""

    def test_create_authorization_signs_an_hour(self, pinned):
        signed = decoded(header_of(RECIPIENT))["payload"]["authorization"]
        assert int(signed["validBefore"]) - VECTORS["now"] == 3600
        assert signed["validAfter"] == "0"

    @pytest.mark.parametrize("signer", ["env", "ows"])
    def test_sign_eip3009_signs_an_hour(self, pinned, monkeypatch, signer):
        monkeypatch.setitem(sys.modules, "ows", FakeOws())
        wallet = (
            EnvKeyAdapter(private_key=KEY)
            if signer == "env"
            else OWSWalletAdapter(wallet_name="w", network="base")
        )
        signed = wallet.sign_eip3009({"to": RECIPIENT, "amount_usdc": 0.01, "network": "base"})
        assert int(signed["valid_before"]) - VECTORS["now"] == 3600


class TestWhatStaysAsItWas:
    def test_a_v2_offer_is_echoed_as_the_seller_wrote_it(self, pinned):
        accepted = {"scheme": "exact", "payTo": RECIPIENT.lower(), "asset": "0xABC", "n": 1}
        payload = decoded(header_of(RECIPIENT.lower(), x402_version=2, accepted=accepted))
        assert payload["accepted"] == accepted
        assert payload["payload"]["authorization"]["to"] == RECIPIENT

    def test_what_a_seller_asks_for_is_not_rewritten(self):
        """``payTo`` of the requirements goes to the facilitator as configured,
        in both SDKs."""
        for spelling in (RECIPIENT, RECIPIENT.lower(), WRONG):
            seller = X402Client(recipient_evm=spelling, verify_facilitator_support=False)
            payment = PaymentPayload(
                x402Version=1, scheme="exact", network="base", payload={"a": "b"}
            )
            assert seller._build_payment_requirements(payment, Decimal("1")).payTo == spelling

    def test_the_signature_is_the_one_0_116_1_made(self, pinned):
        """The digest reads the 20 bytes, never their case: a header signed
        before and one signed now carry the same signature."""
        from eth_account import Account
        from eth_account.messages import encode_typed_data

        signed: list[Any] = []

        class Signer:
            address = Account.from_key(KEY).address

            def sign_typed_data(self, domain, types, message):
                signed.append((domain, types, message))
                return Account.sign_message(
                    encode_typed_data(
                        domain_data=domain, message_types=types, message_data=message
                    ),
                    KEY,
                ).signature.hex()

        client = X402Client(recipient_evm=RECIPIENT, verify_facilitator_support=False)
        client.connect_with_signer(Signer(), chain_name="base")
        new = client.create_authorization(RECIPIENT.lower(), Decimal("0.01"))
        domain, types, message = signed[0]
        assert message["to"] == RECIPIENT
        as_before = {**message, "to": RECIPIENT.lower()}
        old = Signer().sign_typed_data(domain, types, as_before)
        assert decoded(new)["payload"]["signature"].removeprefix("0x") == old.removeprefix("0x")


def mutant(module: ModuleType, old: str, new: str, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """A copy of ``module`` with ``old`` replaced by ``new`` (exactly once)."""
    source = Path(module.__file__).read_text(encoding="utf-8")
    assert source.count(old) == 1, f"mutation site not found exactly once: {old!r}"
    name = f"uvd_x402_sdk._{module.__name__.rpartition('.')[2]}_mutant"
    spec = importlib.util.spec_from_loader(name, loader=None)
    copy = importlib.util.module_from_spec(spec)
    copy.__package__ = "uvd_x402_sdk"
    copy.__file__ = module.__file__
    monkeypatch.setitem(sys.modules, name, copy)
    exec(compile(source.replace(old, new), module.__file__, "exec"), copy.__dict__)
    return copy


class TestGuardMutations:
    """Each guard removed: the case it refuses is then accepted (or signed)."""

    @pytest.mark.parametrize(
        "old,new,case",
        [
            # the checksum is compared
            ("if digits not in (lower, digits.upper(), checksummed):", "if False:", WRONG),
            # the whole string, not its start
            ("_ADDRESS.fullmatch(address)", "_ADDRESS.match(address)", RECIPIENT + "\n"),
            # 0X is not 0x
            ('r"(?:0x)?(', 'r"(?:0[xX])?(', "0X" + RECIPIENT[2:].lower()),
        ],
        ids=["checksum", "fullmatch", "0X"],
    )
    def test_the_reading(self, monkeypatch, old, new, case):
        with pytest.raises(ValueError):
            normalize_evm_address(case)
        loose = mutant(evm_address, old, new, monkeypatch)
        assert loose.normalize_evm_address(case)

    def test_the_type_check_is_what_makes_it_a_value_error(self, monkeypatch):
        loose = mutant(
            evm_address, "if isinstance(address, str) else None", "if True else None", monkeypatch
        )
        with pytest.raises(TypeError):
            loose.normalize_evm_address(None)

    def test_a_digit_outside_ascii_would_break_in_the_hash(self, monkeypatch):
        arabic = "0x" + "\u0661" + "1" * 39
        with pytest.raises(ValueError, match="is not an EVM address"):
            normalize_evm_address(arabic)
        loose = mutant(evm_address, "([0-9a-fA-F]{40})", r"([\da-fA-F]{40})", monkeypatch)
        with pytest.raises(UnicodeEncodeError):
            loose.normalize_evm_address(arabic)

    def test_a_refused_value_is_cut(self, monkeypatch):
        secret = "7c" * 32
        loose = mutant(
            evm_address, 'f"{value[:8]!r}... ({len(value)} characters)"', "repr(value)", monkeypatch
        )
        with pytest.raises(ValueError) as caught:
            loose.normalize_evm_address(secret)
        assert secret in str(caught.value)

    def test_the_exact_payment(self, monkeypatch, pinned):
        loose = mutant(
            client_module, 'pay_to = normalize_evm_address(pay_to, "pay_to")', "pass", monkeypatch
        )
        assert decoded(header_of(WRONG, module=loose))["payload"]["authorization"]["to"] == WRONG
        [base] = [p for p in VECTORS["payments"] if p["network"] == "base"]
        assert header_of(RECIPIENT.lower(), module=loose) != base["v1"]
        assert header_of(RECIPIENT, module=loose) == base["v1"]

    def test_the_compact_header(self, monkeypatch, pinned):
        loose = mutant(
            client_module,
            'json.dumps(payload, separators=(",", ":")).encode("utf-8")\n        return base64',
            'json.dumps(payload).encode("utf-8")\n        return base64',
            monkeypatch,
        )
        [base] = [p for p in VECTORS["payments"] if p["network"] == "base"]
        spaced = header_of(RECIPIENT, module=loose)
        assert spaced != base["v1"]
        assert decoded(spaced) == decoded(base["v1"])

    def test_the_escrow(self, monkeypatch):
        loose = mutant(
            es,
            "return encode, keccak, normalize_evm_address",
            "from eth_utils import to_checksum_address\n"
            "    return encode, keccak, lambda address, what='': to_checksum_address(address)",
            monkeypatch,
        )
        wallet = _Wallet()
        header = loose.build_escrow_pre_auth(
            config("base", table_block(8453)), "base", PAYER, WRONG, "0.25", None, wallet
        )
        assert len(wallet.signed) == 1
        assert json.loads(header)["payload"]["paymentInfo"]["receiver"] == RECIPIENT

    @pytest.mark.parametrize("adapter", ["EnvKeyAdapter", "OWSWalletAdapter"])
    def test_sign_eip3009(self, monkeypatch, adapter):
        monkeypatch.setitem(sys.modules, "ows", FakeOws())
        monkeypatch.setattr(wallet_module, "normalize_evm_address", lambda to, what="": to)
        wallet = (
            EnvKeyAdapter(private_key=KEY)
            if adapter == "EnvKeyAdapter"
            else OWSWalletAdapter(wallet_name="w", network="base")
        )
        signed = wallet.sign_eip3009({"to": WRONG, "amount_usdc": 0.01, "network": "base"})
        assert signed["to"] == WRONG
