"""``paymentInfo.salt``: one wire form, one reading (row 1 of the uint/salt inventory, c0der#333).

The escrow salt is a ``uint256`` in the PaymentInfo struct and a ``bytes32`` on the facilitator's
wire (x402-rs ``EscrowPaymentInfo.salt: FixedBytes<32>``, which refuses a JSON number, a decimal
string and any hex that is not 64 digits). Until 0.114.0 this SDK read it four ways:

* ``AdvancedEscrowClient._compute_nonce`` read a ``str`` without ``0x`` as DECIMAL and
  ``_build_tuple`` as HEX, so ``charge()`` with ``"12345"`` signed the nonce of 12345 and sent the
  tuple of 0x12345: an on-chain revert, gas spent;
* ``compute_escrow_nonce`` read an ``int`` as if its decimal digits were hex (``12345`` hashed as
  ``0x12345``; ``2**256 - 1`` raised ``ValueOutOfBounds``);
* ``batch_settlement`` read a bare ``str`` as decimal, ``build_lifecycle_typed_data`` as hex;
* an ``int`` salt went out as a 78-digit JSON number (x402-rs refuses it, ``JSON.parse`` rounds it).

:func:`~uvd_x402_sdk.escrow_signing.canonical_salt` is now the one reading. Pinned here:

* ``TestTheForms``: every accepted form and its canonical spelling, every refused one;
* ``TestOneNonce``: the same nonce by every path for every accepted spelling, and Execution
  Market's frozen nonce (``tests/fixtures/escrow-preauth.json``) reached by each of them;
* ``TestTheWire``: ``"0x"`` + 64 hex in every body this SDK posts, never a JSON number;
* ``TestTheDigestDoesNotMove``: the EIP-712 digest of the lifecycle vector the TypeScript twin and
  the facilitator pin, unchanged for the canonical salt and reached by every spelling of it;
* ``TestGuardMutations``: one mutant per guard, each taken out of the source and its case shown to
  go through.

Offline: ``httpx.post`` and ``_send_tx`` are recorders, the RPC URL is never contacted, and the
keys are synthetic, built at runtime. Hex of 32 bytes is built at runtime too (secret scanners
block a literal ``0x`` + 64 hex).
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest
from eth_abi import encode
from eth_account.messages import encode_typed_data
from eth_utils import keccak
from hexbytes import HexBytes

import uvd_x402_sdk
import uvd_x402_sdk.advanced_escrow as ae
import uvd_x402_sdk.batch_settlement as bs
import uvd_x402_sdk.escrow_signing as es
from uvd_x402_sdk.escrow_signing import (
    ESCROW_PAYMENT_INFO_TYPEHASH,
    build_lifecycle_typed_data,
    canonical_salt,
    compute_escrow_nonce,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
_LONG_HEX = re.compile(r"^[0-9a-f]{64,}$")
_CANONICAL = re.compile(r"0x[0-9a-f]{64}")


def _hydrate(value: Any) -> Any:
    """Re-prefix long hex values (stored 0x-less to dodge secret scanners)."""
    if isinstance(value, str) and _LONG_HEX.fullmatch(value):
        return "0x" + value
    if isinstance(value, list):
        return [_hydrate(v) for v in value]
    if isinstance(value, dict):
        return {k: _hydrate(v) for k, v in value.items()}
    return value


def _hex64(number: int) -> str:
    return "0x" + format(number, "064x")


MAX = 2**256 - 1
AB32 = "0x" + "ab" * 32
SALT_12345 = _hex64(12345)
BYTES_12345 = bytes(30) + bytes([0x30, 0x39])  # the bytes32 of 12345

# Execution Market's frozen vector (byte copy of its shared/test-vectors/escrow-preauth.json):
# compute_escrow_nonce(...) == expected_nonce, with the salt 0xab * 32.
EM = _hydrate(json.loads((FIXTURES / "escrow-preauth.json").read_text(encoding="utf-8")))
EM_PI = EM["static_vector"]["payment_info"]
EM_NONCE = EM["static_vector"]["expected_nonce"]
EM_CHAIN = EM["network_config"]["chain_id"]
EM_ESCROW = EM["network_config"]["escrow"]

NOT_PERIODIC = "0123456789abcdef" * 4  # 64 hex, no 0x, no period shorter than 16
SIGNER_KEY = "0x" + "4b" * 32  # synthetic, never held funds
UNREACHABLE_RPC = "http://127.0.0.1:9"  # never contacted: nothing is sent
CHANNEL = "0x" + "c1" * 32
PAYER = "0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A"

# The edges are c0der's decision for both SDKs (2026-11-30), numbered as decided:
#   (1) 0X is accepted as 0x and comes out lower case;  (2) whitespace around: error, never trimmed;
#   (3) empty ("", "0x", b""): error;  (4) more than 64 hex digits: error, leading zeros too;
#   (5) bytes of 1 to 32, big-endian, left-padded to 32;  (6) int up to 2**256 - 1, else error.
# Plus the encargo's: a str of digits without 0x is an explicit error (never guessed), and so is any
# str without 0x (c0der's answer to PREGUNTA-c0der.md).

# (id, value, canonical form)
ACCEPTED = [
    ("int-chico", 12345, SALT_12345),
    ("int-cero", 0, _hex64(0)),  # (6)
    ("int-78-digitos-maximo", MAX, "0x" + "ff" * 32),  # (6)
    ("int-77-digitos-0xab", int("ab" * 32, 16), AB32),
    ("bytes-32", bytes([0xAB]) * 32, AB32),
    ("bytes-32-de-12345", BYTES_12345, SALT_12345),
    ("bytes-32-ceros", bytes(32), _hex64(0)),
    ("bytes-cortos", bytes([0x30, 0x39]), SALT_12345),  # (5)
    ("bytes-un-byte", bytes([0x07]), _hex64(7)),  # (5)
    ("bytes-un-cero", bytes(1), _hex64(0)),  # (5)
    # (5) six raw bytes, big-endian: NOT the 0x3039 they spell in ASCII.
    ("bytes-texto-ascii", b"0x3039", _hex64(int.from_bytes(b"0x3039", "big"))),
    ("bytearray", bytearray([0xAB] * 32), AB32),
    ("hexbytes", HexBytes(bytes([0xAB]) * 32), AB32),
    ("hex-corto", "0x3039", SALT_12345),
    ("hex-impar", "0xabc", _hex64(0xABC)),
    ("hex-impar-63-digitos", "0x" + "f" * 63, _hex64(int("f" * 63, 16))),
    ("hex-62-digitos", "0x" + "ab" * 31, _hex64(int("ab" * 31, 16))),
    ("hex-64", AB32, AB32),
    ("hex-64-mayusculas", "0x" + "AB" * 32, AB32),
    ("prefijo-0X", "0X" + "ab" * 32, AB32),  # (1)
    ("prefijo-0X-corto-mayusculas", "0X3039", SALT_12345),  # (1)
    ("hex-64-con-ceros-a-la-izquierda", "0x" + "00" * 31 + "07", _hex64(7)),
    ("hex-un-digito", "0x0", _hex64(0)),
]

# (id, value, what the error says)
REFUSED = [
    ("solo-digitos-sin-0x", "12345", "has no 0x"),
    ("78-digitos-decimales-sin-0x", str(MAX), "has no 0x"),
    ("un-digito-sin-0x", "7", "has no 0x"),
    ("hex-sin-0x", "ab" * 32, "must be '0x'"),
    ("int-2-a-la-256", 2**256, "outside uint256"),  # (6)
    ("int-negativo", -1, "outside uint256"),  # (6)
    ("hex-65-digitos", "0x1" + "0" * 64, "more than 32 bytes"),  # (4)
    ("hex-65-digitos-cero-a-la-izquierda", "0x0" + "f" * 64, "more than 32 bytes"),  # (4)
    ("hex-33-bytes-con-ceros", "0x" + "00" * 33, "more than 32 bytes"),  # (4)
    ("bytes-33", bytes(33), "has 33 bytes"),  # (5)
    ("bytes-33-con-cero-a-la-izquierda", bytes(1) + bytes([0xFF]) * 32, "has 33 bytes"),  # (5)
    ("bytes-vacios", b"", "has 0 bytes"),  # (3)
    ("str-vacio", "", "must be '0x'"),  # (3)
    ("solo-prefijo", "0x", "1 to 64 hex digits"),  # (3)
    ("solo-prefijo-0X", "0X", "1 to 64 hex digits"),  # (3)
    ("bool-true", True, "bool"),
    ("bool-false", False, "bool"),
    ("espacio-delante", " 0x3039", "must be '0x'"),  # (2)
    ("espacio-detras", "0x3039 ", "1 to 64 hex digits"),  # (2)
    ("espacios-alrededor", " 0x3039 ", "must be '0x'"),  # (2)
    ("tabulador-detras", "0x3039" + chr(9), "1 to 64 hex digits"),  # (2)
    ("espacio-tras-el-prefijo", "0x 3039", "1 to 64 hex digits"),  # (2)
    ("salto-de-linea-al-final", "0x3039" + chr(10), "1 to 64 hex digits"),  # (2)
    ("espacio-antes-de-digitos-sin-0x", " 12345", "must be '0x'"),  # (2)
    ("guion-bajo", "0x30_39", "1 to 64 hex digits"),
    ("doble-prefijo", "0x0x3039", "1 to 64 hex digits"),
    ("signo-menos", "0x-1", "1 to 64 hex digits"),
    ("digitos-ancho-completo", "0x" + "".join(chr(0xFF10 + d) for d in (3, 0, 3, 9)), "1 to 64"),
    ("float", 12345.0, "not float"),
    ("none", None, "not NoneType"),
    ("memoryview", memoryview(bytes(32)), "not memoryview"),
]

# Every spelling of Execution Market's salt (0xab * 32) this SDK accepts.
EM_SPELLINGS = [
    ("hex-64", AB32),
    ("mayusculas", "0x" + "AB" * 32),
    ("prefijo-0X", "0X" + "ab" * 32),
    ("int", int("ab" * 32, 16)),
    ("bytes", bytes([0xAB]) * 32),
    ("bytearray", bytearray([0xAB] * 32)),
    ("hexbytes", HexBytes(bytes([0xAB]) * 32)),
]


def _ids(rows: list) -> list[str]:
    return [row[0] for row in rows]


def _client(module: ModuleType = ae) -> Any:
    return module.AdvancedEscrowClient(
        private_key=SIGNER_KEY, chain_id=EM_CHAIN, rpc_url=UNREACHABLE_RPC
    )


def _pi(salt: Any, module: ModuleType = ae) -> Any:
    return module.PaymentInfo(
        operator=EM_PI["operator"],
        receiver=EM_PI["receiver"],
        token=EM_PI["token"],
        max_amount=int(EM_PI["maxAmount"]),
        pre_approval_expiry=EM_PI["preApprovalExpiry"],
        authorization_expiry=EM_PI["authorizationExpiry"],
        refund_expiry=EM_PI["refundExpiry"],
        min_fee_bps=EM_PI["minFeeBps"],
        max_fee_bps=EM_PI["maxFeeBps"],
        fee_receiver=EM_PI["feeReceiver"],
        salt=salt,
    )


def _wire(salt: Any) -> dict:
    return {**EM_PI, "salt": salt}


def _nonce(salt: Any, module: ModuleType = es) -> str:
    return module.compute_escrow_nonce(
        EM_CHAIN, EM_ESCROW, ESCROW_PAYMENT_INFO_TYPEHASH, _wire(salt)
    )


def _deposit_nonce_by_hand(salt_int: int) -> str:
    preimage = encode(["bytes32", "uint256"], [bytes.fromhex(CHANNEL[2:]), salt_int])
    return "0x" + keccak(preimage).hex()


def _lifecycle_salt(salt: Any, module: ModuleType = es) -> str:
    typed = module.build_lifecycle_typed_data(
        "release", _wire(salt), PAYER, 100_000, EM_CHAIN, 1760000600, "0x" + "01" * 32
    )
    return typed["message"]["paymentInfo"]["salt"]


# ── the forms ───────────────────────────────────────────────────────────────


class TestTheForms:
    @pytest.mark.parametrize("value, canonical", [r[1:] for r in ACCEPTED], ids=_ids(ACCEPTED))
    def test_an_accepted_form_comes_out_canonical(self, value, canonical):
        assert canonical_salt(value) == canonical
        assert _CANONICAL.fullmatch(canonical)
        # Idempotent: the canonical form is read as itself.
        assert canonical_salt(canonical) == canonical

    @pytest.mark.parametrize("value, says", [r[1:] for r in REFUSED], ids=_ids(REFUSED))
    def test_a_refused_form_raises_and_says_why(self, value, says):
        with pytest.raises(ValueError, match=re.escape(says)):
            canonical_salt(value)

    def test_the_78_digit_int_is_the_32_byte_maximum(self):
        assert len(str(MAX)) == 78
        assert canonical_salt(MAX) == "0x" + "ff" * 32

    def test_a_bare_decimal_is_refused_naming_both_readings(self):
        with pytest.raises(ValueError) as caught:
            canonical_salt("12345")
        message = str(caught.value)
        assert "decimal" in message and "hex" in message and "int" in message

    @pytest.mark.parametrize(
        "value, length",
        [("ab" * 32, 64), ("0x" + "ab" * 40, 82), ("0x" + "f" * 500, 502), (str(MAX), 78)],
        ids=["64-hex-sin-0x", "hex-de-40-bytes", "hex-de-500-digitos", "78-digitos-sin-0x"],
    )
    def test_a_refused_value_is_never_echoed_whole(self, value, length):
        """64 hex without 0x is also what a private key looks like, and messages reach logs."""
        with pytest.raises(ValueError) as caught:
            canonical_salt(value)
        message = str(caught.value)
        assert value not in message and value[8:24] not in message
        assert f"({length} characters)" in message
        assert len(message) < 200

    def test_an_int_out_of_range_is_shown_cut_too(self):
        with pytest.raises(ValueError) as caught:
            canonical_salt(2**300)
        assert str(2**300) not in str(caught.value)

    @pytest.mark.parametrize(
        "value, text", [(NOT_PERIODIC, NOT_PERIODIC), (2**300, str(2**300))], ids=["str", "int"]
    )
    def test_the_message_shows_exactly_the_first_8_characters(self, value, text):
        """With a value that does not repeat: "ab" * 32 hides any cut from 8 to 15 characters."""
        with pytest.raises(ValueError) as caught:
            canonical_salt(value)
        message = str(caught.value)
        assert repr(text[:8]) in message
        assert text[:9] not in message

    def test_an_int_subclass_cannot_write_its_own_hex(self):
        class Loud(int):
            def __format__(self, spec: str) -> str:
                return "zz"

        assert canonical_salt(Loud(12345)) == SALT_12345

    def test_bytes_are_raw_big_endian_never_the_text_they_spell(self):
        """Decision (5): bytes are the integer's bytes. b"0x3039" is six raw bytes, not 0x3039."""
        assert canonical_salt(b"0x3039") != SALT_12345
        assert canonical_salt(b"0x3039") == "0x" + "00" * 26 + b"0x3039".hex()
        assert canonical_salt(bytes([0x30, 0x39])) == SALT_12345

    def test_one_function_everywhere(self):
        assert uvd_x402_sdk.canonical_salt is es.canonical_salt
        assert ae.canonical_salt is es.canonical_salt
        assert "canonical_salt" in es.__all__


# ── one nonce ───────────────────────────────────────────────────────────────


class TestOneNonce:
    def test_ems_vector_carries_the_canonical_salt(self):
        assert EM_PI["salt"] == AB32
        assert _nonce(AB32) == EM_NONCE

    @pytest.mark.parametrize("spelling", [r[1] for r in EM_SPELLINGS], ids=_ids(EM_SPELLINGS))
    def test_compute_escrow_nonce_reaches_ems_vector_from_every_spelling(self, spelling):
        assert _nonce(spelling) == EM_NONCE

    @pytest.mark.parametrize("spelling", [r[1] for r in EM_SPELLINGS], ids=_ids(EM_SPELLINGS))
    def test_the_client_reaches_ems_vector_from_every_spelling(self, spelling):
        client = _client()
        assert client._compute_nonce(_pi(spelling)) == EM_NONCE
        # The same, when the salt is set after construction (PaymentInfo is mutable).
        pi = _pi(AB32)
        pi.salt = spelling
        assert client._compute_nonce(pi) == EM_NONCE
        assert client._build_tuple(pi)[-1] == int("ab" * 32, 16)

    @pytest.mark.parametrize("value, canonical", [r[1:] for r in ACCEPTED], ids=_ids(ACCEPTED))
    def test_every_path_reads_the_same_integer(self, value, canonical):
        integer = int(canonical, 16)
        client = _client()

        by_wire = _nonce(value)
        assert by_wire == _nonce(canonical) == _nonce(integer)
        assert client._compute_nonce(_pi(value)) == by_wire

        pi = _pi(canonical)
        pi.salt = value
        assert client._compute_nonce(pi) == by_wire
        assert client._build_tuple(pi)[-1] == integer

        assert _lifecycle_salt(value) == str(integer)
        assert bs.erc3009_deposit_nonce(CHANNEL, value) == _deposit_nonce_by_hand(integer)

    def test_an_int_is_its_value_not_its_digits_read_as_hex(self):
        """compute_escrow_nonce(12345) hashed 0x12345 until 0.114.0 (informe A.1b)."""
        assert _nonce(12345) == _nonce("0x3039")
        assert _nonce(12345) != _nonce("0x12345")

    def test_the_32_byte_maximum_as_int_has_a_nonce(self):
        """compute_escrow_nonce(2**256 - 1) raised ValueOutOfBounds until 0.114.0."""
        assert _nonce(MAX) == _nonce("0x" + "ff" * 32)

    @pytest.mark.parametrize(
        "value", ["12345", str(MAX), "ab" * 32, 2**256, -1, b"", bytes(33), " 0x3039"]
    )
    def test_every_reader_refuses_what_canonical_salt_refuses(self, value):
        client = _client()
        with pytest.raises(ValueError):
            _nonce(value)
        with pytest.raises(ValueError):
            _pi(value)
        pi = _pi(AB32)
        pi.salt = value
        with pytest.raises(ValueError):
            client._compute_nonce(pi)
        with pytest.raises(ValueError):
            client._build_tuple(pi)
        with pytest.raises(ValueError):
            _lifecycle_salt(value)
        with pytest.raises(bs.BatchSettlementError):
            bs.erc3009_deposit_nonce(CHANNEL, value)

    def test_the_deposit_error_names_the_deposit_salt(self):
        with pytest.raises(bs.BatchSettlementError) as caught:
            bs.erc3009_deposit_nonce(CHANNEL, "12345")
        assert str(caught.value).startswith("the deposit salt ")
        assert "paymentInfo" not in str(caught.value)

    @pytest.mark.parametrize(
        "value",
        [12345, "0x3039", BYTES_12345, bytes([0x30, 0x39]), MAX, "0x" + "AB" * 32],
        ids=["int-chico", "hex-corto", "bytes-32", "bytes-cortos", "int-78-digitos", "mayusculas"],
    )
    def test_charge_signs_the_nonce_of_the_tuple_it_sends(self, value):
        client = _client()
        signed: list[str] = []
        sent: list[Any] = []
        sign = client._sign_erc3009

        def record_sign(auth: dict) -> str:
            signed.append(auth["nonce"])
            return sign(auth)

        def record_tx(func_call: Any) -> Any:
            sent.append(func_call.args)
            return ae.TransactionResult(success=True)

        client._sign_erc3009 = record_sign
        client._send_tx = record_tx
        pi = _pi(AB32)
        pi.salt = value
        client.charge(pi)

        [nonce] = signed
        [(pt, _amount, _collector, _data)] = sent
        names = (
            "operator", "payer", "receiver", "token", "maxAmount", "preApprovalExpiry",
            "authorizationExpiry", "refundExpiry", "minFeeBps", "maxFeeBps", "feeReceiver", "salt",
        )
        tuple_as_wire = {name: field for name, field in zip(names, pt) if name != "payer"}
        assert pt[-1] == int(canonical_salt(value), 16)
        assert nonce == compute_escrow_nonce(
            EM_CHAIN, EM_ESCROW, ESCROW_PAYMENT_INFO_TYPEHASH, tuple_as_wire
        )

    def test_charge_with_a_bare_decimal_salt_signs_and_sends_nothing(self):
        client = _client()
        called: list[str] = []
        client._sign_erc3009 = lambda auth: called.append("sign") or "0x" + "00" * 65
        client._send_tx = lambda func_call: called.append("send")
        pi = _pi(AB32)
        pi.salt = "12345"
        with pytest.raises(ValueError, match="has no 0x"):
            client.charge(pi)
        assert called == []


# ── the wire ────────────────────────────────────────────────────────────────

WIRE_FORMS = [
    ("int-78-digitos", MAX),
    ("int-chico", 12345),
    ("bytes-32", bytes([0xAB]) * 32),
    ("hex-corto", "0x3039"),
    ("hex-impar-63-digitos", "0x" + "f" * 63),
    ("mayusculas", "0x" + "AB" * 32),
]


@pytest.fixture
def posted(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    bodies: list[dict] = []

    def record(url: str, **kwargs: Any) -> httpx.Response:
        bodies.append(kwargs["json"])
        answer = {"success": True, "transaction": "0x" + "00" * 32, "capturableAmount": "0"}
        return httpx.Response(200, json=answer, request=httpx.Request("POST", url))

    monkeypatch.setattr(ae.httpx, "post", record)
    return bodies


def _salts_in(document: Any) -> list[Any]:
    """Every value under a key named ``salt``, after a real json.dumps / json.loads round trip."""
    found: list[Any] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                if key == "salt":
                    found.append(child)
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(json.loads(json.dumps(document)))
    return found


class _Signer:
    """A wallet double for the deposit: records what it is asked to sign, signs nothing."""

    def __init__(self) -> None:
        self.typed: list[dict] = []

    def get_address(self) -> str:
        return PAYER

    def sign_typed_data(self, typed: dict) -> dict:
        self.typed.append(typed)
        return {"signature": "0x" + "00" * 65}


def _deposit_salt_sent(salt: Any, module: ModuleType = bs) -> str:
    """The salt ``build_deposit_payload(deposit_salt=salt)`` puts in the payload."""
    config = module.ChannelConfig(
        payer=PAYER, payer_authorizer=PAYER, receiver=EM_PI["receiver"],
        receiver_authorizer=EM_PI["receiver"], token=EM_PI["token"], withdraw_delay=900,
    )
    requirements = {
        "network": "eip155:8453", "asset": EM_PI["token"],
        "extra": {"name": "USD Coin", "version": "2"},
    }
    payload = module.build_deposit_payload(
        _Signer(), requirements, config, 30_000, 3_000, deposit_salt=salt, now=1_800_000_000
    )
    return payload["deposit"]["authorization"]["erc3009Authorization"]["salt"]


class TestTheWire:
    @pytest.mark.parametrize("value", [r[1] for r in WIRE_FORMS], ids=_ids(WIRE_FORMS))
    def test_payment_info_keeps_the_canonical_form(self, value):
        assert _pi(value).salt == canonical_salt(value)

    @pytest.mark.parametrize("value", [r[1] for r in WIRE_FORMS], ids=_ids(WIRE_FORMS))
    def test_every_facilitator_body_carries_0x_and_64_hex(self, value, posted):
        client = _client()
        canonical = canonical_salt(value)
        pi = _pi(AB32)
        pi.salt = value  # set after construction: the readers canonicalize too

        result = client.authorize(pi)
        client.release_via_facilitator(pi)
        client.refund_via_facilitator(pi)
        client.query_escrow_state(pi)

        assert result.salt == canonical
        assert [b["payload"]["paymentInfo"]["salt"] for b in posted[:3]] == [canonical] * 3
        assert posted[3]["paymentInfo"]["salt"] == canonical
        for body in posted:
            assert _salts_in(body) == [canonical]
        assert client._payment_info_to_camel_dict(pi)["salt"] == canonical

    def test_the_authorize_body_is_the_same_for_every_spelling(self, posted):
        client = _client()
        for _, spelling in EM_SPELLINGS:
            client.authorize(_pi(spelling))
        first = json.dumps(posted[0], sort_keys=True)
        assert all(json.dumps(body, sort_keys=True) == first for body in posted)
        assert posted[0]["payload"]["authorization"]["nonce"] == EM_NONCE

    @pytest.mark.parametrize("value", [r[1] for r in WIRE_FORMS], ids=_ids(WIRE_FORMS))
    def test_the_batch_deposit_sends_the_canonical_salt_its_nonce_was_signed_over(self, value):
        config = bs.ChannelConfig(
            payer=PAYER, payer_authorizer=PAYER, receiver=EM_PI["receiver"],
            receiver_authorizer=EM_PI["receiver"], token=EM_PI["token"], withdraw_delay=900,
        )
        requirements = {
            "network": "eip155:8453", "asset": EM_PI["token"],
            "extra": {"name": "USD Coin", "version": "2"},
        }
        signer = _Signer()
        payload = bs.build_deposit_payload(
            signer, requirements, config, 30_000, 3_000, deposit_salt=value, now=1_800_000_000
        )
        salt = payload["deposit"]["authorization"]["erc3009Authorization"]["salt"]
        assert salt == canonical_salt(value)
        # The channel's own bytes32 salt (ChannelConfig) is not this one, and is left alone.
        assert _salts_in(payload) == [config.to_dict()["salt"], salt]
        channel_id = bs.compute_channel_id(config, "eip155:8453")
        [authorization, _voucher] = signer.typed
        assert "0x" + authorization["message"]["nonce"].hex() == bs.erc3009_deposit_nonce(
            channel_id, salt
        )
        assert authorization["message"]["nonce"].hex() == keccak(
            encode(["bytes32", "uint256"], [bytes.fromhex(channel_id[2:]), int(salt, 16)])
        ).hex()

    def test_a_zero_salt_is_the_salt_zero_and_none_is_random(self):
        client = _client()
        assert client.build_payment_info(EM_PI["receiver"], 1_000, salt=0).salt == _hex64(0)
        drawn = client.build_payment_info(EM_PI["receiver"], 1_000).salt
        assert _CANONICAL.fullmatch(drawn) and drawn != _hex64(0)
        assert client.build_payment_info(EM_PI["receiver"], 1_000, salt=12345).salt == SALT_12345
        with pytest.raises(ValueError, match="must be '0x'"):
            client.build_payment_info(EM_PI["receiver"], 1_000, salt="")
        # The deposit the same way: 0 is the salt 0, "" is refused, None draws one.
        assert _deposit_salt_sent(0) == _hex64(0)
        with pytest.raises(bs.BatchSettlementError):
            _deposit_salt_sent("")
        drawn_deposit = _deposit_salt_sent(None)
        assert _CANONICAL.fullmatch(drawn_deposit) and drawn_deposit != _hex64(0)

    def test_the_producers_already_emit_the_canonical_form(self):
        assert _CANONICAL.fullmatch(ae.PaymentInfo(
            operator=EM_PI["operator"], receiver=EM_PI["receiver"], token=EM_PI["token"],
            max_amount=1, pre_approval_expiry=1, authorization_expiry=2, refund_expiry=3,
        ).salt)


# ── the digest ──────────────────────────────────────────────────────────────

# The LifecycleOrder vector pinned by the TypeScript twin (src/lifecycle-auth.vectors.json), the
# facilitator (x402-rs lifecycle_auth.rs) and tests/test_lifecycle_auth.py, whose salt is 12345.
LIFECYCLE_PI = {
    "operator": "0x271f9fa7f8907aCf178CCFB470076D9129D8F0Eb",
    "receiver": "0x2222222222222222222222222222222222222222",
    "token": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "maxAmount": "1000000",
    "preApprovalExpiry": 1757003600,
    "authorizationExpiry": 1757007200,
    "refundExpiry": 1759592000,
    "minFeeBps": 0,
    "maxFeeBps": 1300,
    "feeReceiver": "0xaE07cEB6b395BC685a776a0b4c489E8d9cE9A6ad",
}
LIFECYCLE_DIGEST = "3dbd8a90a80785131a198a685f9f7400b1bf9a48d998e3aa1853abae56921918"
SPELLINGS_OF_12345 = [
    ("canonica", SALT_12345),
    ("hex-corto", "0x3039"),
    ("prefijo-0X", "0X3039"),
    ("int", 12345),
    ("bytes", BYTES_12345),
    ("bytes-cortos", bytes([0x30, 0x39])),
    ("hexbytes", HexBytes(BYTES_12345)),
]


def _lifecycle_digest(salt: Any) -> str:
    typed = build_lifecycle_typed_data(
        action="release", payment_info={**LIFECYCLE_PI, "salt": salt},
        payer="0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A", amount=1_000_000, chain_id=8453,
        deadline=1757000600, nonce="0x" + "01" * 32,
    )
    signable = encode_typed_data(
        domain_data=typed["domain"], message_types=typed["types"], message_data=typed["message"]
    )
    return keccak(bytes([0x19]) + signable.version + signable.header + signable.body).hex()


class TestTheDigestDoesNotMove:
    def test_the_canonical_salt_signs_the_pinned_digest(self):
        assert _lifecycle_digest(SALT_12345) == LIFECYCLE_DIGEST

    @pytest.mark.parametrize(
        "spelling", [r[1] for r in SPELLINGS_OF_12345], ids=_ids(SPELLINGS_OF_12345)
    )
    def test_every_spelling_of_the_same_salt_signs_the_same_digest(self, spelling):
        assert _lifecycle_digest(spelling) == LIFECYCLE_DIGEST

    def test_another_salt_is_another_digest(self):
        assert _lifecycle_digest("0x12345") != LIFECYCLE_DIGEST


# ── one mutant per guard ────────────────────────────────────────────────────

NL = chr(10)


def _mutant_of(
    module: ModuleType, old: str, new: str, monkeypatch: pytest.MonkeyPatch
) -> ModuleType:
    """A copy of ``module`` with ``old`` replaced by ``new`` (exactly once), never on disk."""
    source = Path(module.__file__).read_text(encoding="utf-8")
    assert source.count(old) == 1, f"mutation site not found exactly once: {old!r}"
    name = module.__name__ + "_salt_mutant"
    spec = importlib.util.spec_from_loader(name, loader=None)
    copy = importlib.util.module_from_spec(spec)
    copy.__package__ = "uvd_x402_sdk"
    copy.__file__ = module.__file__
    # dataclasses resolves string annotations through sys.modules[cls.__module__].
    monkeypatch.setitem(sys.modules, name, copy)
    exec(compile(source.replace(old, new), module.__file__, "exec"), copy.__dict__)
    return copy


class TestGuardMutations:
    """Each guard taken out: the case it refuses (or rewrites) goes through.

    The real module's verdict on the same case is pinned by the tests above; here the mutant must
    differ from it, or the guard guards nothing.
    """

    # canonical_salt

    def test_m01_without_the_bool_guard_true_is_the_salt_one(self, monkeypatch):
        m = _mutant_of(
            es,
            "if isinstance(salt, bool):  # bool is an int in Python; it is never a salt",
            "if False:",
            monkeypatch,
        )
        assert m.canonical_salt(True) == _hex64(1)

    def test_m02_without_the_range_guard_2_to_the_256_and_minus_one_pass(self, monkeypatch):
        m = _mutant_of(es, "if not 0 <= number < 2**256:", "if False:", monkeypatch)
        assert len(m.canonical_salt(2**256)) == 67
        m.canonical_salt(-1)

    def test_m03_without_the_bytes_length_guard_33_and_0_bytes_pass(self, monkeypatch):
        m = _mutant_of(es, "if not 1 <= len(raw) <= 32:", "if False:", monkeypatch)
        assert len(m.canonical_salt(bytes(33))) == 68
        assert m.canonical_salt(b"") == _hex64(0)

    def test_m14_without_the_bytes_padding_short_bytes_stay_short(self, monkeypatch):
        m = _mutant_of(
            es,
            'return "0x" + raw.rjust(32, ',
            'return "0x" + (lambda r, *_: r)(raw, ',
            monkeypatch,
        )
        assert m.canonical_salt(bytes([0x30, 0x39])) == "0x3039"

    def test_m04_reading_a_bare_str_as_hex_lets_12345_through(self, monkeypatch):
        m = _mutant_of(es, 'if salt[:2] in ("0x", "0X"):', "if True:", monkeypatch)
        m.canonical_salt("12345")

    def test_m05_reading_a_bare_decimal_as_decimal_lets_12345_through(self, monkeypatch):
        new = (
            "if _DECIMAL_DIGITS.fullmatch(salt):" + NL
            + ' ' * 12 + 'return "0x" + format(int(salt), "064x")' + NL
            + " " * 8 + "if False:"
        )
        m = _mutant_of(es, "if _DECIMAL_DIGITS.fullmatch(salt):", new, monkeypatch)
        assert m.canonical_salt("12345") == SALT_12345

    def test_m06_match_instead_of_fullmatch_lets_whitespace_and_underscore_through(
        self, monkeypatch
    ):
        m = _mutant_of(
            es,
            "if _SALT_HEX_DIGITS.fullmatch(digits):",
            "if _SALT_HEX_DIGITS.match(digits):",
            monkeypatch,
        )
        m.canonical_salt("0x3039 ")
        m.canonical_salt("0x30_39")
        m.canonical_salt("0x3039" + NL)

    def test_m07_a_wider_digit_bound_lets_33_bytes_through(self, monkeypatch):
        m = _mutant_of(
            es,
            're.compile(r"[0-9a-fA-F]{1,64}")',
            're.compile(r"[0-9a-fA-F]{1,66}")',
            monkeypatch,
        )
        assert len(m.canonical_salt("0x" + "00" * 33)) == 68

    def test_m08_without_the_hex_padding_a_short_hex_stays_short(self, monkeypatch):
        m = _mutant_of(
            es, 'digits.lower().rjust(64, "0")', "digits.lower()", monkeypatch
        )
        assert m.canonical_salt("0x3039") == "0x3039"

    def test_m09_without_lower_an_upper_case_hex_stays_upper_case(self, monkeypatch):
        m = _mutant_of(
            es, 'digits.lower().rjust(64, "0")', 'digits.rjust(64, "0")', monkeypatch
        )
        assert m.canonical_salt("0x" + "AB" * 32) == "0x" + "AB" * 32

    def test_m10_formatting_the_subclass_lets_it_write_its_own_hex(self, monkeypatch):
        m = _mutant_of(es, 'format(number, "064x")', 'format(salt, "064x")', monkeypatch)

        class Loud(int):
            def __format__(self, spec: str) -> str:
                return "zz"

        assert m.canonical_salt(Loud(12345)) == "0xzz"

    def test_m11_without_the_int_width_a_small_int_stays_short(self, monkeypatch):
        m = _mutant_of(es, 'format(number, "064x")', 'format(number, "x")', monkeypatch)
        assert m.canonical_salt(12345) == "0x3039"

    def test_m12_without_the_type_guard_a_float_is_read_as_an_int(self, monkeypatch):
        old = (
            "    raise ValueError(" + NL
            + '''        f"paymentInfo.salt must be an int, bytes or a '0x' hex str, "'''
        )
        new = '    return "0x" + format(int(salt), "064x")' + NL + old
        m = _mutant_of(es, old, new, monkeypatch)
        assert m.canonical_salt(12345.0) == SALT_12345

    def test_m13_without_the_cut_a_refused_value_is_echoed_whole(self, monkeypatch):
        m = _mutant_of(es, "    if len(text) <= 8:", "    if True:", monkeypatch)
        with pytest.raises(ValueError) as caught:
            m.canonical_salt("ab" * 32)
        assert "ab" * 32 in str(caught.value)

    def test_m15_a_longer_cut_shows_more_than_8_characters(self, monkeypatch):
        m = _mutant_of(
            es,
            'return f"{text[:8]!r}... ({len(text)} characters)"',
            'return f"{text[:15]!r}... ({len(text)} characters)"',
            monkeypatch,
        )
        with pytest.raises(ValueError) as caught:
            m.canonical_salt(NOT_PERIODIC)
        assert NOT_PERIODIC[:9] in str(caught.value)

    # the readers

    def test_r01_without_post_init_the_dataclass_keeps_an_int(self, monkeypatch):
        m = _mutant_of(
            ae, "        self.salt = canonical_salt(self.salt)", "        pass", monkeypatch
        )
        assert _pi(MAX, m).salt == MAX

    def test_r02_the_old_compute_nonce_reads_a_bare_str_as_decimal(self, monkeypatch):
        new = (
            "salt = payment_info.salt" + NL
            + " " * 8 + "if isinstance(salt, str):" + NL
            + " " * 12 + 'salt = int(salt, 16) if salt.startswith("0x") else int(salt)'
        )
        m = _mutant_of(ae, "salt = int(canonical_salt(payment_info.salt), 16)", new, monkeypatch)
        pi = _pi(AB32, m)
        pi.salt = "12345"
        assert _client(m)._compute_nonce(pi) == _nonce(12345)

    def test_r03_the_old_build_tuple_reads_a_bare_str_as_hex(self, monkeypatch):
        new = (
            "salt_int = int(pi.salt, 16) if all("
            'c in "0123456789abcdefABCDEF" for c in pi.salt) else int(pi.salt)'
        )
        m = _mutant_of(ae, "salt_int = int(canonical_salt(pi.salt), 16)", new, monkeypatch)
        pi = _pi(AB32, m)
        pi.salt = "12345"
        assert _client(m)._build_tuple(pi)[-1] == 0x12345

    def test_r04_authorize_without_the_reader_posts_a_json_number(self, monkeypatch, posted):
        m = _mutant_of(
            ae,
            '"salt": canonical_salt(payment_info.salt),',
            '"salt": payment_info.salt,',
            monkeypatch,
        )
        assert m.httpx is ae.httpx  # the recorder of `posted` answers the mutant too
        pi = _pi(AB32, m)
        pi.salt = MAX
        _client(m).authorize(pi)
        assert posted[-1]["payload"]["paymentInfo"]["salt"] == MAX

    def test_r05_the_camel_dict_without_the_reader_carries_a_json_number(self, monkeypatch):
        m = _mutant_of(ae, '"salt": canonical_salt(pi.salt),', '"salt": pi.salt,', monkeypatch)
        pi = _pi(AB32, m)
        pi.salt = MAX
        assert _client(m)._payment_info_to_camel_dict(pi)["salt"] == MAX

    def test_r06_the_old_compute_escrow_nonce_reads_an_int_as_hex(self, monkeypatch):
        m = _mutant_of(
            es,
            'int(canonical_salt(payment_info["salt"]), 16)',
            'int(str(payment_info["salt"]), 16)',
            monkeypatch,
        )
        assert _nonce(12345, m) == _nonce("0x12345")

    def test_r07_the_old_lifecycle_reader_reads_a_bare_str_as_hex(self, monkeypatch):
        m = _mutant_of(
            es,
            "    return int(canonical_salt(salt), 16)",
            "    return int(salt, 16) if isinstance(salt, str) else int(salt)",
            monkeypatch,
        )
        assert _lifecycle_salt("12345", m) == str(0x12345)

    def test_r08_the_old_deposit_nonce_reads_a_bare_str_as_decimal(self, monkeypatch):
        m = _mutant_of(
            bs,
            "salt_int = int(_deposit_salt(salt), 16)",
            'salt_int = _int(salt, "salt")',
            monkeypatch,
        )
        assert m.erc3009_deposit_nonce(CHANNEL, "12345") == _deposit_nonce_by_hand(12345)

    def test_r09_the_deposit_without_the_reader_posts_a_json_number(self, monkeypatch):
        m = _mutant_of(
            bs, "salt = _deposit_salt(deposit_salt)", "salt = deposit_salt", monkeypatch
        )
        config = m.ChannelConfig(
            payer=PAYER, payer_authorizer=PAYER, receiver=EM_PI["receiver"],
            receiver_authorizer=EM_PI["receiver"], token=EM_PI["token"], withdraw_delay=900,
        )
        requirements = {
            "network": "eip155:8453", "asset": EM_PI["token"],
            "extra": {"name": "USD Coin", "version": "2"},
        }
        payload = m.build_deposit_payload(
            _Signer(), requirements, config, 30_000, 3_000, deposit_salt=MAX, now=1_800_000_000
        )
        assert payload["deposit"]["authorization"]["erc3009Authorization"]["salt"] == MAX

    def test_r11_without_the_rename_the_deposit_error_names_payment_info(self, monkeypatch):
        m = _mutant_of(
            bs,
            'message = str(exc).replace("paymentInfo.salt", "the deposit salt", 1)',
            "message = str(exc)",
            monkeypatch,
        )
        with pytest.raises(m.BatchSettlementError) as caught:
            m.erc3009_deposit_nonce(CHANNEL, "12345")
        assert str(caught.value).startswith("paymentInfo.salt ")

    def test_r12_the_old_deposit_guard_turns_salt_zero_into_a_random_one(self, monkeypatch):
        m = _mutant_of(
            bs, "if deposit_salt is None:", "if not deposit_salt:", monkeypatch
        )
        assert _deposit_salt_sent(0, m) != _hex64(0)
        assert _CANONICAL.fullmatch(_deposit_salt_sent("", m))

    def test_r10_the_old_build_payment_info_turns_salt_zero_into_a_random_one(self, monkeypatch):
        m = _mutant_of(
            ae,
            'salt=("0x" + secrets.token_hex(32)) if salt is None else canonical_salt(salt),',
            'salt=salt or ("0x" + secrets.token_hex(32)),',
            monkeypatch,
        )
        assert _client(m).build_payment_info(EM_PI["receiver"], 1_000, salt=0).salt != _hex64(0)
