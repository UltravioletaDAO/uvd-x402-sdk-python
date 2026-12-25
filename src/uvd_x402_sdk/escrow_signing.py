"""EIP-3009 escrow pre-auth builder — sign-on-assignment (ADR-002).

Standalone, dict-based port of the escrow lock signing flow: the same
paymentInfo tuple encoding, the same ``ReceiveWithAuthorization`` typed data
and the same X-Payment-Auth wrapper the Facilitator ``POST /settle`` expects.
Ported from Execution Market's ``em_plugin_sdk.escrow_signing`` (itself derived
from :class:`~uvd_x402_sdk.advanced_escrow.AdvancedEscrowClient`); the three
mirrored implementations (this module, the EM dashboard's
``buildEscrowPreAuth`` and em-mobile) must agree byte-for-byte — pinned by the
golden vectors in ``tests/fixtures/escrow-preauth.json``.

Relationship to the rest of the SDK:

* :func:`compute_escrow_nonce` is the same math as
  ``AdvancedEscrowClient._compute_nonce`` (``AuthCaptureEscrow.getHash``),
  but takes the wire-format paymentInfo dict directly and needs no ``web3`` —
  only ``eth-abi`` / ``eth-utils`` (pulled in by ``eth-account``).
* :meth:`~uvd_x402_sdk.wallet.EnvKeyAdapter.sign_eip3009` builds the exact
  same ``ReceiveWithAuthorization`` EIP-712 digest (same domain from the
  network registry, same types, same message shape) — the one difference is
  that it always signs ``from`` = the adapter's own address, while
  :func:`build_escrow_pre_auth` signs ``from`` = the ``payer`` argument. When
  the payer IS the adapter wallet (the normal case) the two produce identical
  signature bytes given the same nonce/value/validBefore.

>>> PROTOCOL CONSTRAINT (ADR-002, verbatim) <<<
The EIP-3009 nonce is ``AuthCaptureEscrow.getHash(paymentInfo)`` which
**includes the receiver** — the escrow signature can only be created AT
ASSIGNMENT, when the worker is known. Never design flows that sign an escrow
auth before the worker is chosen ("stored pre-auth with late receiver fill"
is on-chain unsound).

Fail-loud policy: an unknown network / incomplete network config raises
``ValueError`` instead of falling back — a silent fallback would sign an
EIP-3009 authorization with the WRONG EIP-712 domain (chainId +
verifyingContract): a mismatched, wallet-draining auth.

What the payment config asserts is checked against this SDK's own tables
before anything is signed: the chain id against the network the caller
named, the USDC domain against ``VERIFIED_USDC_DOMAINS``, the escrow,
token collector, USDC and operator against
:mod:`uvd_x402_sdk.escrow_contracts` (``ESCROW_CONTRACTS``,
``ESCROW_OPERATORS``), and ``maxFeeBps`` against that chain's ceiling
(``ESCROW_MAX_FEE_BPS``). A contradiction raises ``ValueError``. So does a
network name this SDK does not register, and a chain without a row in every
one of those four tables (since 0.97.0; until 0.96.0 both were signed with a
logged warning): what cannot be checked is not signed.

The windows of the tier come from the payment config too: each one is a
whole number of seconds within ``ESCROW_MAX_TIER_WINDOWS``, and the signed
``authorizationExpiry`` is at most ``ESCROW_MAX_AUTHORIZATION_SEC`` after
signing.

On-chain limits enforced client-side:
  - bounty <= $100 (AuthCaptureEscrow deposit condition)
  - signed ``maxFeeBps`` must cover the operator's 1300 bps static fee
    (canonical 13% flat), and ``minFeeBps`` must not exceed it

SDK policy, not an on-chain limit: the signed ``maxFeeBps`` stays within the
chain's ceiling (``escrow_contracts.ESCROW_MAX_FEE_BPS``, 1800 bps).

Usage::

    import httpx
    from uvd_x402_sdk import EnvKeyAdapter, build_escrow_pre_auth

    # Full response of GET /api/v1/h2a/payment-config (Execution Market)
    config = httpx.get(
        "https://api.execution.market/api/v1/h2a/payment-config"
    ).json()

    payment_auth = build_escrow_pre_auth(
        payment_config=config,
        network="base",
        payer="0xPublisher...",
        receiver="0xWorker...",          # committed by the nonce
        amount_usd=0.10,
        deadline=task_deadline_epoch,    # release window outlasts it
        wallet=EnvKeyAdapter(),
    )
    # Send as the X-Payment-Auth header on the assignment request.

Requires ``pip install uvd-x402-sdk[wallet]`` (eth-account pulls in
``eth_abi`` / ``eth_utils``). The module itself imports lazily — a base
install can import it; the eth libs are only required when signing.

Public API (stable)
-------------------
This module is the one implementation of the escrow EIP-3009 signature.
Execution Market and Karmakadabra each kept a copy; they are to import it
from here (each drops its copy when it adopts the release that carries this).
The names in ``__all__`` are the contract: none is renamed or removed and
no positional parameter moves, and ``tests/test_escrow_signing_api.py``
pins the list and every signature, so a change that would break an
importer turns a test red here first.

* Signing: :func:`build_escrow_pre_auth` (the ``X-Payment-Auth`` header),
  :func:`compute_escrow_nonce` (``AuthCaptureEscrow.getHash``),
  :func:`canonical_salt` (the one reading of ``paymentInfo.salt``), and the
  lifecycle orders (:func:`build_lifecycle_typed_data`,
  :func:`build_lifecycle_auth`, :func:`lifecycle_auth_from_signature`).
* The signed types: ``RECEIVE_WITH_AUTHORIZATION_TYPES``,
  ``PAYMENT_INFO_TYPE``, ``PAYMENT_INFO_ABI``,
  ``ESCROW_PAYMENT_INFO_TYPEHASH`` and the ``LIFECYCLE_*`` constants.
* The guards' tables: ``VERIFIED_USDC_DOMAINS`` (chain id -> the USDC
  EIP-712 name/version read on-chain; on Robinhood Chain the token is USDG,
  ``Global Dollar`` / ``1``), ``REQUIRED_NETWORK_KEYS``,
  ``ESCROW_DEPOSIT_LIMIT_USD``, ``OPERATOR_FEE_BPS``,
  ``DEFAULT_MIN_FEE_BPS`` / ``DEFAULT_MAX_FEE_BPS``, ``USDC_DECIMALS``.
* The windows: ``ESCROW_TIER_WINDOWS``, ``REVIEW_WINDOW_SEC``,
  ``REFUND_WINDOW_SEC``, and their ceilings ``ESCROW_MAX_TIER_WINDOWS``,
  ``ESCROW_MAX_AUTHORIZATION_SEC``.

What each byte of the signature is, per chain, is pinned by the golden
vectors in ``tests/test_escrow_vectors.py`` (this SDK's own, Execution
Market's and Karmakadabra's).
"""

from __future__ import annotations

import json
import re
import secrets
import time
from decimal import Decimal
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from uvd_x402_sdk.wallet import WalletAdapter

from . import erc7702 as _erc7702
from .escrow_contracts import ESCROW_CONTRACTS, ESCROW_MAX_FEE_BPS, ESCROW_OPERATORS
from .evm_address import normalize_evm_address
from .networks.base import get_network, to_base_units

__all__ = [
    # signing
    "build_escrow_pre_auth",
    "compute_escrow_nonce",
    "canonical_salt",
    "build_lifecycle_typed_data",
    "build_lifecycle_auth",
    "lifecycle_auth_from_signature",
    # the signed types
    "RECEIVE_WITH_AUTHORIZATION_TYPES",
    "PAYMENT_INFO_TYPE",
    "PAYMENT_INFO_ABI",
    "ESCROW_PAYMENT_INFO_TYPEHASH",
    "LIFECYCLE_ACTIONS",
    "LIFECYCLE_DEFAULT_DEADLINE_SECS",
    "LIFECYCLE_DOMAIN_NAME",
    "LIFECYCLE_DOMAIN_VERSION",
    "LIFECYCLE_MAX_DEADLINE_SECS",
    "LIFECYCLE_ORDER_TYPES",
    "LIFECYCLE_PRIMARY_TYPE",
    # the guards' tables
    "VERIFIED_USDC_DOMAINS",
    "REQUIRED_NETWORK_KEYS",
    "ESCROW_DEPOSIT_LIMIT_USD",
    "OPERATOR_FEE_BPS",
    "DEFAULT_MIN_FEE_BPS",
    "DEFAULT_MAX_FEE_BPS",
    "USDC_DECIMALS",
    # the windows
    "ESCROW_TIER_WINDOWS",
    "REVIEW_WINDOW_SEC",
    "REFUND_WINDOW_SEC",
    "ESCROW_MAX_TIER_WINDOWS",
    "ESCROW_MAX_AUTHORIZATION_SEC",
]

# ── Dominios EIP-712 de USDC VERIFICADOS ON-CHAIN ────────────────────────────
# El servidor manda `usdc_domain_name`/`usdc_domain_version` en la config de pago, y
# hasta acá se le creía. Pero ese par ES el dominio con el que se firma: un valor
# equivocado produce una autorizacion que o no liquida nunca, o —peor— es valida para
# algo que no se quiso autorizar. Confiar en el servidor para el dominio es confiarle
# el significado de la firma.
#
# Esta tabla se llena LEYENDO EL CONTRATO (`name()`/`version()` del token en cada
# cadena), no copiando documentacion. Contribuida por KarmaCadabra, que corre el flujo
# en 9 cadenas y la construyo asi.
#
# Politica:
#   - cadena EN la tabla y el servidor no coincide  -> se REHUSA firmar
#   - cadena que no esta en la tabla                -> se REHUSA firmar (desde 0.97.0)
# Hasta 0.96.0 una cadena sin fila se firmaba con un aviso en el log, para no frenar
# a quien agregara una red antes que el SDK. Desde 0.97.0 una red nueva se firma
# cuando una version del SDK trae sus filas (esta tabla y las de escrow_contracts).
VERIFIED_USDC_DOMAINS: dict[int, tuple[str, str]] = {
    8453: ("USD Coin", "2"),                          # base
    1: ("USD Coin", "2"),                             # ethereum
    137: ("USD Coin", "2"),                           # polygon
    42161: ("USD Coin", "2"),                         # arbitrum
    42220: ("USDC", "2"),                             # celo
    143: ("USDC", "2"),                               # monad
    43114: ("USD Coin", "2"),                         # avalanche
    10: ("USD Coin", "2"),                            # optimism
    1187947933: ("Bridged USDC (SKALE Bridge)", "2"),  # skale
    5042: ("USDC", "2"),                              # arc (networks/evm.py ARC)
    5042002: ("USDC", "2"),                           # arc-testnet (networks/evm.py)
    # robinhood: Paxos USDG, not USDC (networks/evm.py ROBINHOOD). Su version()
    # revierte, asi que el par no se lee con name()/version(): x402-rs lo verifico
    # contra DOMAIN_SEPARATOR() (src/network.rs, USDG_ROBINHOOD).
    4663: ("Global Dollar", "1"),
}


ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"

USDC_DECIMALS = 6

# AuthCaptureEscrow deposit condition: $100 max per deposit.
ESCROW_DEPOSIT_LIMIT_USD = Decimal("100")

# StaticFeeCalculator: canonical 13% flat fee. The signed maxFeeBps MUST
# cover it or the on-chain release reverts.
OPERATOR_FEE_BPS = 1300

# Canonical fee bounds served by GET /h2a/payment-config (mirrored here as
# defaults for optional keys only — never for the EIP-712 domain).
DEFAULT_MIN_FEE_BPS = 0
DEFAULT_MAX_FEE_BPS = 1800

# EIP-712 type for the escrow flow. The token collector pulls the funds, so
# the scheme is ReceiveWithAuthorization (not TransferWithAuthorization).
RECEIVE_WITH_AUTHORIZATION_TYPES = {
    "ReceiveWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ],
}

# ABI type of the paymentInfo tuple — mirrors AdvancedEscrowClient.
_PAYMENT_INFO_ABI = (
    "(address,address,address,address,uint120,uint48,uint48,uint48,"
    "uint16,uint16,address,uint256)"
)
PAYMENT_INFO_ABI = _PAYMENT_INFO_ABI

# AuthCaptureEscrow's PaymentInfo struct, whose keccak is the typehash the
# getHash nonce starts with. Same struct on every escrow chain (Arc's x402r
# escrow included: tests/fixtures/arc-escrow-d.json records its getHash).
PAYMENT_INFO_TYPE = (
    "PaymentInfo(address operator,address payer,address receiver,"
    "address token,uint120 maxAmount,uint48 preApprovalExpiry,"
    "uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,"
    "uint16 maxFeeBps,address feeReceiver,uint256 salt)"
)

# keccak256(PAYMENT_INFO_TYPE), 0x-prefixed: what the marketplace serves as
# ``escrow.payment_info_typehash``. Equal to advanced_escrow.PAYMENT_INFO_TYPEHASH
# (bytes); kept as a literal so this module never needs eth-utils to import.
# Both equalities are pinned in tests/test_escrow_signing_api.py.
ESCROW_PAYMENT_INFO_TYPEHASH = (
    "0x" + "ae68ac7ce30c86ece8196b61a7c486d8f0061f575037fbd34e7fe4e2820c6591"
)

# Canonical fallback — same values as advanced_escrow.TIER_TIMINGS for the
# micro/standard tiers (kept as a plain dict so importing this module never
# pulls web3; the equality is pinned in tests).
ESCROW_TIER_WINDOWS: dict[str, dict[str, int]] = {
    "micro": {"pre": 3600, "auth": 7200, "refund": 86400},
    "standard": {"pre": 7200, "auth": 86400, "refund": 604800},
}

# Human review windows. Agents approve in seconds, so the short SDK tier
# windows (micro auth = 2h) work for them. A HUMAN publisher reviews on
# their own schedule — if authorizationExpiry passes before approval, the
# on-chain release REVERTS (AfterAuthorizationExpiry). So release/refund
# windows are extended to comfortably outlast the deadline + review buffer.
REVIEW_WINDOW_SEC = 7 * 24 * 3600  # >=7 days to approve after the deadline
REFUND_WINDOW_SEC = 7 * 24 * 3600  # +7 days to refund after that

# The longest window of each kind a payment config may ask for, in seconds: the
# longest this SDK defines itself (advanced_escrow.TIER_TIMINGS, the enterprise
# tier; equality pinned in tests/test_escrow_signing_rows.py). ``pre`` is the
# authorization's validBefore, so a signed lock cannot be submitted more than a
# day later. ``auth`` equals REVIEW_WINDOW_SEC, the floor applied below: the
# config cannot move authorizationExpiry past max(now, deadline) +
# REVIEW_WINDOW_SEC. Execution Market serves pre 3600 / 7200, auth 604800 and
# refund 1209600. A window above its ceiling is refused, never clamped.
ESCROW_MAX_TIER_WINDOWS: dict[str, int] = {
    "pre": 86400,  # 1 day
    "auth": 604800,  # 7 days
    "refund": 2592000,  # 30 days
}

# The latest authorizationExpiry signed, in seconds after signing. Until then the
# payer cannot take the escrow back (a refund by the payer needs it to have
# passed), and its only other input is the caller's ``deadline``. 30 days, the
# longest task deadline Execution Market accepts (deadline_hours <= 720), plus
# REVIEW_WINDOW_SEC: 37 days, the TypeScript twin's value (uvd-x402-sdk 2.104.0).
# ``now`` is the signer's clock: a deadline exactly 720 h ahead, read by a clock
# that runs behind, is refused. A later authorizationExpiry is refused.
ESCROW_MAX_AUTHORIZATION_SEC = 720 * 3600 + REVIEW_WINDOW_SEC

# Number.MAX_SAFE_INTEGER: the TypeScript twin reads every number of the config
# as a JavaScript number, so an integer beyond it cannot be the same integer there.
_MAX_SAFE_INTEGER = 2**53 - 1
_ASCII_DIGITS = re.compile(r"[0-9]+")

_REQUIRED_NETWORK_KEYS = (
    "chain_id",
    "operator",
    "escrow",
    "token_collector",
    "usdc",
    "usdc_domain_name",
    "usdc_domain_version",
)
# The keys one network of ``payment_config["escrow"]["networks"]`` must carry.
REQUIRED_NETWORK_KEYS = _REQUIRED_NETWORK_KEYS

# ── Las direcciones que la firma compromete, contra la tabla del SDK ─────────
# El dominio no es lo unico que el servidor afirma y la firma se lleva puesto:
#   chain_id        -> domain.chainId, el nonce y paymentRequirements.network
#   escrow          -> el nonce (AuthCaptureEscrow.getHash)
#   token_collector -> message.to y authorization.to
#   usdc            -> domain.verifyingContract y paymentInfo.token
#   operator        -> paymentInfo.operator y paymentInfo.feeReceiver
# Misma politica que VERIFIED_USDC_DOMAINS, con las tablas de escrow_contracts:
#   - red que el registro del SDK no conoce                     -> se REHUSA
#   - red que el SDK conoce y el servidor dice otra cadena      -> se REHUSA
#   - cadena sin fila en alguna de las cuatro tablas            -> se REHUSA
#   - cadena con fila y una direccion distinta de la de la fila -> se REHUSA
# Las direcciones se comparan en la forma en que se firman (checksum).
_REGISTERED_ADDRESS_KEYS = ("escrow", "token_collector", "usdc")

# Las tablas en las que la cadena tiene que tener fila para que se firme: lo que
# cada una contrasta deja de estar contrastado si falta la fila.
_REQUIRED_ROWS = (
    "ESCROW_CONTRACTS",  # escrow, token collector, USDC
    "ESCROW_OPERATORS",  # operator (= feeReceiver)
    "ESCROW_MAX_FEE_BPS",  # techo de maxFeeBps
    "VERIFIED_USDC_DOMAINS",  # nombre / version del dominio EIP-712 de USDC
)


def _registered_chain_id(network: str) -> int | None:
    """The chain id this SDK registers for ``network``, or ``None`` if none.

    ``eip155:<id>`` names its own chain id (ASCII digits; anything else
    raises); any other name goes through the network registry (aliases
    included: ``skale`` is ``skale-base``). A non-EVM network is registered
    with chain id 0, which no config can match (0 is a missing ``chain_id``),
    so it is refused like any other mismatch. ``None`` (a name the registry
    does not know) is refused by :func:`_check_chain_id`.
    """
    name = str(network).strip().lower()
    if name.startswith("eip155:"):
        reference = name[len("eip155:"):]
        if not (reference.isascii() and reference.isdigit()):
            raise ValueError(
                f"'{network}' names no EVM chain id (eip155:<decimal id>) — "
                "refusing to sign."
            )
        return int(reference)
    config = get_network(name)
    return None if config is None else int(config.chain_id)


def _check_chain_id(network: str, chain_id: int) -> None:
    registered = _registered_chain_id(network)
    if registered is None:
        raise ValueError(
            f"'{network}' is not a network this SDK registers (a name of its network "
            f"registry, or eip155:<decimal id>): the payment config's chain {chain_id} "
            "cannot be checked against it — refusing to sign."
        )
    if registered is not None and registered != chain_id:
        raise ValueError(
            f"Chain id mismatch for '{network}': the payment config asserts chain "
            f"{chain_id} but this SDK registers '{network}' as chain {registered} — "
            "refusing to sign."
        )


def _check_rows(network: str, chain_id: int) -> None:
    tables: dict[str, Any] = {
        "ESCROW_CONTRACTS": ESCROW_CONTRACTS,
        "ESCROW_OPERATORS": ESCROW_OPERATORS,
        "ESCROW_MAX_FEE_BPS": ESCROW_MAX_FEE_BPS,
        "VERIFIED_USDC_DOMAINS": VERIFIED_USDC_DOMAINS,
    }
    absent = [name for name in _REQUIRED_ROWS if chain_id not in tables[name]]
    if absent:
        raise ValueError(
            f"This SDK has no escrow row for chain {chain_id} ('{network}') in "
            f"{', '.join(absent)}: what the payment config asserts there cannot be "
            "checked — refusing to sign. A chain is signed once a release of this "
            "SDK carries its rows."
        )


def _check_registered_addresses(
    network: str, chain_id: int, net: dict[str, Any], to_checksum_address: Any
) -> None:
    # A chain without a row never gets here (_check_rows): the ``is not None``
    # keeps each check independent of that guard.
    contracts = ESCROW_CONTRACTS.get(chain_id)
    if contracts is not None:
        for key in _REGISTERED_ADDRESS_KEYS:
            asserted = to_checksum_address(net[key], f"the payment config's {key}")
            expected = to_checksum_address(contracts[key])
            if asserted != expected:
                raise ValueError(
                    f"Escrow address mismatch for '{network}' (chain {chain_id}): "
                    f"the payment config asserts {key} {asserted} but this SDK's "
                    f"escrow registry has {expected} — refusing to sign."
                )
    operator = ESCROW_OPERATORS.get(chain_id)
    if operator is not None and (
        to_checksum_address(net["operator"], "the payment config's operator")
        != to_checksum_address(operator)
    ):
        raise ValueError(
            f"Escrow operator mismatch for '{network}' (chain {chain_id}): the "
            f"payment config asserts operator {to_checksum_address(net['operator'])} "
            f"but this SDK's escrow registry has {to_checksum_address(operator)} — "
            "refusing to sign."
        )


def _check_fee_ceiling(network: str, chain_id: int, max_fee_bps: int) -> None:
    ceiling = ESCROW_MAX_FEE_BPS.get(chain_id)
    if ceiling is not None and max_fee_bps > ceiling:
        raise ValueError(
            f"maxFeeBps={max_fee_bps} for '{network}' (chain {chain_id}) is above "
            f"this SDK's ceiling for that chain ({ceiling} bps, ESCROW_MAX_FEE_BPS) — "
            "refusing to sign."
        )


def _config_integer(value: Any) -> int | None:
    """An integer of the payment config, or ``None`` when ``value`` is not one.

    The TypeScript twin's ``configInteger``: a number with no fraction (an int,
    or a float such as JSON ``3600.0``, which JavaScript reads as 3600), or a
    string of ASCII decimal digits only. Never a bool (``True`` is not chain 1),
    and never what ``int()`` would also take: surrounding spaces, a sign, ``_``
    separators, non-ASCII digits or a truncated fraction. Each caller checks
    the range.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)  # a plain int: what is checked is what is signed
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str) and _ASCII_DIGITS.fullmatch(value):
        try:
            return int(value)
        except ValueError:  # more digits than int() converts
            return None
    return None


def _fee_bps(value: Any, default: int, key: str) -> int:
    """A fee bound of the escrow config as the uint16 the paymentInfo signs.

    Absent or ``None``: ``default``. Otherwise a :func:`_config_integer` from 0
    to 65535, or ``ValueError``.
    """
    if value is None:
        return default
    bps = _config_integer(value)
    if bps is None or not 0 <= bps <= 65535:
        raise ValueError(
            f"Invalid {key} {value!r} in the escrow config (an integer number of "
            "bps, 0 to 65535) — refusing to sign."
        )
    return bps


def _tier_windows(tier: str, timings: Any) -> dict[str, int]:
    """The ``pre`` / ``auth`` / ``refund`` windows of ``tier``, each one checked.

    A :func:`_config_integer` number of seconds from 0 to its
    ``ESCROW_MAX_TIER_WINDOWS`` ceiling.
    """
    if not isinstance(timings, dict):
        raise ValueError(
            f"Escrow tier '{tier}' is {timings!r}, not an object of windows — "
            "refusing to sign."
        )
    windows: dict[str, int] = {}
    for key, ceiling in ESCROW_MAX_TIER_WINDOWS.items():
        given = timings.get(key)
        value = _config_integer(given)
        if value is None or value < 0:
            raise ValueError(
                f"Escrow tier '{tier}' has {given!r} as its '{key}' window, not a "
                "whole number of seconds from 0 — refusing to sign."
            )
        if value > ceiling:
            raise ValueError(
                f"Escrow tier '{tier}' asks a '{key}' window of {value} s, above this "
                f"SDK's ceiling ({ceiling} s, ESCROW_MAX_TIER_WINDOWS) — refusing to sign."
            )
        windows[key] = value
    return windows


def _require_eth_libs() -> tuple[Any, Any, Any]:
    try:
        from eth_abi import encode
        from eth_utils import keccak
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "eth-abi / eth-utils are required for escrow signing. "
            "Install them with: pip install uvd-x402-sdk[wallet]"
        ) from exc
    # Not eth_utils' to_checksum_address, which replaces a wrong checksum: a
    # mistyped address is refused here, as ethers.getAddress refuses it in the twin.
    return encode, keccak, normalize_evm_address


#: The hex digits of a salt string after its ``0x``: 1 to 64, ASCII only.
#: ``fullmatch`` (``$`` accepts a trailing newline) and never ``int(x, 16)``
#: alone, which also takes ``_``, surrounding whitespace and a second ``0x``.
_SALT_HEX_DIGITS = re.compile(r"[0-9a-fA-F]{1,64}")
_SALT_LONG_HEX = re.compile(r"[0-9a-fA-F]{65,}")
_DECIMAL_DIGITS = re.compile(r"[0-9]+")


def _shown(value: Any) -> str:
    """A refused salt in an error message: its first 8 characters and its length, never all of it.

    A refused value may not be a salt at all (64 hex digits without ``0x`` is also what a private
    key looks like), and error messages end up in logs.
    """
    text = str(int(value)) if isinstance(value, int) else value if isinstance(value, str) else ""
    if len(text) <= 8:
        return repr(text) if isinstance(value, str) else text
    return f"{text[:8]!r}... ({len(text)} characters)"


def canonical_salt(salt: Any) -> str:
    """The escrow ``paymentInfo.salt`` in its one wire form: ``"0x"`` + 64 lowercase hex.

    ``salt`` is a ``uint256`` in the PaymentInfo struct and a ``bytes32`` on the
    facilitator's wire (x402-rs ``EscrowPaymentInfo.salt: FixedBytes<32>``,
    which refuses a JSON number, a decimal string and a hex string that is not
    64 digits). Every reader of the salt in this SDK goes through here
    (:func:`compute_escrow_nonce`, :func:`build_lifecycle_typed_data`,
    ``AdvancedEscrowClient`` and its ``PaymentInfo``, the ``batch-settlement``
    deposit), so the nonce that is signed, the tuple sent on-chain and the JSON
    the facilitator reads all carry the same integer.

    Accepted:

    * an ``int`` from 0 to ``2**256 - 1`` (never a ``bool``);
    * ``bytes`` / ``bytearray`` of 1 to 32 bytes, big-endian, left-padded to
      32 (an integer's padding: ``b"0x3039"`` is six raw bytes, not 0x3039);
    * a ``str`` ``0x`` (or ``0X``) + 1 to 64 hex digits, read as ``int(s, 16)``
      and left-padded with zeros: a short or odd-length hex is that integer.

    Refused with ``ValueError``, never guessed: a ``str`` without the ``0x``
    prefix (``"12345"`` reads as decimal to one reader and as hex to another;
    until 0.114.0 this SDK read it both ways, so ``charge()`` signed one
    integer and sent another), whitespace around or inside (never trimmed),
    anything above 32 bytes (65 hex digits even with leading zeros), a
    negative integer, an empty value (``""``, ``"0x"``, ``b""``), ``_`` or
    non-ASCII digits, and any other type. The message shows the first 8
    characters of a refused value only. These edges were decided for both
    SDKs (2026-11-30); the TypeScript twin's ``canonicalEscrowSalt`` has
    the same ones.

    Args:
        salt: the salt as the caller holds it.

    Returns:
        ``"0x"`` + 64 lowercase hex digits.
    """
    if isinstance(salt, bool):  # bool is an int in Python; it is never a salt
        raise ValueError(f"paymentInfo.salt cannot be a bool: {salt!r}")
    if isinstance(salt, int):
        number = int(salt)  # a subclass's own __format__ never writes the wire
        if not 0 <= number < 2**256:
            raise ValueError(
                f"paymentInfo.salt {_shown(number)} is outside uint256 "
                "(0 to 2**256 - 1, 32 bytes)"
            )
        return "0x" + format(number, "064x")
    if isinstance(salt, (bytes, bytearray)):
        raw = bytes(salt)
        if not 1 <= len(raw) <= 32:
            raise ValueError(f"paymentInfo.salt has {len(raw)} bytes: it must have 1 to 32")
        return "0x" + raw.rjust(32, b"\x00").hex()
    if isinstance(salt, str):
        if salt[:2] in ("0x", "0X"):
            digits = salt[2:]
            if _SALT_HEX_DIGITS.fullmatch(digits):
                return "0x" + digits.lower().rjust(64, "0")
            if _SALT_LONG_HEX.fullmatch(digits):
                raise ValueError(
                    f"paymentInfo.salt {_shown(salt)} has {len(digits)} hex digits: "
                    "more than 32 bytes"
                )
            raise ValueError(
                f"paymentInfo.salt {_shown(salt)} is not 0x + 1 to 64 hex digits"
            )
        if _DECIMAL_DIGITS.fullmatch(salt):
            raise ValueError(
                f"paymentInfo.salt {_shown(salt)} has no 0x: it is decimal to one "
                "reader and hex to another, so it is not guessed. Pass an int for "
                "the decimal value, or '0x' + hex."
            )
        raise ValueError(
            f"paymentInfo.salt {_shown(salt)} must be '0x' + hex, an int or bytes"
        )
    raise ValueError(
        f"paymentInfo.salt must be an int, bytes or a '0x' hex str, "
        f"not {type(salt).__name__}"
    )


def compute_escrow_nonce(
    chain_id: int,
    escrow_address: str,
    payment_info_typehash: str,
    payment_info: dict[str, Any],
) -> str:
    """Compute the escrow EIP-3009 nonce = ``AuthCaptureEscrow.getHash``.

    ``keccak(chainId, escrow, keccak(PAYMENT_INFO_TYPEHASH, paymentInfo
    tuple with payer=0))`` — same math as
    ``AdvancedEscrowClient._compute_nonce`` but standalone: it takes the
    wire-format dict and needs no web3 (the payer slot is zeroed for the
    payer-agnostic hash; the RECEIVER is part of the hash, which is why the
    signature commits to the worker).

    Args:
        chain_id: EVM chain id.
        escrow_address: AuthCaptureEscrow contract on that chain.
        payment_info_typehash: 32-byte hex typehash from the server config.
        payment_info: paymentInfo dict exactly as serialized on the wire
            (camelCase keys: operator, receiver, token, maxAmount,
            preApprovalExpiry, authorizationExpiry, refundExpiry, minFeeBps,
            maxFeeBps, feeReceiver, salt). ``salt`` is read by
            :func:`canonical_salt`: an ``int`` is its value, ``bytes`` and
            ``0x`` hex are big-endian, and a ``str`` without ``0x`` is
            refused (until 0.114.0 an ``int`` was read as if its decimal
            digits were hex: ``12345`` hashed as ``0x12345``).

    Returns:
        32-byte hex nonce (0x-prefixed).
    """
    encode, keccak, to_checksum_address = _require_eth_libs()

    pi_tuple = (
        to_checksum_address(payment_info["operator"]),
        ZERO_ADDRESS,  # payer = 0 for the payer-agnostic hash
        to_checksum_address(payment_info["receiver"], "paymentInfo.receiver"),
        to_checksum_address(payment_info["token"]),
        int(payment_info["maxAmount"]),  # uint120
        int(payment_info["preApprovalExpiry"]),  # uint48
        int(payment_info["authorizationExpiry"]),  # uint48
        int(payment_info["refundExpiry"]),  # uint48
        int(payment_info["minFeeBps"]),  # uint16
        int(payment_info["maxFeeBps"]),  # uint16
        to_checksum_address(payment_info["feeReceiver"]),
        int(canonical_salt(payment_info["salt"]), 16),  # uint256
    )

    typehash_bytes = bytes.fromhex(payment_info_typehash.removeprefix("0x"))
    pi_hash = keccak(encode(["bytes32", _PAYMENT_INFO_ABI], [typehash_bytes, pi_tuple]))
    raw = keccak(
        encode(
            ["uint256", "address", "bytes32"],
            [chain_id, to_checksum_address(escrow_address), pi_hash],
        )
    )
    return "0x" + raw.hex()


def build_escrow_pre_auth(
    payment_config: Any,
    network: str,
    payer: str,
    receiver: str,
    amount_usd: float | str | Decimal,
    deadline: int | None,
    wallet: WalletAdapter,
    tier: str = "micro",
    delegation_resolver: "_erc7702.DelegationResolver | None" = None,
) -> str:
    """Build + sign the escrow lock authorization AT ASSIGNMENT time.

    Returns the raw JSON string for the ``X-Payment-Auth`` header — the
    marketplace backend relays it verbatim to the Facilitator ``/settle``
    after validating payer/amount/receiver. Byte-mirror of Execution
    Market's ``em_plugin_sdk.escrow_signing.build_escrow_pre_auth`` and the
    dashboard's ``buildEscrowPreAuth``.

    >>> PROTOCOL CONSTRAINT (ADR-002, verbatim) <<<
    The EIP-3009 nonce is ``AuthCaptureEscrow.getHash(paymentInfo)`` which
    **includes the receiver** — the escrow signature can only be created AT
    ASSIGNMENT, when the worker is known. Never sign an escrow auth before
    the worker is chosen.

    Args:
        payment_config: Full response of ``GET /api/v1/h2a/payment-config``
            as a dict (must contain the ``escrow`` block with ``networks``,
            ``payment_info_typehash``, fee bounds and tier timings). A
            Pydantic model exposing ``model_dump()`` is also accepted.
        network: Escrow-capable payment network key (e.g. ``"base"``), a
            name of this SDK's network registry or ``eip155:<chain id>``.
            Unknown network -> ``ValueError`` (never a silent domain
            fallback).
        payer: Publisher wallet (must match the signing wallet's address).
        receiver: Chosen worker's wallet — committed by the nonce.
        amount_usd: Bounty in USD (6-decimal USDC). Must be <= the on-chain
            deposit limit ($100).
        deadline: Task deadline (epoch seconds) or ``None``. The
            release/refund windows are extended to outlast it + a review
            buffer so a human publisher can still approve after the worker
            delivers near the deadline. Whole epoch seconds (an int, or a
            float with no fraction, within 2**53 - 1), at most 30 days ahead
            (``ESCROW_MAX_AUTHORIZATION_SEC``).
        wallet: WalletAdapter that signs the ``ReceiveWithAuthorization``
            EIP-712 typed data.
        tier: Expiry tier (``"micro"`` or ``"standard"``); windows come from
            the server config when present.

    Raises:
        ValueError: Unknown/incomplete network config, unknown tier, bounty
            outside (0, $100] or with a real digit below one base unit (float
            noise is rounded, as the settle rounds it), or a ``maxFeeBps``
            that cannot cover the operator's 1300 bps static fee. Also a
            config the SDK's tables contradict: a ``chain_id`` that is not the
            one this SDK registers for ``network``, a USDC domain other than
            ``VERIFIED_USDC_DOMAINS``' for that chain, an ``escrow``,
            ``token_collector``, ``usdc`` or ``operator`` other than the
            chain's row in ``escrow_contracts``, or a ``max_fee_bps`` above
            the chain's ``ESCROW_MAX_FEE_BPS``. Also a ``network`` this SDK
            does not register, a chain without a row in each of
            ``ESCROW_CONTRACTS``, ``ESCROW_OPERATORS``, ``ESCROW_MAX_FEE_BPS``
            and ``VERIFIED_USDC_DOMAINS``, a tier window that is not a whole
            number of seconds within ``ESCROW_MAX_TIER_WINDOWS``, and an
            ``authorizationExpiry`` more than ``ESCROW_MAX_AUTHORIZATION_SEC``
            after signing (a ``deadline`` more than 30 days ahead), a
            ``deadline`` that is not whole epoch seconds, a ``chain_id``,
            ``min_fee_bps`` or ``max_fee_bps`` that is not an integer (a
            number with no fraction, or ASCII digits), and a ``min_fee_bps``
            outside 0..1300 (the operator's static fee).
    """
    _, _, to_checksum_address = _require_eth_libs()

    # Accept a typed Pydantic payment-config model as well as the raw dict.
    if hasattr(payment_config, "model_dump"):
        payment_config = payment_config.model_dump()

    escrow_cfg = payment_config.get("escrow")
    if not isinstance(escrow_cfg, dict):
        raise ValueError(
            "payment_config has no 'escrow' block — expected the full "
            "GET /api/v1/h2a/payment-config response"
        )

    networks = escrow_cfg.get("networks") or {}
    net = networks.get(network)
    if net is None:
        raise ValueError(
            f"Unknown escrow network '{network}' — refusing to sign an "
            f"EIP-3009 authorization with a mismatched domain. "
            f"Escrow-capable networks: {sorted(networks)}"
        )
    missing = [k for k in _REQUIRED_NETWORK_KEYS if not net.get(k)]
    if missing:
        raise ValueError(
            f"Incomplete escrow config for '{network}' (missing {missing}) — "
            "refusing to sign an EIP-3009 authorization with a mismatched domain."
        )

    # La cadena, contra la red que el llamador nombro: todo lo que sigue (el
    # dominio, las filas de las tablas, lo que se firma) se busca por este chain id.
    _cid = _config_integer(net["chain_id"])
    if _cid is None or not 0 < _cid <= _MAX_SAFE_INTEGER:
        raise ValueError(
            f"Invalid chain_id {net['chain_id']!r} for '{network}' (a positive "
            "integer) — refusing to sign."
        )
    _check_chain_id(network, _cid)
    # Una fila en cada tabla, o no se firma: sin fila no hay contra que contrastar.
    _check_rows(network, _cid)

    # El dominio con el que se va a firmar, contra la verdad leida de la cadena.
    _verificado = VERIFIED_USDC_DOMAINS.get(_cid)
    _afirmado = (str(net["usdc_domain_name"]), str(net["usdc_domain_version"]))
    if _verificado is not None and _afirmado != _verificado:
        raise ValueError(
            f"EIP-712 domain mismatch for '{network}' (chain {_cid}): the payment "
            f"config asserts name/version {_afirmado} but the on-chain-verified domain "
            f"is {_verificado} — refusing to sign. A wrong domain produces an "
            f"authorization that either never settles or authorizes something else."
        )

    # Escrow, token collector, USDC y operador, contra escrow_contracts.
    _check_registered_addresses(network, _cid, net, to_checksum_address)

    typehash = escrow_cfg.get("payment_info_typehash")
    if not typehash:
        raise ValueError(
            "payment_config.escrow.payment_info_typehash is missing — cannot "
            "compute the AuthCaptureEscrow.getHash nonce."
        )
    # The typehash is a constant of the escrow contract, not a setting: the
    # nonce hashes it, and a nonce that is not the escrow's getHash can never
    # be used by the token collector. Checked here, as Karmakadabra checked it
    # in its own copy, so the lock fails before signing instead of on-chain.
    if str(typehash).strip().lower().removeprefix("0x") != (
        ESCROW_PAYMENT_INFO_TYPEHASH.removeprefix("0x")
    ):
        raise ValueError(
            f"payment_config.escrow.payment_info_typehash is {typehash!r}, not "
            f"AuthCaptureEscrow's PaymentInfo typehash {ESCROW_PAYMENT_INFO_TYPEHASH} "
            "— refusing to sign: the nonce would not be the escrow's getHash and "
            "the lock would revert."
        )
    # The value the guard accepted, in the one spelling compute_escrow_nonce
    # reads: a "0X" prefix or surrounding whitespace would otherwise reach
    # bytes.fromhex and fail there with a message that does not name it.
    typehash = "0x" + str(typehash).strip().lower().removeprefix("0x")

    amount = Decimal(str(amount_usd))
    if amount <= 0:
        raise ValueError(f"Bounty must be positive, got {amount}")
    deposit_limit = Decimal(
        str(escrow_cfg.get("deposit_limit_usd", ESCROW_DEPOSIT_LIMIT_USD))
    )
    if amount > deposit_limit:
        raise ValueError(
            f"Bounty ${amount} exceeds the on-chain escrow deposit limit "
            f"(${deposit_limit})."
        )

    min_fee_bps = _fee_bps(escrow_cfg.get("min_fee_bps"), DEFAULT_MIN_FEE_BPS, "min_fee_bps")
    max_fee_bps = _fee_bps(escrow_cfg.get("max_fee_bps"), DEFAULT_MAX_FEE_BPS, "max_fee_bps")
    # The capture takes the operator's static fee, and the escrow requires
    # minFeeBps <= fee <= maxFeeBps: a floor above the fee locks funds that the
    # capture can never move.
    if not 0 <= min_fee_bps <= OPERATOR_FEE_BPS:
        raise ValueError(
            f"minFeeBps={min_fee_bps} must be between 0 and the operator's "
            f"{OPERATOR_FEE_BPS} bps static fee — the on-chain capture would revert."
        )
    if max_fee_bps < OPERATOR_FEE_BPS:
        raise ValueError(
            f"maxFeeBps={max_fee_bps} cannot cover the operator's "
            f"{OPERATOR_FEE_BPS} bps static fee — the on-chain release would "
            "revert."
        )
    _check_fee_ceiling(network, _cid, max_fee_bps)

    # The config's tier unless it is absent or null, as the twin reads it
    # (``cfg.tiers?.[tier] ?? ESCROW_TIER_WINDOWS[tier]``): an empty or falsy
    # tier is the config's, and refused, never replaced by the SDK's.
    served = escrow_cfg.get("tier_timings")
    served = served if isinstance(served, dict) else {}
    timings = served.get(tier)
    if timings is None:
        timings = ESCROW_TIER_WINDOWS.get(tier)
    if timings is None:
        raise ValueError(
            f"Unknown escrow tier '{tier}' — known tiers: "
            f"{sorted(set(served) | set(ESCROW_TIER_WINDOWS))}"
        )
    timings = _tier_windows(tier, timings)

    now = int(time.time())
    # The settle's conversion: float noise rounds, a real digit below one base
    # unit raises before signing (int() truncated 0.3 - 0.1 to 199999).
    atomic = to_base_units(amount, USDC_DECIMALS, unit=f"USDC on {network}")

    # The release window must outlast the human review. Base it on the task
    # deadline (the worker delivers near it) plus a generous buffer, and
    # never shorter than the SDK tier window. preApprovalExpiry stays short —
    # the lock executes immediately at assignment.
    if isinstance(deadline, float) and deadline.is_integer():
        deadline = int(deadline)
    whole = isinstance(deadline, int) and not isinstance(deadline, bool)
    whole = whole and abs(deadline) <= _MAX_SAFE_INTEGER  # the twin's isSafeInteger
    if deadline is not None and not whole:
        raise ValueError(
            f"deadline {deadline!r} is not whole epoch seconds — refusing to sign: "
            "the expiries signed in the nonce would not be the ones sent."
        )
    review_base = max(now, deadline or now)
    auth_expiry = max(now + timings["auth"], review_base + REVIEW_WINDOW_SEC)
    if auth_expiry - now > ESCROW_MAX_AUTHORIZATION_SEC:
        raise ValueError(
            f"authorizationExpiry {auth_expiry} would be {auth_expiry - now} s after "
            f"signing (deadline {deadline}), above this SDK's ceiling "
            f"({ESCROW_MAX_AUTHORIZATION_SEC} s, ESCROW_MAX_AUTHORIZATION_SEC) — "
            "refusing to sign."
        )
    refund_expiry = max(now + timings["refund"], auth_expiry + REFUND_WINDOW_SEC)

    payment_info: dict[str, Any] = {
        "operator": to_checksum_address(net["operator"]),
        "receiver": to_checksum_address(receiver, "receiver"),
        "token": to_checksum_address(net["usdc"]),
        "maxAmount": str(atomic),
        "preApprovalExpiry": now + timings["pre"],
        "authorizationExpiry": auth_expiry,
        "refundExpiry": refund_expiry,
        "minFeeBps": min_fee_bps,
        "maxFeeBps": max_fee_bps,
        "feeReceiver": to_checksum_address(net["operator"]),
        "salt": "0x" + secrets.token_hex(32),
    }

    nonce = compute_escrow_nonce(
        _cid, net["escrow"], typehash, payment_info
    )

    typed = {
        "domain": {
            # The pair the domain check compared, not the raw config values: a
            # version written as the number 2 would be checked as "2" and
            # signed as 2, another digest.
            "name": _afirmado[0],
            "version": _afirmado[1],
            "chainId": _cid,
            "verifyingContract": to_checksum_address(net["usdc"]),
        },
        "types": RECEIVE_WITH_AUTHORIZATION_TYPES,
        # Mismo motivo que en la orden de ciclo de vida: no entra al digest,
        # pero un `WalletAdapter` de navegador que envuelva viem lo necesita
        # para firmar. El gemelo lo emite (`escrow-preauth.ts:454`).
        "primaryType": "ReceiveWithAuthorization",
        "message": {
            "from": to_checksum_address(payer, "payer"),
            "to": to_checksum_address(net["token_collector"]),
            "value": atomic,
            "validAfter": 0,
            "validBefore": payment_info["preApprovalExpiry"],
            "nonce": bytes.fromhex(nonce.removeprefix("0x")),
        },
    }

    # ── EIP-7702: a DELEGATED payer cannot settle a raw ECDSA authorization ──
    # Once a gasless-wallet provider delegates the payer's EOA, the address has code
    # and USDC validates via ERC-1271 only — raw ECDSA reverts (0x151d90fe) and the
    # lock fails on-chain. Measured in production: 14 of 14 delegated payers failed;
    # the one plain EOA locked fine. See uvd_x402_sdk.erc7702.
    #
    # THREE STATES, and the third is the one that matters: an UNKNOWN delegation is
    # NOT "not delegated". Collapsing None to False is exactly how this survived eight
    # days — signing raw for an account that can never settle it, silently.
    #
    # AND THE DIALECT DEPENDS ON THE TARGET (fixed 2026-08-25). "Delegated" is not one
    # signature scheme: the account-envelope wrap is Alchemy-SMA-specific. A delegate
    # that validates plain ECDSA via ERC-1271 (Execution Market's FeedbackDelegate, and
    # the standard 1271 smart-EOA pattern) needs the ORDINARY signature — wrapping it is
    # as unsettleable as signing raw for an SMA. So gate the wrap on the target.
    delegated, target = _erc7702.resolve_delegation(payer, network, delegation_resolver)
    if delegated is None and delegation_resolver is not None:
        raise ValueError(
            f"could not determine whether {payer} is EIP-7702-delegated on "
            f"{network} (the resolver gave no verdict) — refusing to sign an escrow "
            f"authorization blindly: the wrong dialect is unsettleable on-chain and "
            f"the failure only shows up at lock time. Retry when the chain is readable."
        )
    if delegated and (_erc7702.needs_account_wrap(target) or target is None):
        # SMA-wrap: the known Alchemy account, OR a legacy bool-only resolver that could
        # not tell us the target (target is None) — for which we keep the pre-fix
        # behaviour rather than silently changing what those callers got. A resolver that
        # returns the target lands a non-SMA delegate in the `else` (plain) branch below.
        inner = _erc7702.eip712_digest(typed["domain"], typed["types"], typed["message"])
        signature = _erc7702.sign_eip3009_for_delegated(
            wallet=wallet, inner_digest=inner,
            chain_id=_cid, account=to_checksum_address(payer),
        )
        signed = {"signature": signature}
    else:
        # Plain ECDSA — a non-delegated EOA, OR a delegate that accepts the EOA's own
        # signature via ERC-1271 (FeedbackDelegate et al.).
        signed = wallet.sign_typed_data(typed)

    # Raw JSON (NOT base64): the backend relays this verbatim to the
    # Facilitator /settle after validating payer/amount/receiver.
    return json.dumps(
        {
            "x402Version": 2,
            "scheme": "escrow",
            "payload": {
                "authorization": {
                    "from": to_checksum_address(payer),
                    "to": to_checksum_address(net["token_collector"]),
                    "value": str(atomic),
                    "validAfter": "0",
                    "validBefore": str(payment_info["preApprovalExpiry"]),
                    "nonce": nonce,
                },
                "signature": signed["signature"],
                "paymentInfo": payment_info,
            },
            "paymentRequirements": {
                "scheme": "escrow",
                "network": f"eip155:{_cid}",
            },
        },
        separators=(",", ":"),
    )


# =============================================================================
# ORDEN DE CICLO DE VIDA DEL ESCROW — release / refundInEscrow
# =============================================================================
#
# `release` y `refundInEscrow` mueven plata que YA esta depositada, asi que no
# llevan firma ERC-3009: no queda transferencia que autorizar. Lo que queda
# abierto es la otra mitad — QUIEN tiene derecho a pedir el movimiento — y hasta
# ahora la respuesta era "el que llame". El 2026-08-30 alguien lo sondeo: cinco
# llamadas de un tercero con `paymentInfo` fabricado, dos minadas, gas gastado.
#
# El facilitador (x402-rs, `src/payment_operator/lifecycle_auth.rs`, PR #21) ya
# verifica una orden EIP-712 firmada por la parte a la que la accion pertenece.
# Esto es el otro extremo del cable: lo que la FIRMA.
#
#   | accion           | firmantes aceptados                                     |
#   |------------------|---------------------------------------------------------|
#   | release          | el payer; el dueno del operador (`FEE_RECIPIENT()`)     |
#   | refundInEscrow   | el receiver; el dueno del operador; el payer, pero solo  |
#   |                  | pasado `authorizationExpiry`                             |
#
# El dueno del operador se lee con `FEE_RECIPIENT()` en los operadores v1/v2 y con
# `FEE_RECEIVER()` en los v3 (Arc; `advanced_escrow.ESCROW_GENERATIONS`).
#
# El receiver NUNCA puede hacer release (auto-pagarse es justo lo que el escrow
# existe para impedir) y el payer NUNCA puede refundear antes del vencimiento
# (eso es el chargeback).
#
# La orden se firma sobre el MISMO `paymentInfo` que se envia, asi que ningun
# lado recomputa `getHash` y no hay nada que derive.
#
# Modos del facilitador (`ESCROW_LIFECYCLE_AUTH`): `off` (default, ni la mira),
# `log` (verifica si viene, registra el veredicto, no rechaza) y `enforce`. Por
# eso `lifecycle_signer` es OPCIONAL en todo el camino: sin el, el pedido sale
# exactamente como salia antes.

# Dominio EIP-712. `chainId` es el de la red del pago; NO hay
# `verifyingContract` porque `paymentInfo.operator` ya viaja dentro del struct
# firmado. Copiado de lifecycle_auth.rs:69-70 (DOMAIN_NAME / DOMAIN_VERSION).
LIFECYCLE_DOMAIN_NAME = "x402 escrow lifecycle"
LIFECYCLE_DOMAIN_VERSION = "1"

# Techo de `deadline` del facilitador: 900 s (lifecycle_auth.rs:64,
# DEFAULT_MAX_DEADLINE_SECS). Una orden filtrada no es un permiso permanente.
LIFECYCLE_MAX_DEADLINE_SECS = 900

# El default que firmamos deja 300 s de colchon contra el techo. Firmar los 900
# exactos es una orden que un reloj del facilitador atrasado cinco segundos ya
# lee como `deadline_too_far`: el margen no es cosmetico, es lo que separa una
# orden valida de un rechazo que el llamador no puede explicar.
LIFECYCLE_DEFAULT_DEADLINE_SECS = 600

# Los dos valores de wire, que son tambien los que entran a la firma
# (lifecycle_auth.rs:130-133, `LifecycleAction::as_str`).
LIFECYCLE_ACTIONS = ("release", "refundInEscrow")

# El nombre del struct raiz del documento EIP-712. `types` tiene dos entradas y
# solo una es la raiz; ethers y eth-account la DEDUCEN, pero viem no: sin este
# campo `signTypedData` tira antes de mostrarle nada al usuario, y la ruta del
# navegador queda cerrada. El gemelo TypeScript lo emite desde su primer dia
# (`lifecycle-auth.ts:422`); aca falto hasta 0.80.0.
LIFECYCLE_PRIMARY_TYPE = "LifecycleOrder"

# El type string de `PaymentInfo` es el de AuthCaptureEscrow VERBATIM — el mismo
# que este SDK ya tipa para ERC-3009 (`_PAYMENT_INFO_ABI` arriba). El orden de
# los campos es parte del type hash: reordenarlo invalida toda orden emitida.
# Espejo exacto de lifecycle_auth.rs:73-99.
LIFECYCLE_ORDER_TYPES: dict[str, list[dict[str, str]]] = {
    "LifecycleOrder": [
        {"name": "action", "type": "string"},
        {"name": "amount", "type": "uint256"},
        {"name": "deadline", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
        {"name": "paymentInfo", "type": "PaymentInfo"},
    ],
    "PaymentInfo": [
        {"name": "operator", "type": "address"},
        {"name": "payer", "type": "address"},
        {"name": "receiver", "type": "address"},
        {"name": "token", "type": "address"},
        {"name": "maxAmount", "type": "uint120"},
        {"name": "preApprovalExpiry", "type": "uint48"},
        {"name": "authorizationExpiry", "type": "uint48"},
        {"name": "refundExpiry", "type": "uint48"},
        {"name": "minFeeBps", "type": "uint16"},
        {"name": "maxFeeBps", "type": "uint16"},
        {"name": "feeReceiver", "type": "address"},
        {"name": "salt", "type": "uint256"},
    ],
}

# Las 11 claves que el paymentInfo de wire DEBE traer. `payer` no esta: viaja
# como hermano (`payload.payer`), no adentro del paymentInfo — asi lo arma el
# facilitador (`ContractPaymentInfo::from_lifecycle_payload`, types.rs:275-290).
_LIFECYCLE_PI_KEYS = (
    "operator",
    "receiver",
    "token",
    "maxAmount",
    "preApprovalExpiry",
    "authorizationExpiry",
    "refundExpiry",
    "minFeeBps",
    "maxFeeBps",
    "feeReceiver",
    "salt",
)


def _salt_to_int(salt: Any) -> int:
    """``salt`` es bytes32 en el wire y uint256 en la firma.

    El facilitador lo convierte con ``U256::from_be_bytes`` (types.rs:288): el
    hex del wire entra al struct firmado como ENTERO. Mandarlo como string a
    eth-account produciria otro digest y un ``bad_signature`` mudo. Se lee con
    :func:`canonical_salt`, el mismo criterio que el nonce del escrow.
    """
    return int(canonical_salt(salt), 16)


def _uint_a_str(valor: Any, campo: str) -> str:
    """Un uint del mensaje, como STRING decimal.

    No es cosmetica y no toca el digest: ``eth-account`` decodifica un uint
    escrito como entero o como string decimal al mismo valor (medido). Lo que
    cambia es lo que sobrevive un ``json.dumps`` -> ``JSON.parse``, y este
    documento viaja como JSON a un navegador.

    Un ``salt`` es de 32 bytes: como numero JSON, ``JSON.parse`` lo entrega
    redondeado a un ``double`` y el navegador firma OTRO struct. Medido con el
    salt ``0xab*32``: Python firmo ``0x15a8587e…`` y viem, leyendo el mismo
    documento por JSON, ``0x4c88c56a…``. Ningun error, ninguna advertencia —
    solo una orden que el facilitador rechaza como ``bad_signature`` y que
    ninguna de las dos puntas puede explicar. El gemelo TypeScript emite
    strings por esta misma razon (``toUintString``).
    """
    if isinstance(valor, bool):  # bool es int en Python; nunca es un uint de estos
        raise ValueError(f"{campo} invalido: {valor!r}")
    if isinstance(valor, int):
        entero = valor
    elif isinstance(valor, str):
        entero = int(valor, 16) if valor[:2].lower() == "0x" else int(valor)
    else:
        raise ValueError(f"{campo} invalido: {valor!r}")
    if entero < 0:
        raise ValueError(f"{campo} debe ser >= 0, llego {valor!r}")
    return str(entero)


def _nonce_to_bytes32(nonce: Any) -> bytes:
    if isinstance(nonce, (bytes, bytearray)):
        raw = bytes(nonce)
    elif isinstance(nonce, str):
        raw = bytes.fromhex(nonce[2:] if nonce[:2].lower() == "0x" else nonce)
    else:
        raise ValueError(f"lifecycleAuth.nonce invalido: {nonce!r}")
    if len(raw) != 32:
        raise ValueError(
            f"lifecycleAuth.nonce debe ser de 32 bytes, llegaron {len(raw)}"
        )
    return raw


def build_lifecycle_typed_data(
    action: str,
    payment_info: dict[str, Any],
    payer: str,
    amount: int,
    chain_id: int,
    deadline: int,
    nonce: Any,
) -> dict[str, Any]:
    """El EIP-712 exacto que una orden de ciclo de vida firma.

    Separado de :func:`build_lifecycle_auth` porque es la costura util: es lo
    que hay que espejar en el gemelo TypeScript, y lo que un test puede
    manosear campo por campo para comprobar que la firma deja de verificar.

    Args:
        action: ``"release"`` o ``"refundInEscrow"``.
        payment_info: el paymentInfo TAL CUAL se serializa en el wire
            (camelCase, ``salt`` en hex). Se firma este mismo dict, que es lo
            que evita que las dos puntas deriven.
        payer: el payer del escrow — viaja como ``payload.payer``, no adentro
            de ``payment_info``.
        amount: el monto en unidades atomicas, el MISMO que ``payload.amount``.
        chain_id: chain id EVM de la red del pago.
        deadline: unix segundos tras los cuales la orden esta muerta.
        nonce: 32 bytes (hex o bytes).

    Raises:
        ValueError: accion desconocida, monto negativo, o un paymentInfo al que
            le falta un campo. Nada se completa por default: un campo inventado
            es una firma sobre un struct distinto del que se envia, o sea un
            rechazo que el llamador no puede diagnosticar.
    """
    _, _, to_checksum_address = _require_eth_libs()

    if action not in LIFECYCLE_ACTIONS:
        raise ValueError(
            f"accion de ciclo de vida desconocida {action!r}; "
            f"el facilitador solo firma {LIFECYCLE_ACTIONS}"
        )
    if not isinstance(amount, int) or isinstance(amount, bool) or amount < 0:
        raise ValueError(f"amount debe ser un entero >= 0, llego {amount!r}")

    faltan = [k for k in _LIFECYCLE_PI_KEYS if k not in payment_info]
    if faltan:
        raise ValueError(
            f"al paymentInfo le faltan campos que entran a la firma: {faltan}. "
            "Se firma el paymentInfo que se envia; completar un campo por "
            "default firmaria un struct distinto del que llega al facilitador."
        )

    return {
        "domain": {
            "name": LIFECYCLE_DOMAIN_NAME,
            "version": LIFECYCLE_DOMAIN_VERSION,
            "chainId": int(chain_id),
        },
        "types": LIFECYCLE_ORDER_TYPES,
        # NO entra al digest: EIP-712 hashea dominio + tipos + mensaje, y el
        # firmante de este SDK (`EnvKeyAdapter`) lee domain/types/message por
        # nombre e ignora el resto. Esta aca porque el documento es un tipo de
        # WIRE: viaja como JSON a un navegador, y viem lo exige.
        "primaryType": LIFECYCLE_PRIMARY_TYPE,
        # Cada uint va como STRING decimal, igual que el gemelo. El digest es
        # el mismo (eth-account decodifica las dos formas); lo que cambia es
        # que el documento sobrevive el viaje por JSON al navegador. Ver
        # `_uint_a_str`: con `salt` como numero, JSON.parse lo redondea y el
        # navegador firma otro struct, en silencio.
        "message": {
            "action": action,
            "amount": _uint_a_str(amount, "amount"),
            "deadline": _uint_a_str(deadline, "deadline"),
            # HEX, no `bytes`: el documento es un tipo de WIRE y `json.dumps`
            # no serializa bytes — con bytes aca, mandarselo a un navegador
            # tira `TypeError` antes de que viem lo vea. El gemelo emite hex
            # (`nonceToBytes32`), y `eth-account` decodifica las dos formas
            # para un `bytes32`: el digest es el mismo, medido.
            "nonce": "0x" + _nonce_to_bytes32(nonce).hex(),
            "paymentInfo": {
                "operator": to_checksum_address(payment_info["operator"]),
                "payer": to_checksum_address(payer, "payer"),
                "receiver": to_checksum_address(
                    payment_info["receiver"], "paymentInfo.receiver"
                ),
                "token": to_checksum_address(payment_info["token"]),
                "maxAmount": _uint_a_str(
                    payment_info["maxAmount"], "paymentInfo.maxAmount"
                ),
                "preApprovalExpiry": _uint_a_str(
                    payment_info["preApprovalExpiry"], "paymentInfo.preApprovalExpiry"
                ),
                "authorizationExpiry": _uint_a_str(
                    payment_info["authorizationExpiry"],
                    "paymentInfo.authorizationExpiry",
                ),
                "refundExpiry": _uint_a_str(
                    payment_info["refundExpiry"], "paymentInfo.refundExpiry"
                ),
                "minFeeBps": _uint_a_str(
                    payment_info["minFeeBps"], "paymentInfo.minFeeBps"
                ),
                "maxFeeBps": _uint_a_str(
                    payment_info["maxFeeBps"], "paymentInfo.maxFeeBps"
                ),
                "feeReceiver": to_checksum_address(payment_info["feeReceiver"]),
                # uint256 en la firma, bytes32 en el wire — ver `_salt_to_int`.
                "salt": str(_salt_to_int(payment_info["salt"])),
            },
        },
    }


def build_lifecycle_auth(
    action: str,
    payment_info: dict[str, Any],
    payer: str,
    amount: int,
    chain_id: int,
    wallet: WalletAdapter,
    deadline: int | None = None,
    nonce: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Firma la orden y devuelve el bloque ``payload.lifecycleAuth`` completo.

    Es el primer eslabon del enforce: el facilitador ya verifica estas ordenes
    en modo ``log`` y midio CERO firmas en 17 dias de trafico (2.953
    release/refund, 22 pagadores, 9 redes) — el campo no existia y nadie lo
    mandaba. Con ``enforce`` hoy se rechazaria el 100%.

    El SDK NO lee llaves del entorno por su cuenta: el firmante se INYECTA.
    Cualquier :class:`~uvd_x402_sdk.wallet.WalletAdapter` sirve
    (``EnvKeyAdapter``, un KMS, una wallet de navegador).

    Args:
        action: ``"release"`` o ``"refundInEscrow"``.
        payment_info: paymentInfo de wire (camelCase), el mismo que se envia.
        payer: el payer del escrow (``payload.payer``).
        amount: monto atomico, el MISMO que ``payload.amount``.
        chain_id: chain id EVM.
        wallet: el firmante. Debe ser el payer, el receiver o el dueno del
            operador segun la accion — la tabla de arriba.
        deadline: unix segundos. Default: ``now + 600``.
        nonce: 32 bytes en hex. Default: uno aleatorio. Distinto POR ORDEN — el
            facilitador lo consume al aceptar (los settles parciales de streams
            emiten uno por delta).
        now: unix segundos, para tests. Default: el reloj.

    Returns:
        ``{"signer", "deadline", "nonce", "signature"}``, listo para colgar de
        ``payload.lifecycleAuth``.

    Raises:
        ValueError: si el deadline ya vencio o pasa el techo de 900 s del
            facilitador. Se falla ACA y no alla: una orden fuera de ventana es
            un ``expired`` / ``deadline_too_far`` que en ``enforce`` es plata
            atascada, y el llamador no tiene el log para verlo.
    """
    ahora = int(time.time()) if now is None else int(now)
    plazo = (
        ahora + LIFECYCLE_DEFAULT_DEADLINE_SECS if deadline is None else int(deadline)
    )
    nonce_hex = "0x" + secrets.token_hex(32) if nonce is None else nonce

    if plazo < ahora:
        raise ValueError(
            f"el deadline {plazo} ya paso (ahora {ahora}): el facilitador la "
            "descarta como `expired`"
        )
    if plazo - ahora > LIFECYCLE_MAX_DEADLINE_SECS:
        raise ValueError(
            f"el deadline {plazo} esta {plazo - ahora} s adelante y el techo del "
            f"facilitador es {LIFECYCLE_MAX_DEADLINE_SECS} s "
            "(`deadline_too_far`): una orden filtrada no puede ser un permiso "
            "permanente"
        )

    typed = build_lifecycle_typed_data(
        action=action,
        payment_info=payment_info,
        payer=payer,
        amount=amount,
        chain_id=chain_id,
        deadline=plazo,
        nonce=nonce_hex,
    )
    firmada = wallet.sign_typed_data(typed)

    return {
        "signer": wallet.get_address(),
        "deadline": plazo,
        "nonce": "0x" + _nonce_to_bytes32(nonce_hex).hex(),
        "signature": firmada["signature"],
    }


def _sig_to_hex(signature: Any) -> str:
    """Normaliza la firma a `0x` + 130 hex, sin aceptar nada de otro largo.

    Una firma corta o larga no es un `Verdict` del facilitador: es un
    `bad_signature` mudo que no dice cual de las dos puntas la trunco.
    """
    if isinstance(signature, (bytes, bytearray)):
        raw = bytes(signature)
    elif isinstance(signature, str):
        s = signature[2:] if signature[:2].lower() == "0x" else signature
        try:
            raw = bytes.fromhex(s)
        except ValueError as exc:
            raise ValueError(
                f"lifecycleAuth.signature no es hex: {signature!r}"
            ) from exc
    else:
        raise ValueError(f"lifecycleAuth.signature invalida: {signature!r}")
    if len(raw) != 65:
        raise ValueError(
            f"lifecycleAuth.signature debe ser de 65 bytes (r||s||v), "
            f"llegaron {len(raw)}"
        )
    return "0x" + raw.hex()


def lifecycle_auth_from_signature(
    typed_data: dict[str, Any],
    signature: Any,
    signer: str,
) -> dict[str, Any]:
    """Arma el bloque ``payload.lifecycleAuth`` con una firma HECHA AFUERA.

    El otro extremo de :func:`build_lifecycle_auth`: aca la llave no esta en el
    proceso. El backend arma el typed data con
    :func:`build_lifecycle_typed_data`, se lo pasa a un navegador (o a un KMS,
    o a un tercero), y recibe de vuelta SOLO los 65 bytes. Esto los une.

    ``deadline`` y ``nonce`` NO se pasan por separado: salen del mismo
    ``typed_data`` que se firmo. Aceptarlos aparte seria dejar que el bloque de
    wire declare una ventana distinta de la que entro al digest — un
    ``bad_signature`` que ninguna de las dos puntas puede nombrar.

    La firma se VERIFICA contra ``signer`` antes de devolver nada. Transportar
    una orden ajena sin recuperar el firmante es mandar plata a un
    ``bad_signature`` remoto: el error llega sin decir si estaba mal la firma,
    el firmante o el typed data. Aca si se puede decir.

    Args:
        typed_data: lo que devolvio :func:`build_lifecycle_typed_data`.
        signature: los 65 bytes (hex con o sin ``0x``, o ``bytes``).
        signer: la direccion que dice haber firmado.

    Returns:
        ``{"signer", "deadline", "nonce", "signature"}`` — el MISMO dict que
        :func:`build_lifecycle_auth` produce para ese nonce y ese deadline.

    Raises:
        ValueError: typed data que no es una ``LifecycleOrder``, firma de largo
            equivocado, o una firma que recupera a otra direccion.
        ImportError: sin ``eth-account`` no hay con que recuperar al firmante,
            y devolver la orden sin verificar es justo lo que esto evita.
    """
    _, _, to_checksum_address = _require_eth_libs()

    try:
        from eth_account import Account
        from eth_account.messages import encode_typed_data
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "eth-account es necesario para verificar una orden firmada afuera. "
            "Instalalo con: pip install uvd-x402-sdk[signer]"
        ) from exc

    if not isinstance(typed_data, dict) or "message" not in typed_data:
        raise ValueError(
            "typed_data debe ser lo que devuelve build_lifecycle_typed_data"
        )
    mensaje = typed_data["message"]
    # `primaryType` ausente se TOLERA: todo documento que salio de 0.78.0 y
    # 0.79.0 no lo trae, y un backend que lo guardo antes de mandarlo a firmar
    # tiene uno de esos en la mano. Presente y equivocado no se tolera: es una
    # firma sobre otro struct del que el bloque de wire dice llevar. (El gemelo
    # TypeScript exige el campo porque nunca emitio un documento sin el —
    # `lifecycle-auth.ts:554`.)
    declarada = typed_data.get("primaryType")
    if declarada is not None and declarada != LIFECYCLE_PRIMARY_TYPE:
        raise ValueError(
            f"typed_data.primaryType debe ser {LIFECYCLE_PRIMARY_TYPE!r}, "
            f"llego {declarada!r}: pasa el documento que devolvio "
            "build_lifecycle_typed_data, sin tocarlo"
        )
    dominio = typed_data.get("domain") or {}
    if (
        dominio.get("name") != LIFECYCLE_DOMAIN_NAME
        or dominio.get("version") != LIFECYCLE_DOMAIN_VERSION
    ):
        raise ValueError(
            f"el dominio no es el de una orden de ciclo de vida "
            f"({LIFECYCLE_DOMAIN_NAME!r} v{LIFECYCLE_DOMAIN_VERSION}): "
            f"llego {dominio!r}"
        )
    faltan = [k for k in ("action", "amount", "deadline", "nonce") if k not in mensaje]
    if faltan:
        raise ValueError(f"al typed data le faltan campos de la orden: {faltan}")

    firma = _sig_to_hex(signature)
    declarado = to_checksum_address(signer, "signer")

    signable = encode_typed_data(
        domain_data=typed_data["domain"],
        message_types=typed_data["types"],
        message_data=mensaje,
    )
    recuperado = Account.recover_message(signable, signature=bytes.fromhex(firma[2:]))
    if to_checksum_address(recuperado) != declarado:
        raise ValueError(
            f"la firma recupera a {recuperado} y el signer declarado es "
            f"{declarado}: el facilitador lo rechazaria como `bad_signature` "
            "sin decir cual de los dos estaba mal"
        )

    return {
        "signer": declarado,
        "deadline": int(mensaje["deadline"]),
        "nonce": "0x" + _nonce_to_bytes32(mensaje["nonce"]).hex(),
        "signature": firma,
    }
