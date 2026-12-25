"""The one reading of an EVM address this SDK signs a payment to.

:func:`normalize_evm_address` gives the EIP-55 checksum form of an address, or
refuses it, with the verdict of ``ethers.getAddress`` (what the TypeScript SDK
passes the recipient through before it signs). The exact payment
(``X402Client.create_authorization``, and ``fetch`` through it), the
``sign_eip3009`` of both wallet adapters, the escrow pre-auth, its nonce, the
lifecycle order and ``AdvancedEscrowClient`` all read their addresses here.

Up to 0.116.1 the exact payment and ``sign_eip3009`` sent the recipient as it
arrived, so the same payment had another header in each SDK, and the escrow
paths used ``eth_utils.to_checksum_address``, which replaces a wrong checksum
instead of refusing it: a mistyped recipient was signed.

EVM only. A recipient on Solana, NEAR, Stellar, Sui, Algorand, XRPL or Hedera
never gets here. ``batch_settlement`` and ``reputation`` keep reading an
address in any case, on purpose: the TypeScript SDK does the same there.

No dependency beyond the standard library: an external signer
(``X402Client.connect_with_signer``) works on a base install, which has no
``eth-utils`` and no keccak (``hashlib.sha3_256`` is another function: NIST
changed the padding).
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

__all__ = ["normalize_evm_address"]

#: ``fullmatch`` with an ASCII class: ``$`` accepts a trailing newline. The
#: prefix is optional and lowercase, as in ``ethers.getAddress``.
_ADDRESS = re.compile(r"(?:0x)?([0-9a-fA-F]{40})")

_MASK = (1 << 64) - 1
_RATE = 136  # bytes per block of keccak-256


def _rotl(lane: int, bits: int) -> int:
    bits %= 64
    return ((lane << bits) | (lane >> (64 - bits))) & _MASK


def _keccak256(data: bytes) -> bytes:
    """keccak-256 of a message shorter than one block (an address has 40 bytes)."""
    if len(data) >= _RATE:
        raise ValueError("_keccak256 hashes less than one block")
    block = bytearray(data.ljust(_RATE, b"\x00"))
    block[len(data)] ^= 0x01  # keccak's padding; SHA-3's starts with 0x06
    block[-1] ^= 0x80
    lanes = [int.from_bytes(block[i : i + 8], "little") for i in range(0, _RATE, 8)]
    lanes += [0] * (25 - len(lanes))  # lane (x, y) is lanes[x + 5 * y]
    lfsr = 1
    for _ in range(24):
        # theta
        parity = [
            lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20]
            for x in range(5)
        ]
        lanes = [
            lane ^ parity[(i + 4) % 5] ^ _rotl(parity[(i + 1) % 5], 1)
            for i, lane in enumerate(lanes)
        ]
        # rho and pi
        x, y, moved = 1, 0, lanes[1]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            moved, lanes[x + 5 * y] = lanes[x + 5 * y], _rotl(moved, (t + 1) * (t + 2) // 2)
        # chi
        for row in range(0, 25, 5):
            a = lanes[row : row + 5]
            for x in range(5):
                lanes[row + x] = a[x] ^ (~a[(x + 1) % 5] & _MASK & a[(x + 2) % 5])
        # iota
        for j in range(7):
            lfsr = ((lfsr << 1) ^ ((lfsr >> 7) * 0x71)) % 256
            if lfsr & 2:
                lanes[0] ^= 1 << ((1 << j) - 1)
    return b"".join(lane.to_bytes(8, "little") for lane in lanes[:4])


@lru_cache(maxsize=1024)
def _checksummed(lower: str) -> str:
    """The EIP-55 case of 40 lowercase hex digits.

    Cached: pure, about half a millisecond, and a client pays the same few
    addresses over and over.
    """
    return "".join(
        char.upper() if int(nibble, 16) > 7 else char
        for char, nibble in zip(lower, _keccak256(lower.encode("ascii")).hex())
    )


def _shown(value: Any) -> str:
    """A refused value in an error message: never all of it.

    What arrives where an address goes can be a private key, and error messages
    end up in logs.
    """
    if not isinstance(value, str):
        return f"of type {type(value).__name__}"
    if len(value) <= 8:
        return repr(value)
    return f"{value[:8]!r}... ({len(value)} characters)"


def normalize_evm_address(address: Any, what: str = "address") -> str:
    """The EIP-55 checksum form of ``address``, or ``ValueError``.

    The verdict is ``ethers.getAddress``'s for every string but ICAP:

    * all lowercase or all uppercase hex carries no checksum: it is given one;
    * mixed case is a checksum: the right one is returned as it is, a wrong one
      is refused, because it means a character was mistyped;
    * the ``0x`` may be missing. ``0X`` is refused, and so are whitespace
      around the address, another length and non-ASCII digits;
    * ICAP (``XE...``), which ``ethers`` reads, is refused.

    Args:
        address: the address as the caller holds it.
        what: how the error message calls it (``"pay_to"``).

    Returns:
        ``"0x"`` + 40 hex digits in their EIP-55 case.
    """
    match = _ADDRESS.fullmatch(address) if isinstance(address, str) else None
    if match is None:
        raise ValueError(
            f"{what} {_shown(address)} is not an EVM address: it must be 0x + 40 hex digits"
        )
    digits = match.group(1)
    lower = digits.lower()
    checksummed = _checksummed(lower)
    if digits not in (lower, digits.upper(), checksummed):
        raise ValueError(
            f"{what} {address} has a wrong EIP-55 checksum: a character was mistyped or its "
            "case was changed. Check it against its source. An address written all in "
            "lowercase carries no checksum and is accepted."
        )
    return "0x" + checksummed
