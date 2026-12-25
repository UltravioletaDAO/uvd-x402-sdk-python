"""Verify the access tokens of an OAuth 2.1 issuer at the server that receives them.

The resource-server half of the stack's single OAuth issuer, Emporium
(``https://emporium.ultravioletadao.xyz``): a server that receives
``Authorization: Bearer <token>`` learns which wallet signed in, or how to
refuse. Extra ``bearer`` (``cryptography``); the module imports without it and
:class:`BearerVerifier` raises ``ImportError`` when built, not on a request::

    verifier = BearerVerifier(
        issuers="https://emporium.ultravioletadao.xyz",
        resource="https://api.example.com/mcp",
        required_scopes="example:read",
    )
    try:
        principal = verifier.verify(request.headers.get("Authorization"))
    except BearerError as error:
        return error.status, verifier.response_headers(error), error.body()

**A session token is not a payment.** It says which wallet signed in. It does
not authorize a signature, a charge, an escrow release or any other movement of
funds: those keep asking for the wallet's own signature (x402, ERC-8128,
EIP-712). A payment scope (:func:`is_payment_scope`) cannot be required here and
never reaches :attr:`BearerPrincipal.scopes`.

**401 is not 503.** 401 / 403: the token was read and refused, and the answer
carries ``WWW-Authenticate``. 503 (``jwks_unavailable``): the issuer's keys could
not be read, so nothing is known about the token; the answer carries
``Retry-After`` and no challenge, because a client that gets one discards a
session that may be good. A server that also accepts another kind of bearer asks
its other verifier after a 401, never after a 503.

An issuer publishes a new key at least ``JWKS_TTL_SECONDS`` before signing with
it. An unknown key id forces one early read of the key set, at most once every
``JWKS_REREAD_SECONDS``.
"""

from __future__ import annotations

import asyncio
import logging
import re
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable

import httpx

from uvd_x402_sdk.bounded_json import loads_bounded
from uvd_x402_sdk.receipts import _unb64url, unique_jwk

logger = logging.getLogger(__name__)

#: The closed list. ``none`` and ``HS*`` are not in it, and the token never adds to it.
BEARER_ALGORITHMS = ("ES256",)
#: RFC 9068 section 4. The issuer signs other documents with the same key under another ``typ``.
ACCESS_TOKEN_TYPES = ("at+jwt", "application/at+jwt")
MAX_TOKEN_LENGTH = 4096
#: The issuer's contract: ``exp - iat`` of an access token.
MAX_TOKEN_LIFETIME_SECONDS = 900
#: Ceiling and default of ``clock_skew``, applied to ``exp``, ``nbf`` and ``iat``.
MAX_CLOCK_SKEW_SECONDS = 60

JWKS_TTL_SECONDS = 300
JWKS_MAX_BYTES = 65_536
JWKS_TIMEOUT_SECONDS = 5.0
#: At most one early read for an unknown key id in this window.
JWKS_REREAD_SECONDS = 30
#: After a failed read, how long until the next one. Also the ``Retry-After`` of a 503.
JWKS_BACKOFF_SECONDS = 5

#: Every code, with its HTTP status and its text. The text never carries a value of the token.
BEARER_ERRORS: Mapping[str, tuple[int, str]] = MappingProxyType(
    {
        "credential_missing": (401, "No bearer token was presented"),
        "token_malformed": (401, "The credential is not one compact JWS access token"),
        "alg_unsupported": (401, "Only ES256 tokens are accepted"),
        "kid_missing": (401, "The token header names no key id"),
        "token_type_invalid": (401, "The token is not an access token (typ at+jwt)"),
        "delegation_unsupported": (401, "Delegated tokens are not accepted"),
        "issuer_mismatch": (401, "The token was not issued by a trusted issuer"),
        "key_unknown": (401, "The token key id is not among the issuer keys"),
        "signature_invalid": (401, "The token signature does not verify"),
        "audience_mismatch": (401, "The token was issued for another resource"),
        "claim_missing": (401, "The token lacks a required claim"),
        "token_expired": (401, "The token has expired"),
        "token_not_yet_valid": (401, "The token is not valid yet"),
        "token_lifetime_invalid": (401, "The token lifetime is outside the policy"),
        "subject_invalid": (401, "The token subject is not a wallet on eip155:8453"),
        "client_invalid": (401, "The token names no usable client"),
        "scope_insufficient": (403, "The token lacks a required scope"),
        "jwks_unavailable": (503, "The issuer keys could not be read; retry shortly"),
    }
)

# https, lowercase host, optional port and path: no userinfo, query, fragment, quote or space.
_HTTPS_URL = re.compile(r"(https://[a-z0-9.-]+(?::[0-9]{1,5})?)(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?")
_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")
_SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")  # RFC 6749 section 3.3
_SUBJECT = re.compile(r"eip155:8453:(0x[0-9a-fA-F]{40})")
_PRINTABLE = re.compile(r"[\x21-\x7e]{1,512}")
_NEVER = float("-inf")


class BearerError(Exception):
    """Why a bearer token was not accepted.

    ``code`` is a key of :data:`BEARER_ERRORS` and is stable. ``status`` is 401,
    403 or 503; only 503 is ``retryable`` with the same token. ``scopes`` are the
    ones the refused call required.
    """

    def __init__(self, code: str) -> None:
        self.status, self.message = BEARER_ERRORS[code]
        super().__init__(self.message)
        self.code = code
        self.retryable = self.status == 503
        self.scopes: tuple[str, ...] = ()

    def body(self) -> dict[str, str]:
        """A JSON body for the answer: the code and its fixed text."""
        return {"error": self.code, "message": self.message}


@dataclass(frozen=True)
class BearerPrincipal:
    """Who signed in, read from a verified token. It does not carry the token."""

    #: Lowercase ``0x`` address: the identity.
    wallet: str
    #: The ``sub`` as issued, CAIP-10.
    subject: str
    issuer: str
    audience: str
    #: The token's scopes, without any payment scope.
    scopes: frozenset[str]
    client_id: str
    token_id: str
    session_id: str
    issued_at: int
    expires_at: int
    #: How the wallet was proven: a session, never a signature over this request.
    via: str = "bearer"


@dataclass(frozen=True)
class BearerIssuer:
    """One trusted issuer: its exact ``iss`` and where its keys are.

    ``jwks_uri`` defaults to ``<issuer>/.well-known/jwks.json`` and has to be on
    the issuer's own origin.
    """

    issuer: str
    jwks_uri: str = ""
    max_token_lifetime: int = MAX_TOKEN_LIFETIME_SECONDS

    def __post_init__(self) -> None:
        origin = _https_url(self.issuer, "issuer")[0]
        if not self.jwks_uri:
            object.__setattr__(self, "jwks_uri", self.issuer.rstrip("/") + "/.well-known/jwks.json")
        if _https_url(self.jwks_uri, "jwks_uri")[0] != origin:
            raise ValueError("jwks_uri must be on the issuer's own origin")
        _check_whole(self.max_token_lifetime, "max_token_lifetime", 1, 3600)


def _https_url(value: Any, name: str) -> tuple[str, str]:
    """``(origin, path)`` of a configured URL, or ``ValueError``."""
    match = _HTTPS_URL.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError(
            f"{name} must be an https URL: lowercase host, no credentials, query or fragment"
        )
    return match.group(1), match.group(2) or ""


def _check_whole(value: Any, name: str, low: int, high: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{name} must be an integer from {low} to {high}")


def is_payment_scope(scope: str) -> bool:
    """Whether ``scope`` names a movement of funds: ``agent:approve``, ``approve_*``
    or ``*:spend``, in any case. The issuer never grants one; the same rule as its
    ``mueve_plata``."""
    name = scope.lower()
    return name == "agent:approve" or name.startswith("approve_") or name.endswith(":spend")


def _scope_names(value: str | Iterable[str]) -> tuple[str, ...]:
    """Configured scopes, without repeats: a list, or one space-separated string."""
    names = tuple(dict.fromkeys(value.split() if isinstance(value, str) else value))
    for name in names:
        if not isinstance(name, str) or not _SCOPE.fullmatch(name):
            raise ValueError("a scope must be a non-empty RFC 6749 scope token")
    return names


def _required_scopes(value: str | Iterable[str]) -> tuple[str, ...]:
    names = _scope_names(value)
    if any(is_payment_scope(name) for name in names):
        raise ValueError(
            "a session token cannot authorize a payment: a payment scope cannot be required"
        )
    return names


def protected_resource_metadata_url(resource: str) -> str:
    """Where the metadata of ``resource`` is served (RFC 9728 section 3.1).

    The well-known part goes between the host and the path:
    ``https://api.example.com/mcp`` ->
    ``https://api.example.com/.well-known/oauth-protected-resource/mcp``.
    """
    origin, path = _https_url(resource, "resource")
    return f"{origin}/.well-known/oauth-protected-resource{'' if path == '/' else path}"


def protected_resource_metadata(
    resource: str,
    *,
    authorization_servers: str | Sequence[str],
    scopes_supported: str | Iterable[str] = (),
    resource_name: str | None = None,
) -> dict[str, Any]:
    """The RFC 9728 document to serve, as public JSON, at
    :func:`protected_resource_metadata_url`.

    ``resource`` is the identifier that URL was built from: a client refuses a
    document that names another one. Name an issuer in ``authorization_servers``
    only once this server accepts its tokens.
    """
    _https_url(resource, "resource")
    servers = (
        [authorization_servers]
        if isinstance(authorization_servers, str)
        else list(authorization_servers)
    )
    if not servers:
        raise ValueError("authorization_servers must name at least one issuer")
    for server in servers:
        _https_url(server, "authorization_servers")
    document: dict[str, Any] = {
        "resource": resource,
        "authorization_servers": servers,
        "bearer_methods_supported": ["header"],
    }
    scopes = list(_scope_names(scopes_supported))
    if scopes:  # RFC 9728 section 3.2: a parameter with no values is omitted
        document["scopes_supported"] = scopes
    if resource_name is not None:
        document["resource_name"] = resource_name
    return document


def _decode_segment(value: Any) -> bytes | None:
    # `_unb64url` skips characters outside the alphabet, so they are refused first.
    if not isinstance(value, str) or not _SEGMENT.fullmatch(value):
        return None
    try:
        return _unb64url(value)
    except ValueError:
        return None


def _json_object(segment: str) -> dict[str, Any] | None:
    raw = _decode_segment(segment)
    try:
        value = None if raw is None else loads_bounded(raw)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _whole_claim(claims: Mapping[str, Any], name: str) -> int:
    value = claims.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise BearerError("claim_missing")
    return value


def _text_claim(claims: Mapping[str, Any], name: str) -> str:
    value = claims.get(name)
    if not isinstance(value, str) or not _PRINTABLE.fullmatch(value):
        raise BearerError("claim_missing")
    return value


def _token_of(authorization: None | str | Sequence[str]) -> str:
    """The one bearer token of the ``Authorization`` value, or values, of a request."""
    values = [authorization] if isinstance(authorization, str) else list(authorization or ())
    if len(values) > 1:
        raise BearerError("token_malformed")
    scheme, _, token = (values[0] if values else "").partition(" ")
    if scheme.lower() != "bearer":
        raise BearerError("credential_missing")
    return token


class _JwksError(Exception):
    """A key set that was answered and is not usable; the text goes to the log."""


class _Download:
    """One read of a key set, shared by every caller that needs it."""

    def __init__(self) -> None:
        self.deadline = time.monotonic() + JWKS_TIMEOUT_SECONDS
        self.document: Future[dict[str, Any] | None] = Future()
        # Running from the start: a caller that is cancelled cannot cancel it for the others.
        self.document.set_running_or_notify_cancel()

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())


class _IssuerKeys:
    """The key set of one issuer: cached, reread on rotation, never past its TTL.

    A thread does each download, so a caller waits at most the timeout whatever
    the network does, and sync and async callers share the same one.
    """

    def __init__(
        self, uri: str, clock: Callable[[], float], transport: httpx.BaseTransport | None
    ) -> None:
        self._uri = uri
        self._clock = clock
        self._transport = transport
        self._lock = threading.Lock()
        self._document: dict[str, Any] = {"keys": []}
        self._read_at = _NEVER
        self._reread_at = _NEVER
        self._failed_at = _NEVER
        self._download: _Download | None = None

    def key(self, kid: str) -> Any:
        """The public key ``kid`` names, ``None`` when the issuer has no such key."""
        key, download = self._lookup(kid)
        if download is None:
            return key
        try:
            return _key_read(download.document.result(timeout=download.remaining()), kid)
        except FutureTimeout:
            raise BearerError("jwks_unavailable") from None

    async def key_async(self, kid: str) -> Any:
        """:meth:`key` without blocking the event loop."""
        key, download = self._lookup(kid)
        if download is None:
            return key
        try:
            document = await asyncio.wait_for(
                asyncio.wrap_future(download.document), download.remaining()
            )
        except asyncio.TimeoutError:
            raise BearerError("jwks_unavailable") from None
        return _key_read(document, kid)

    def _within(self, since: float, seconds: int) -> bool:
        # A clock set back leaves `since` in the future: nothing cached is trusted then.
        return 0 <= self._clock() - since < seconds

    def _lookup(self, kid: str) -> tuple[Any, _Download | None]:
        """What the cached set says of ``kid``, or the download that will settle it."""
        with self._lock:
            fresh = self._within(self._read_at, JWKS_TTL_SECONDS)
            key = _public_key(self._document, kid) if fresh else None
            if key is not None:
                return key, None
            if self._download is not None and self._download.remaining() > 0:
                return None, self._download
            if self._download is not None:
                # It outlived its deadline (a stuck resolver, a fork): it counts as failed.
                self._download = None
                self._failed_at = self._clock()
            if self._within(self._failed_at, JWKS_BACKOFF_SECONDS):
                raise BearerError("jwks_unavailable")
            if fresh:
                if self._within(self._reread_at, JWKS_REREAD_SECONDS):
                    # The last early read failed: that key id was never looked up.
                    if self._failed_at != _NEVER:
                        raise BearerError("jwks_unavailable")
                    return None, None
                # Claimed before the read and kept if it fails: forged ids share one.
                self._reread_at = self._clock()
            return None, self._start()

    def _start(self) -> _Download:
        download = _Download()
        try:
            threading.Thread(
                target=self._run, args=(download, self._clock()), name="uvd-x402-jwks", daemon=True
            ).start()
        except RuntimeError:
            self._failed_at = self._clock()
            raise BearerError("jwks_unavailable") from None
        self._download = download
        return download

    def _run(self, download: _Download, started_at: float) -> None:
        document: dict[str, Any] | None = None
        try:
            document = self._fetch(download.deadline)
        except Exception as error:  # noqa: BLE001 - whatever failed, the keys were not read
            reason = str(error) if isinstance(error, _JwksError) else type(error).__name__
            logger.warning("JWKS not read from %s: %s", self._uri, reason)
        with self._lock:
            if self._download is download:
                self._download = None
                if document is None:
                    self._failed_at = self._clock()
                else:
                    self._document = document
                    self._read_at = started_at
                    self._failed_at = _NEVER
        download.document.set_result(document)

    def _fetch(self, deadline: float) -> dict[str, Any]:
        with httpx.Client(
            transport=self._transport, timeout=JWKS_TIMEOUT_SECONDS, follow_redirects=False
        ) as client:
            document = loads_bounded(self._body(client, deadline))
        keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(keys, list):
            raise _JwksError("not a JWK set")
        return {"keys": [key for key in keys if isinstance(key, dict)]}

    def _body(self, client: httpx.Client, deadline: float) -> bytes:
        body = b""
        headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
        with client.stream("GET", self._uri, headers=headers) as response:
            if response.status_code != 200:
                raise _JwksError(f"HTTP {response.status_code}")
            # Decompressing would grow the body past the ceiling before it is counted.
            if response.headers.get("content-encoding", "identity") != "identity":
                raise _JwksError("compressed")
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > JWKS_MAX_BYTES:
                    raise _JwksError("too large")
                if time.monotonic() > deadline:
                    raise _JwksError("too slow")
        return body


def _public_key(document: Mapping[str, Any], kid: str) -> Any:
    """The P-256 key ``kid`` names in ``document``. Only ``x`` and ``y`` are read."""
    from cryptography.hazmat.primitives.asymmetric import ec

    jwk = unique_jwk(document, kid, kty="EC", crv="P-256")
    if jwk is None or jwk.get("use", "sig") != "sig" or jwk.get("alg", "ES256") != "ES256":
        return None
    x, y = _decode_segment(jwk.get("x")), _decode_segment(jwk.get("y"))
    if x is None or y is None:
        return None
    try:
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
        ).public_key()
    except ValueError:  # not a point of the curve
        return None


def _key_read(document: dict[str, Any] | None, kid: str) -> Any:
    """:func:`_public_key` in a set just downloaded; ``None`` is one that could not be."""
    if document is None:
        raise BearerError("jwks_unavailable")
    return _public_key(document, kid)


def _signature_holds(key: Any, signature: bytes, signed: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    try:
        key.verify(utils.encode_dss_signature(r, s), signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


@dataclass(frozen=True)
class _Unverified:
    """A token that parsed. ``issuer`` was only used to choose an entry of the closed list."""

    issuer: BearerIssuer
    kid: str
    claims: dict[str, Any]
    signature: bytes
    signed: bytes


class BearerVerifier:
    """Verify the bearer tokens one resource accepts.

    Args:
        issuers: The trusted issuers, a closed list: an ``iss`` string, a
            :class:`BearerIssuer`, or several. A token's ``iss`` chooses among
            them and is never a URL to fetch.
        resource: This server's identifier. ``aud`` must be exactly this string:
            a token for another server of the same issuer is refused.
        required_scopes: Scopes every token must carry, a list or one
            space-separated string.
        clock_skew: Margin in seconds for ``exp``, ``nbf`` and ``iat``, 0 to 60.
        clock: Unix time in seconds (tests).
        transport: httpx transport for the key set (tests). Redirects stay off and
            the size and time ceilings apply whatever it is.

    One instance serves the whole process: it holds the key cache, and it is
    safe across threads and event loops.
    """

    def __init__(
        self,
        *,
        issuers: str | BearerIssuer | Iterable[str | BearerIssuer],
        resource: str,
        required_scopes: str | Iterable[str] = (),
        clock_skew: int = MAX_CLOCK_SKEW_SECONDS,
        clock: Callable[[], float] = time.time,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        try:
            import cryptography  # noqa: F401
        except ImportError as error:
            raise ImportError(
                "BearerVerifier needs cryptography: pip install 'uvd-x402-sdk[bearer]'"
            ) from error
        given = [issuers] if isinstance(issuers, (str, BearerIssuer)) else list(issuers)
        entries = [
            entry if isinstance(entry, BearerIssuer) else BearerIssuer(entry) for entry in given
        ]
        self._issuers = {entry.issuer: entry for entry in entries}
        if not entries or len(self._issuers) != len(entries):
            raise ValueError("issuers must name at least one issuer, each one once")
        self._keys = {
            entry.issuer: _IssuerKeys(entry.jwks_uri, clock, transport) for entry in entries
        }
        #: Where this resource's metadata is served; every challenge names it.
        self.resource_metadata_url = protected_resource_metadata_url(resource)
        self.resource = resource
        self.required_scopes = _required_scopes(required_scopes)
        _check_whole(clock_skew, "clock_skew", 0, MAX_CLOCK_SKEW_SECONDS)
        self._clock_skew = clock_skew
        self._clock = clock

    @property
    def issuers(self) -> tuple[str, ...]:
        """The trusted ``iss`` values."""
        return tuple(self._issuers)

    def verify(
        self, authorization: None | str | Sequence[str], *, scopes: str | Iterable[str] = ()
    ) -> BearerPrincipal:
        """The principal of a request, or :class:`BearerError`.

        ``authorization`` is the value of the ``Authorization`` header, or the
        list of its values: pass the list when the framework gives it, because
        two credentials are refused. ``scopes`` are required on top of
        ``required_scopes``.

        It can wait for the issuer's keys up to ``JWKS_TIMEOUT_SECONDS``: in a
        coroutine use :meth:`verify_async`.
        """
        required = self._required(scopes)
        try:
            token = self._parse(authorization)
            return self._accept(token, self._keys[token.issuer.issuer].key(token.kid), required)
        except BearerError as error:
            error.scopes = required
            raise

    async def verify_async(
        self, authorization: None | str | Sequence[str], *, scopes: str | Iterable[str] = ()
    ) -> BearerPrincipal:
        """:meth:`verify` without blocking the event loop."""
        required = self._required(scopes)
        try:
            token = self._parse(authorization)
            key = await self._keys[token.issuer.issuer].key_async(token.kid)
            return self._accept(token, key, required)
        except BearerError as error:
            error.scopes = required
            raise

    def response_headers(self, error: BearerError) -> dict[str, str]:
        """The headers of the answer that refuses a request with ``error``.

        401 and 403 carry one ``WWW-Authenticate: Bearer`` challenge (RFC 6750)
        with ``resource_metadata`` (RFC 9728 section 5.1), and no ``error`` when
        the request brought no token. 503 carries ``Retry-After`` and no challenge.
        """
        if error.status == 503:
            return {"Cache-Control": "no-store", "Retry-After": str(JWKS_BACKOFF_SECONDS)}
        parts = []
        if error.code != "credential_missing":
            name = "insufficient_scope" if error.status == 403 else "invalid_token"
            parts += [f'error="{name}"', f'error_description="{error.message}"']
        parts.append(f'resource_metadata="{self.resource_metadata_url}"')
        if error.scopes:
            parts.append(f'scope="{" ".join(error.scopes)}"')
        return {"Cache-Control": "no-store", "WWW-Authenticate": "Bearer " + ", ".join(parts)}

    def _required(self, scopes: str | Iterable[str]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(self.required_scopes + _required_scopes(scopes)))

    def _parse(self, authorization: None | str | Sequence[str]) -> _Unverified:
        token = _token_of(authorization)
        parts = token.split(".")
        if len(token) > MAX_TOKEN_LENGTH or len(parts) != 3:
            raise BearerError("token_malformed")
        header, claims, signature = (
            _json_object(parts[0]),
            _json_object(parts[1]),
            _decode_segment(parts[2]),
        )
        if header is None or claims is None or signature is None:
            raise BearerError("token_malformed")
        if header.get("alg") not in BEARER_ALGORITHMS:
            raise BearerError("alg_unsupported")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise BearerError("kid_missing")
        if len(signature) != 64:
            raise BearerError("signature_invalid")
        if header.get("typ") not in ACCESS_TOKEN_TYPES:
            raise BearerError("token_type_invalid")
        if "crit" in header or "b64" in header:
            raise BearerError("token_malformed")
        if "act" in claims:
            raise BearerError("delegation_unsupported")
        issuer = claims.get("iss")
        entry = self._issuers.get(issuer) if isinstance(issuer, str) else None
        if entry is None:
            raise BearerError("issuer_mismatch")
        return _Unverified(entry, kid, claims, signature, f"{parts[0]}.{parts[1]}".encode("ascii"))

    def _accept(self, token: _Unverified, key: Any, required: tuple[str, ...]) -> BearerPrincipal:
        if key is None:
            raise BearerError("key_unknown")
        if not _signature_holds(key, token.signature, token.signed):
            raise BearerError("signature_invalid")
        claims = token.claims
        if claims.get("aud") != self.resource:
            raise BearerError("audience_mismatch")
        now, skew = self._clock(), self._clock_skew
        expires_at, issued_at = _whole_claim(claims, "exp"), _whole_claim(claims, "iat")
        if now >= expires_at + skew:
            raise BearerError("token_expired")
        if issued_at > now + skew:
            raise BearerError("token_not_yet_valid")
        if "nbf" in claims and _whole_claim(claims, "nbf") > now + skew:
            raise BearerError("token_not_yet_valid")
        if not 0 < expires_at - issued_at <= token.issuer.max_token_lifetime:
            raise BearerError("token_lifetime_invalid")
        subject = claims.get("sub")
        account = _SUBJECT.fullmatch(subject) if isinstance(subject, str) else None
        if account is None or claims.get("wallet") != account.group(1).lower():
            raise BearerError("subject_invalid")
        client_id = claims.get("client_id")
        if not isinstance(client_id, str) or not _PRINTABLE.fullmatch(client_id):
            raise BearerError("client_invalid")
        scope = claims.get("scope")
        if not isinstance(scope, str):
            raise BearerError("claim_missing")
        principal = BearerPrincipal(
            wallet=claims["wallet"],
            subject=account.group(0),
            issuer=token.issuer.issuer,
            audience=self.resource,
            scopes=frozenset(
                name
                for name in scope.split(" ")
                if _SCOPE.fullmatch(name) and not is_payment_scope(name)
            ),
            client_id=client_id,
            token_id=_text_claim(claims, "jti"),
            session_id=_text_claim(claims, "sid"),
            issued_at=issued_at,
            expires_at=expires_at,
        )
        if not principal.scopes.issuperset(required):
            raise BearerError("scope_insufficient")
        return principal


__all__ = [
    "BEARER_ALGORITHMS",
    "BEARER_ERRORS",
    "BearerError",
    "BearerIssuer",
    "BearerPrincipal",
    "BearerVerifier",
    "JWKS_BACKOFF_SECONDS",
    "JWKS_MAX_BYTES",
    "JWKS_REREAD_SECONDS",
    "JWKS_TIMEOUT_SECONDS",
    "JWKS_TTL_SECONDS",
    "MAX_CLOCK_SKEW_SECONDS",
    "MAX_TOKEN_LENGTH",
    "MAX_TOKEN_LIFETIME_SECONDS",
    "is_payment_scope",
    "protected_resource_metadata",
    "protected_resource_metadata_url",
]
