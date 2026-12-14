"""
Bazaar Discovery client for x402 SDK.

Register and discover paid resources on the x402 Bazaar network.

Example:
    >>> from uvd_x402_sdk.discovery import BazaarClient
    >>>
    >>> async with BazaarClient() as bazaar:
    ...     # List resources that are actually reachable right now
    ...     page = await bazaar.list_resources(limit=20, health="alive")
    ...     for r in page.items:
    ...         print(r.url, r.health.status, r.curation.tier)
    ...
    ...     # Free-text search runs server-side over the whole catalog
    ...     hits = await bazaar.list_resources(q="logs")
    ...
    ...     # Newer filters are sent only when passed (see list_resources)
    ...     cheap_posts = await bazaar.list_resources(max_price_usd="0.05", method="POST")
    ...
    ...     # Register your own resource; the answer comes back read (see register)
    ...     outcome = await bazaar.register(
    ...         url="https://api.example.com/data",
    ...         resource_type="http",
    ...         description="Premium data API",
    ...         accepts=[{
    ...             "scheme": "exact",
    ...             "network": "base-mainnet",
    ...             "maxAmountRequired": "10000",
    ...             "payTo": "0xYourWallet...",
    ...         }],
    ...     )
    ...     if not outcome.ok:
    ...         print(outcome.kind, outcome.error_code, outcome.reason)
"""

import re
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Any, Dict, FrozenSet, List, NoReturn, Optional, Tuple, Union

import httpx
from pydantic import BaseModel, Field, field_validator

from uvd_x402_sdk.bounded_json import MAX_CHALLENGE_BYTES, loads_bounded
from uvd_x402_sdk.stack_key import (
    refuse_redirect_hook,
    stack_key_request_kwargs,
    usable_stack_key,
)

#: Default client-side cap on the free-text `q` filter, in characters (code
#: points, the facilitator's `q.chars().count()`). x402-rs 2.47.0 and later
#: take up to 400 (`MAX_QUERY_CHARS`) and rank a query of two or more words by
#: relevance; 2.46.1 and earlier answer a 400 above 128 characters. The cap is
#: per client: `BazaarClient(max_search_len=...)`, `None` leaves it to the
#: server.
MAX_SEARCH_LEN = 400

#: Values accepted by the `health` filter of GET /discovery/resources.
HEALTH_FILTERS = (
    "alive",
    "degraded",
    "auth_gated",
    "quarantined",
    "unknown",
    "unprobeable",
    "any",
)

#: Values accepted by the `tier` filter of GET /discovery/resources.
TIER_FILTERS = ("first_party", "vip", "verified", "listed")

#: Values accepted by the `method` filter: the methods x402-rs's `method=`
#: understands (`METHODS`, `src/discovery_search.rs`), matched
#: case-insensitively and sent upper-case. The facilitator reads a declared
#: HEAD or DELETE as GET, so it answers 400 to them as a filter that could
#: never match. `bazaar_extension` still declares all six methods of the
#: extension; that is a different list.
METHOD_FILTERS = ("GET", "POST", "PUT", "PATCH")

#: Longest `maxPriceUsd` x402-rs reads (`MAX_PRICE_CHARS`,
#: `src/discovery_search.rs`); a longer one is a 400.
_MAX_PRICE_CHARS = 32


def _price_param(value: Union[Decimal, int, float, str]) -> str:
    """`max_price_usd` as a plain non-negative decimal string.

    `str(Decimal("1E+2"))` is `"1E+2"`, which is not a price a query string
    should carry; `format(..., "f")` writes `"100"`. Plain digits are also the
    only form the facilitator parses, in at most `_MAX_PRICE_CHARS`
    characters: `1e-40` written out is 42 and raises here instead.
    """
    if isinstance(value, bool) or not isinstance(value, (Decimal, int, float, str)):
        raise ValueError("max_price_usd must be a number or a decimal string")
    try:
        price = Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError(f"max_price_usd is not a decimal: {value!r}") from exc
    if not price.is_finite() or price < 0:
        raise ValueError(f"max_price_usd must be a finite amount >= 0, got {value!r}")
    if price == 0:
        return "0"
    text = format(price, "f")
    if len(text) > _MAX_PRICE_CHARS:
        raise ValueError(
            f"max_price_usd {value!r} written out is {len(text)} characters; "
            f"the facilitator reads at most {_MAX_PRICE_CHARS}"
        )
    return text


def _exclude_host_param(value: Union[str, list[str], tuple]) -> str:
    """`exclude_host` as the facilitator reads it: ONE comma-separated value.

    x402-rs splits `excludeHost` on commas (`parse_exclude_hosts`); a repeated
    `excludeHost=a&excludeHost=b` is not that. A string goes out as given; a
    list or tuple of host names is joined with `,`.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)) and value and all(isinstance(host, str) for host in value):
        return ",".join(value)
    raise ValueError(
        "exclude_host must be a host name, a comma-separated string of them, "
        "or a non-empty list or tuple of them"
    )


def _coerce_epoch(value: Any) -> Optional[int]:
    """
    Normalize a timestamp to Unix epoch seconds.

    The registry serializes timestamps as epoch integers, but the same fields
    show up as numeric strings or ISO-8601 strings in exports, fixtures and
    other facilitators. Accept all of them rather than failing validation on
    the whole page because one field arrived in a different shape.
    """
    if value is None:
        return None
    # bool is an int subclass; a boolean timestamp is always a bug upstream.
    if isinstance(value, bool):
        raise ValueError("timestamp must be a number or string, got bool")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        try:
            return int(raw)
        except ValueError:
            pass
        try:
            return int(float(raw))
        except ValueError:
            pass
        # ISO-8601, with or without the trailing Z.
        iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError as exc:
            raise ValueError(f"could not parse timestamp {value!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    raise ValueError(f"could not parse timestamp {value!r}")


def _epoch_to_datetime(value: Optional[int]) -> Optional[datetime]:
    """Render an epoch-seconds field as a timezone-aware UTC datetime."""
    if value is None:
        return None
    return datetime.fromtimestamp(value, tz=timezone.utc)


class DiscoveryHealth(BaseModel):
    """
    Liveness of a registered resource, as measured by the facilitator's prober.

    `status` is one of alive, degraded, auth_gated, quarantined, unknown or
    unprobeable. Resources that stopped answering are quarantined rather than
    deleted, so filter on this before paying anyone.
    """

    status: Optional[str] = None
    last_checked: Optional[int] = Field(None, alias="lastChecked")
    http_status: Optional[int] = Field(None, alias="httpStatus")
    latency_ms: Optional[int] = Field(None, alias="latencyMs")

    @field_validator("last_checked", mode="before")
    @classmethod
    def _parse_last_checked(cls, value: Any) -> Optional[int]:
        return _coerce_epoch(value)

    @property
    def is_alive(self) -> bool:
        """True when the last probe reached the resource."""
        return self.status == "alive"

    @property
    def last_checked_at(self) -> Optional[datetime]:
        """`last_checked` as a timezone-aware UTC datetime."""
        return _epoch_to_datetime(self.last_checked)

    class Config:
        populate_by_name = True
        extra = "allow"


class DiscoveryCuration(BaseModel):
    """
    Curation tier assigned to a resource.

    `tier` is one of first_party, vip, verified or listed, in descending order
    of trust. `label` is the human-readable name of the curated set.
    """

    tier: Optional[str] = None
    label: Optional[str] = None

    class Config:
        populate_by_name = True
        extra = "allow"


class DiscoveryResource(BaseModel):
    """A discoverable paid resource on the Bazaar."""

    url: str
    resource_type: str = Field(..., alias="type")
    x402_version: int = Field(2, alias="x402Version")
    description: str = ""
    accepts: List[Dict[str, Any]] = Field(default_factory=list)
    metadata: Optional[Dict[str, Any]] = None
    source: Optional[str] = None
    source_facilitator: Optional[str] = Field(None, alias="sourceFacilitator")
    first_seen: Optional[int] = Field(None, alias="firstSeen")
    last_seen: Optional[int] = Field(None, alias="lastSeen")
    last_updated: Optional[int] = Field(None, alias="lastUpdated")
    health: Optional[DiscoveryHealth] = None
    curation: Optional[DiscoveryCuration] = None

    @field_validator("first_seen", "last_seen", "last_updated", mode="before")
    @classmethod
    def _parse_timestamps(cls, value: Any) -> Optional[int]:
        return _coerce_epoch(value)

    @property
    def first_seen_at(self) -> Optional[datetime]:
        """`first_seen` as a timezone-aware UTC datetime."""
        return _epoch_to_datetime(self.first_seen)

    @property
    def last_seen_at(self) -> Optional[datetime]:
        """`last_seen` as a timezone-aware UTC datetime."""
        return _epoch_to_datetime(self.last_seen)

    @property
    def last_updated_at(self) -> Optional[datetime]:
        """`last_updated` as a timezone-aware UTC datetime."""
        return _epoch_to_datetime(self.last_updated)

    @property
    def is_alive(self) -> bool:
        """True when the last health probe reached this resource."""
        return self.health is not None and self.health.is_alive

    @property
    def tier(self) -> Optional[str]:
        """Curated tier, or None when the resource is uncurated."""
        return self.curation.tier if self.curation else None

    class Config:
        populate_by_name = True
        # Keep fields the server adds later instead of dropping them on the
        # floor: an unmodelled field is invisible, and invisible is how
        # `health` and `curation` went missing for so long.
        extra = "allow"


class DiscoveryPagination(BaseModel):
    """Pagination envelope of GET /discovery/resources."""

    limit: int = 0
    offset: int = 0
    total: int = 0

    def __getitem__(self, key: str) -> Any:
        """Dict-style access, so `pagination["total"]` keeps working."""
        try:
            return getattr(self, key)
        except AttributeError as exc:
            raise KeyError(key) from exc

    def get(self, key: str, default: Any = None) -> Any:
        """Dict-style access with a fallback."""
        return getattr(self, key, default)

    class Config:
        populate_by_name = True
        extra = "allow"


class DiscoveryResponse(BaseModel):
    """Paginated response from GET /discovery/resources."""

    x402_version: int = Field(2, alias="x402Version")
    items: List[DiscoveryResource] = Field(default_factory=list)
    pagination: DiscoveryPagination = Field(default_factory=DiscoveryPagination)

    class Config:
        populate_by_name = True
        extra = "allow"


# ---------------------------------------------------------------------------
# What POST /discovery/register answered.
#
# Read in x402-rs `main` (2.61.0, edbbd5af): `post_discovery_register`,
# `reregistration_response` and `discovery_error_response` in
# `src/handlers.rs`, `DiscoveryRegistry::register` in `src/discovery.rs`,
# `ReregisterRefusal::code` in `src/discovery_health.rs`.
#
#   201  a new listing.
#   200  (2.60.0 and later) a re-registration of a URL already held, accepted:
#        `updated` true, or false when the listing already had those terms.
#   409  without `errorCode`, `error` "Resource already registered": the URL
#        is held (`DiscoveryError::AlreadyExists`). Only facilitators before
#        2.60.0 answer it; later ones re-register a held URL instead.
#   409  `errorCode` `catalog_full` (2.60.4 and later): a NEW URL while the
#        catalog holds `catalog.maxRegistered` listings. Nothing was listed.
#   409  `errorCode` `reregistration_*` (six of them, 2.60.0 and later): the
#        URL is held and the re-registration was refused.
#
# Every other 409 is UNKNOWN, and UNKNOWN is not success: a 409 that cannot be
# read does not prove that the URL is listed.
# ---------------------------------------------------------------------------

#: The ``error`` of the 409 a facilitator before x402-rs 2.60.0 answers for a
#: URL its catalog already holds (``DiscoveryError::AlreadyExists``): this
#: literal, the same since the Bazaar's first commit, and NO ``errorCode`` key.
#: The only 409 :func:`classify_registration` reads as already registered.
ALREADY_REGISTERED_ERROR = "Resource already registered"

#: ``errorCode`` of the 409 x402-rs 2.60.4 and later answer a NEW URL once the
#: catalog holds ``catalog.maxRegistered`` listings (``GET /discovery/config``).
#: Nothing was listed; retrying does not help until the catalog has room.
CATALOG_FULL_ERROR_CODE = "catalog_full"

#: ``errorCode`` of the six 409s that refuse a re-registration (x402-rs 2.60.0
#: and later): the URL is in the catalog, but not with what was sent
#: (``reregistration_recipient_change``: its listing pays someone else), it is
#: held by the health prober, or its terms follow another source. The other
#: refusals of a re-registration are a 404, two 422s and a 429, which
#: :meth:`BazaarClient.register` raises like any other HTTP error.
REREGISTRATION_REFUSAL_CODES: FrozenSet[str] = frozenset(
    {
        "reregistration_does_not_match_live_402",
        "reregistration_feed_copy",
        "reregistration_listing_held",
        "reregistration_live_recipient_undeclared",
        "reregistration_omits_live_offer",
        "reregistration_recipient_change",
    }
)

#: ``RegistrationOutcome.reason`` of an :attr:`RegistrationKind.UNKNOWN` answer.
REGISTRATION_UNKNOWN_REASONS: Tuple[str, ...] = (
    "unexpected_status",  # neither 201, 200 nor 409
    "not_a_json_object",  # a 409 whose body is not one readable JSON object
    "duplicate_field",  # a 409 that gives `error`, `errorCode` or `limit` twice
    "not_already_registered",  # a 409 without `errorCode` whose `error` is another text
    "unreadable_error_code",  # a 409 whose `errorCode` is not lower_snake of 1..64
    "unknown_error_code",  # a 409 with a readable `errorCode` this SDK does not know
)

# An `errorCode` is reported only in the facilitator's own shape: anything
# else (a line break, a number, null) is not one of its codes, and a caller
# that logs it on one line must not have the line split.
_READABLE_ERROR_CODE = re.compile(r"[a-z0-9_]{1,64}")

# The fields the classification of a 409 reads. One given twice is an answer
# two readers could read two ways.
_CLASSIFIED_FIELDS = frozenset({"error", "errorCode", "limit"})


class RegistrationKind(str, Enum):
    """How :func:`classify_registration` read an answer of ``POST /discovery/register``."""

    #: 201: a new listing.
    REGISTERED = "registered"
    #: 200 (x402-rs 2.60.0 and later): a re-registration of a URL already held,
    #: accepted. It changes the payment terms only; the listing keeps its
    #: description, metadata and extensions.
    REREGISTERED = "reregistered"
    #: 409 ``DiscoveryError::AlreadyExists`` (facilitators before 2.60.0): the
    #: URL is held, by the listing it already had. Nothing was compared.
    ALREADY_REGISTERED = "already_registered"
    #: 409 ``catalog_full``: nothing was listed.
    CATALOG_FULL = "catalog_full"
    #: 409 ``reregistration_*``: the URL is held, the re-registration refused.
    REREGISTRATION_REFUSED = "reregistration_refused"
    #: Anything else (``reason`` says what). Not success.
    UNKNOWN = "unknown"


_OK_KINDS = frozenset(
    {
        RegistrationKind.REGISTERED,
        RegistrationKind.REREGISTERED,
        RegistrationKind.ALREADY_REGISTERED,
    }
)


@dataclass(frozen=True)
class RegistrationOutcome:
    """An answer of ``POST /discovery/register``, read (:func:`classify_registration`).

    ``ok`` is true for ``registered``, ``reregistered`` and
    ``already_registered``, and for nothing else: ``catalog_full``, a refused
    re-registration and every answer this SDK cannot read are not success.

    ``error_code`` is the facilitator's ``errorCode`` when it has its shape
    (lower_snake, 1 to 64 characters), else ``None``. ``limit`` is the limit
    of a ``catalog_full`` when it is an integer. ``updated`` is the
    ``updated`` of a ``reregistered`` when it is a boolean. ``reason`` names,
    for ``unknown`` only, what made it unknown (``REGISTRATION_UNKNOWN_REASONS``).
    ``body`` is the JSON object of the answer (``mismatches``, ``omitted``,
    ``payTo``, ``hint``...), ``None`` when the body is not one; it is left out
    of ``repr`` and of equality.
    """

    kind: RegistrationKind
    status_code: int
    error_code: Optional[str] = None
    limit: Optional[int] = None
    updated: Optional[bool] = None
    reason: Optional[str] = None
    body: Optional[Dict[str, Any]] = field(default=None, repr=False, compare=False)

    @property
    def ok(self) -> bool:
        """Whether the URL is listed by this answer: registered, re-registered
        or (a facilitator before x402-rs 2.60.0) already registered."""
        return self.kind in _OK_KINDS


class _JsonObject(Dict[str, Any]):
    """A JSON object, and the keys it gave more than once."""

    repeated: FrozenSet[str] = frozenset()


def _json_object(pairs: List[Tuple[str, Any]]) -> _JsonObject:
    obj = _JsonObject()
    repeated = set()
    for key, value in pairs:
        if key in obj:
            repeated.add(key)
        obj[key] = value
    obj.repeated = frozenset(repeated)
    return obj


def _refuse_constant(name: str) -> NoReturn:
    raise ValueError(f"{name} is not JSON")


def _read_object(content: Union[bytes, bytearray, memoryview]) -> Optional[_JsonObject]:
    """The JSON object of a response body, or ``None``.

    The byte limit includes a leading UTF-8 BOM and is checked before
    copying or decoding the body. JSON over HTTP is UTF-8 (RFC 8259 section
    8.1), so decode as strict UTF-8 with an optional BOM. ``loads_bounded``
    checks nesting and rejects ``NaN`` and ``Infinity`` via the parse hook.
    """
    # Keep mutable buffers the same size until the copy is complete.
    with memoryview(content) as raw:
        if raw.nbytes > MAX_CHALLENGE_BYTES:
            return None
        body = content if type(content) is bytes else raw.tobytes()
    try:
        value = loads_bounded(
            body.decode("utf-8-sig"),
            max_bytes=None,
            parse_constant=_refuse_constant,
            object_pairs_hook=_json_object,
        )
    except ValueError:  # UnicodeDecodeError, JSONDecodeError, JSONBoundsError, a constant
        return None
    return value if isinstance(value, _JsonObject) else None


def _unknown(
    status_code: int,
    reason: str,
    body: Optional[Dict[str, Any]],
    error_code: Optional[str] = None,
) -> RegistrationOutcome:
    return RegistrationOutcome(
        RegistrationKind.UNKNOWN, status_code, error_code=error_code, reason=reason, body=body
    )


def classify_registration(
    status_code: int, content: Union[bytes, bytearray, memoryview, None]
) -> RegistrationOutcome:
    """Read an answer of ``POST /discovery/register``: its status and the bytes of its body.

    For a caller that sends the request itself; :meth:`BazaarClient.register`
    sends it and calls this. 201 is ``registered`` and 200 ``reregistered``,
    whatever the body. A 409 is read by its body (see
    :class:`RegistrationKind`): ``already_registered`` only for the exact
    shape of x402-rs's old duplicate answer (``error`` equal to
    ``ALREADY_REGISTERED_ERROR`` and NO ``errorCode`` key, not even a
    ``null`` one), ``catalog_full`` and ``reregistration_refused`` only for
    their exact codes, and anything else ``unknown``. Any other status is
    ``unknown`` (``unexpected_status``). Never raises for what the body holds;
    ``TypeError`` when the arguments are not an ``int`` and bytes (or ``None``).
    """
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        raise TypeError("status_code must be an int")
    if content is None:
        content = b""
    if not isinstance(content, (bytes, bytearray, memoryview)):
        raise TypeError("content must be the body's bytes (bytes, bytearray, memoryview) or None")
    found = _read_object(content)
    body = None if found is None else dict(found)

    if status_code == 201:
        return RegistrationOutcome(RegistrationKind.REGISTERED, 201, body=body)
    if status_code == 200:
        updated = None if found is None else found.get("updated")
        return RegistrationOutcome(
            RegistrationKind.REREGISTERED,
            200,
            updated=updated if isinstance(updated, bool) else None,
            body=body,
        )
    if status_code != 409:
        return _unknown(status_code, "unexpected_status", body)
    if found is None:
        return _unknown(409, "not_a_json_object", None)
    if found.repeated & _CLASSIFIED_FIELDS:
        return _unknown(409, "duplicate_field", body)
    if "errorCode" not in found:
        if found.get("error") == ALREADY_REGISTERED_ERROR:
            return RegistrationOutcome(RegistrationKind.ALREADY_REGISTERED, 409, body=body)
        return _unknown(409, "not_already_registered", body)
    code = found["errorCode"]
    if not isinstance(code, str) or not _READABLE_ERROR_CODE.fullmatch(code):
        return _unknown(409, "unreadable_error_code", body)
    if code == CATALOG_FULL_ERROR_CODE:
        limit = found.get("limit")
        return RegistrationOutcome(
            RegistrationKind.CATALOG_FULL,
            409,
            error_code=code,
            limit=limit if type(limit) is int else None,
            body=body,
        )
    if code in REREGISTRATION_REFUSAL_CODES:
        return RegistrationOutcome(
            RegistrationKind.REREGISTRATION_REFUSED, 409, error_code=code, body=body
        )
    return _unknown(409, "unknown_error_code", body, error_code=code)


class BazaarClient:
    """
    Client for the x402 Bazaar Discovery API.

    Enables registering paid resources and discovering available services
    across the x402 network.
    """

    def __init__(
        self,
        base_url: str = "https://facilitator.ultravioletadao.xyz",
        timeout: float = 30.0,
        *,
        stack_key: Optional[str] = None,
        stack_key_hosts: Optional[list[str]] = None,
        max_search_len: Optional[int] = MAX_SEARCH_LEN,
    ):
        """``stack_key``: the ``X-UVD-Stack-Key`` of a service of Ultravioleta
        DAO, sent on every request when ``base_url`` is a facilitator of
        Ultravioleta DAO (``stack_key_hosts`` adds hosts); see
        ``uvd_x402_sdk.stack_key``. Not for third parties.

        ``max_search_len``: longest ``q`` that ``list_resources`` sends, in
        characters (default ``MAX_SEARCH_LEN``, 400). A longer one raises
        ``ValueError`` before any request. ``None`` sends any length and lets
        the facilitator decide; ``128`` matches x402-rs 2.46.1 and earlier."""
        if max_search_len is not None and (
            isinstance(max_search_len, bool)
            or not isinstance(max_search_len, int)
            or max_search_len < 1
        ):
            raise ValueError("max_search_len must be a positive int or None")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_search_len = max_search_len
        self._stack_key = usable_stack_key(stack_key)
        self._stack_key_hosts = stack_key_hosts
        self._client = httpx.AsyncClient(
            timeout=timeout, event_hooks={"response": [refuse_redirect_hook]}
        )

    def _stack_key_kwargs(self) -> dict[str, Any]:
        return stack_key_request_kwargs(self._stack_key, self.base_url, self._stack_key_hosts)

    async def __aenter__(self) -> "BazaarClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self._client.aclose()

    async def list_resources(
        self,
        *,
        limit: int = 10,
        offset: int = 0,
        category: Optional[str] = None,
        network: Optional[str] = None,
        provider: Optional[str] = None,
        tag: Optional[str] = None,
        source: Optional[str] = None,
        source_facilitator: Optional[str] = None,
        health: Optional[str] = None,
        tier: Optional[str] = None,
        q: Optional[str] = None,
        max_price_usd: Optional[Union[Decimal, int, float, str]] = None,
        method: Optional[str] = None,
        has_input_schema: Optional[bool] = None,
        kind: Optional[str] = None,
        exclude_host: Optional[Union[str, list[str], tuple]] = None,
    ) -> DiscoveryResponse:
        """
        List registered resources from the Bazaar discovery registry.

        Every filter is applied server-side over the whole catalog, so
        `pagination.total` reflects the filtered set. Filtering a page after
        the fact is not the same thing and will silently under-report.

        Args:
            limit: Maximum number of resources to return (default: 10, max: 100)
            offset: Number of resources to skip (for pagination)
            category: Filter by category (e.g., "finance", "ai")
            network: Filter by network (e.g., "base-mainnet", "eip155:8453")
            provider: Filter by provider name
            tag: Filter by tag
            source: Filter by discovery source (self_registered, settlement,
                crawled, aggregated)
            source_facilitator: Filter by originating facilitator
            health: Filter by liveness, one of `HEALTH_FILTERS`
            tier: Filter by curated tier, one of `TIER_FILTERS`
            q: Free-text search over url / description / provider / category /
                tags, at most `max_search_len` characters (see `__init__`)
            max_price_usd: Only resources priced at or under this many USD
                (`maxPriceUsd`); a number or a decimal string, sent as a plain
                decimal of at most 32 characters (a longer one raises)
            method: Only resources called with this HTTP method (`method`),
                one of `METHOD_FILTERS` (GET, POST, PUT, PATCH),
                case-insensitive
            has_input_schema: Only resources that do (True) or do not (False)
                declare an input schema (`hasInputSchema`)
            kind: Only resources of this kind (`kind`), sent as given
            exclude_host: Leave out the resources of these hosts and their
                subdomains (`excludeHost`): a host name or a comma-separated
                string of them, sent as given, or a list or tuple of host
                names, joined with `,` into that one value

        The last five filters need x402-rs 2.47.0 or later. 2.46.1 and earlier
        answer a 400 (`httpx.HTTPStatusError` here) to any query parameter they
        do not know rather than ignoring it. Each one is sent only when passed,
        so a call that passes none of them is the same request as before.

        Returns:
            Paginated list of discovery resources
        """
        if q is not None and self.max_search_len is not None and len(q) > self.max_search_len:
            raise ValueError(f"q must be at most {self.max_search_len} characters")
        if health is not None and health not in HEALTH_FILTERS:
            raise ValueError(f"health must be one of {', '.join(HEALTH_FILTERS)}")
        if tier is not None and tier not in TIER_FILTERS:
            raise ValueError(f"tier must be one of {', '.join(TIER_FILTERS)}")
        if method is not None:
            if not isinstance(method, str) or method.upper() not in METHOD_FILTERS:
                raise ValueError(f"method must be one of {', '.join(METHOD_FILTERS)}")
            method = method.upper()
        if has_input_schema is not None and not isinstance(has_input_schema, bool):
            raise ValueError("has_input_schema must be True, False or None")

        params: Dict[str, Any] = {"limit": limit, "offset": offset}
        optional = {
            "category": category,
            "network": network,
            "provider": provider,
            "tag": tag,
            "source": source,
            "sourceFacilitator": source_facilitator,
            "health": health,
            "tier": tier,
            "q": q,
            "maxPriceUsd": None if max_price_usd is None else _price_param(max_price_usd),
            "method": method,
            "hasInputSchema": None if has_input_schema is None else str(has_input_schema).lower(),
            "kind": kind,
            "excludeHost": None if exclude_host is None else _exclude_host_param(exclude_host),
        }
        params.update({k: v for k, v in optional.items() if v is not None})

        url = f"{self.base_url}/discovery/resources"
        response = await self._client.get(url, params=params, **self._stack_key_kwargs())
        response.raise_for_status()
        return DiscoveryResponse.model_validate(response.json())

    @staticmethod
    def _register_payload(
        url: str,
        resource_type: str,
        description: str,
        accepts: Optional[List[Dict[str, Any]]],
        metadata: Optional[Dict[str, Any]],
        extensions: Optional[dict[str, Any]],
    ) -> Dict[str, Any]:
        """The body of ``POST /discovery/register``, the same for both methods."""
        if extensions is not None and not isinstance(extensions, dict):
            raise ValueError(
                "extensions must be an object keyed by extension name, such as "
                "what bazaar_extension(...) returns"
            )
        payload: Dict[str, Any] = {
            "url": url,
            "type": resource_type,
            "description": description,
        }
        if accepts:
            payload["accepts"] = accepts
        if metadata:
            payload["metadata"] = metadata
        if extensions:
            payload["extensions"] = extensions
        return payload

    async def _post_register(self, payload: Dict[str, Any]) -> httpx.Response:
        endpoint = f"{self.base_url}/discovery/register"
        return await self._client.post(endpoint, json=payload, **self._stack_key_kwargs())

    async def register(
        self,
        url: str,
        resource_type: str = "http",
        description: str = "",
        accepts: Optional[List[Dict[str, Any]]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        *,
        extensions: Optional[dict[str, Any]] = None,
    ) -> RegistrationOutcome:
        """
        Register a paid resource in the Bazaar and return the answer, read.

        Same arguments and the same request as :meth:`register_resource`. The
        difference is the 409: this method reads it by its body
        (:func:`classify_registration`) instead of raising, because a 409 is
        not one answer. ``catalog_full`` (x402-rs 2.60.4 and later) means
        nothing was listed; only x402-rs's old duplicate answer means the URL
        is already registered; a 409 this SDK cannot read is ``unknown``. Only
        the first and ``registered`` / ``reregistered`` make ``ok`` true.

        Raises like :meth:`register_resource` for everything that is not a
        2xx or a 409: ``httpx.HTTPStatusError`` (a 400, the 404 / 422 / 429
        of a refused re-registration with its ``Retry-After``, a 5xx, a 3xx),
        ``StackKeyRedirectError`` for a redirect of a request that carried
        the stack key, ``httpx.HTTPError`` when no answer came.

        Example:
            >>> outcome = await bazaar.register(
            ...     url="https://api.example.com/premium-data",
            ...     accepts=[...],
            ...     extensions=bazaar_extension(...),
            ... )
            >>> if outcome.ok:
            ...     pass  # registered, reregistered, or already_registered
            ... elif outcome.kind is RegistrationKind.CATALOG_FULL:
            ...     pass  # nothing listed; outcome.limit is the catalog's limit
            ... else:
            ...     pass  # outcome.error_code / outcome.reason / outcome.body say why
        """
        payload = self._register_payload(
            url, resource_type, description, accepts, metadata, extensions
        )
        response = await self._post_register(payload)
        if response.status_code != 409:
            response.raise_for_status()
        return classify_registration(response.status_code, response.content)

    async def register_resource(
        self,
        url: str,
        resource_type: str = "http",
        description: str = "",
        accepts: Optional[List[Dict[str, Any]]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        *,
        extensions: Optional[dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Register a paid resource in the Bazaar discovery registry.

        Deprecated since 0.116.0: use :meth:`register`. This method raises
        ``httpx.HTTPStatusError`` on every 409 and leaves the caller to tell
        "already registered" from ``catalog_full`` or a refused
        re-registration, and a caller that counts every 409 as already listed
        reports a full catalog as a success. It still sends and returns
        exactly what it did, with a ``DeprecationWarning``.

        Args:
            url: The URL of the paid resource
            resource_type: Type of resource ("http", "mcp", "a2a")
            description: Human-readable description
            accepts: Payment requirements the resource accepts
            metadata: Additional metadata (category, provider, tags)
            extensions: Resource-level x402 extensions, sent verbatim as
                `extensions` -- typically what `bazaar_extension(...)` returns,
                `{"bazaar": {...}}`. x402-rs keeps it as given
                (`RegisterResourceRequest.extensions`) and reads
                `extensions.bazaar`: `info.input` (or `schema.properties.input`)
                makes the listing `hasInputSchema: true`, and the method and
                example body it declares are how the health prober calls the
                endpoint. Without it the body is exactly the one sent before.
                x402-rs drops an `extensions` past its bounds
                (`MAX_EXTENSIONS_BYTES` / `MAX_EXTENSIONS_DEPTH`,
                `src/discovery_price.rs`: 16 KiB serialized and 64 levels at
                2.49.0) and still answers 201, so check `hasInputSchema` on
                the listing.

        Returns:
            Registration result with success status

        Example:
            >>> await bazaar.register_resource(
            ...     url="https://api.example.com/premium-data",
            ...     resource_type="http",
            ...     description="Premium market data API",
            ...     accepts=[{
            ...         "scheme": "exact",
            ...         "network": "eip155:8453",
            ...         "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            ...         "amount": "10000",
            ...         "payTo": "0xRecipient...",
            ...         "maxTimeoutSeconds": 60,
            ...     }],
            ...     metadata={"category": "finance", "tags": ["market-data"]},
            ...     extensions=bazaar_extension(
            ...         {"type": "object", "properties": {"symbol": {"type": "string"}},
            ...          "required": ["symbol"]},
            ...         {"symbol": "AAPL", "price": 189.5},
            ...         method="POST",
            ...         body={"symbol": "AAPL"},
            ...     ),
            ... )
        """
        warnings.warn(
            "BazaarClient.register_resource() is deprecated: it raises on every 409 "
            "and a catalog_full 409 is not 'already registered'. Use "
            "BazaarClient.register(), which returns a RegistrationOutcome.",
            DeprecationWarning,
            stacklevel=2,
        )
        payload = self._register_payload(
            url, resource_type, description, accepts, metadata, extensions
        )
        response = await self._post_register(payload)
        response.raise_for_status()
        return response.json()
