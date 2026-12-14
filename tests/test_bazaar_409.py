"""`BazaarClient.register` reads the 409 of `POST /discovery/register` by its body.

Until 0.116.0 the SDK only had `register_resource`, which raises
`httpx.HTTPStatusError` on every 409 and leaves the caller to read it. Every
consumer read it the same way, as "already registered": describe.net
(`describenet/bazaar.py`, until describe-net#119), Karma Kadabra
(`scripts/kk/bazaar_register.py`, until karmakadabra#318), 402milly
(`scripts/register_bazaar.py`, `OUTCOME_ALREADY` for any 409). Since x402-rs
2.60.4 a NEW URL gets a 409 when the catalog is full (`errorCode:
catalog_full`), so "every 409 is already registered" reports a registration
that listed nothing as a success.

The bodies below are the ones x402-rs writes, copied from its `main` (2.61.0,
edbbd5af), not invented:

* `discovery_error_response` in `src/handlers.rs`: `AlreadyExists` (409, the
  literal `error`, NO `errorCode`) and `CatalogFull` (409, `errorCode` +
  `limit`);
* `post_discovery_register`: 201 for a new URL;
* `reregistration_response`: 200 (`updated`) for an accepted re-registration,
  six 409s with their own `errorCode` (`ReregisterRefusal::code`,
  `src/discovery_health.rs`), two 422, a 429 and a 404.

The rule they pin, the same as describe-net#119's `_leer_409`: success is a
201, a 200, or EXACTLY the old duplicate 409. Every other 409 is a named
refusal or `unknown`, and neither is success. Nothing leaves the process: every
request goes to an `httpx.MockTransport`.
"""

from __future__ import annotations

import dataclasses
import json
import warnings
from contextlib import contextmanager, suppress
from types import SimpleNamespace
from typing import Any, Callable

import httpx
import pytest

import uvd_x402_sdk
from uvd_x402_sdk import discovery
from uvd_x402_sdk.discovery import (
    ALREADY_REGISTERED_ERROR,
    CATALOG_FULL_ERROR_CODE,
    REGISTRATION_UNKNOWN_REASONS,
    REREGISTRATION_REFUSAL_CODES,
    BazaarClient,
    RegistrationKind,
    RegistrationOutcome,
    classify_registration,
)
from uvd_x402_sdk.exceptions import StackKeyRedirectError
from uvd_x402_sdk.stack_key import STACK_KEY_HEADER, refuse_redirect_hook

URL = "https://api.example.com/reputation/agent"

# A key in the stack key's format, built here: not a credential of anything.
STACK_KEY = "uvdsk_" + "k" * 43

# x402-rs `post_discovery_register`, a new URL.
CREATED = {"success": True, "message": "Resource registered successfully", "url": URL}

# x402-rs `discovery_error_response(DiscoveryError::AlreadyExists)`. The ONLY
# 409 that is success. x402-rs 2.60.0 and later no longer send it on this
# route (a held URL is re-registered), so it comes from an older facilitator.
ALREADY = {
    "error": "Resource already registered",
    "url": URL,
    "hint": (
        "This URL is already in the catalog, listed or waiting for its first "
        "verification. POST /discovery/register re-registers it when its live 402 "
        "makes every offer submitted; there is no public route to remove a listing."
    ),
}

# x402-rs `discovery_error_response(DiscoveryError::CatalogFull { limit })`.
CATALOG_FULL = {
    "error": "Catalog full",
    "errorCode": "catalog_full",
    "limit": 10000,
    "hint": (
        "The catalog takes no new URL until it holds fewer listings "
        "(GET /discovery/config, catalog.maxRegistered). A URL already in it can "
        "still be re-registered."
    ),
}

# The six 409s of x402-rs `reregistration_response`, with the `error` each
# sends. Five START with "Resource already registered": a comparison by prefix
# or by substring would read them as success.
REREGISTRATION_409 = {
    "reregistration_feed_copy": "Resource already listed from a feed; its terms follow that source",
    "reregistration_listing_held": "Resource already registered; it is held by the health prober",
    "reregistration_recipient_change": (
        "Resource already registered; a re-registration cannot change who is paid"
    ),
    "reregistration_live_recipient_undeclared": (
        "Resource already registered; its live 402 pays a recipient that this "
        "registration or the listing does not declare"
    ),
    "reregistration_omits_live_offer": (
        "Resource already registered; this registration leaves out offers its live 402 still makes"
    ),
    "reregistration_does_not_match_live_402": (
        "Resource already registered; this registration does not match its live 402"
    ),
}

# A recipient that is not ours: what `reregistration_recipient_change` names.
OTHER_PAY_TO = "0x000000000000000000000000000000000000dEaD"

ACCEPTS = [
    {
        "scheme": "exact",
        "network": "eip155:8453",
        "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "amount": "10000",
        "payTo": "0x1111111111111111111111111111111111111111",
        "maxTimeoutSeconds": 60,
    }
]


def _bazaar(answer: Callable[[httpx.Request], httpx.Response], **kwargs: Any):
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return answer(request)

    bazaar = BazaarClient(**kwargs)
    # The client BazaarClient builds, with the mock transport under it.
    bazaar._client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
        event_hooks={"response": [refuse_redirect_hook]},
    )
    return bazaar, sent


async def _register(response: httpx.Response) -> RegistrationOutcome:
    bazaar, _ = _bazaar(lambda request: response)
    async with bazaar:
        return await bazaar.register(url=URL, description="x", accepts=ACCEPTS)


def _body(value: Any) -> bytes:
    return json.dumps(value).encode("utf-8")


# ---------------------------------------------------------------------------
# 1. The four answers the SDK must tell apart, through BazaarClient.register.
# ---------------------------------------------------------------------------


async def test_a_new_url_is_registered():
    outcome = await _register(httpx.Response(201, json=CREATED))
    assert outcome.kind is RegistrationKind.REGISTERED
    assert outcome.ok
    assert outcome.status_code == 201
    assert outcome.body == CREATED


async def test_the_old_duplicate_409_is_already_registered_and_ok():
    outcome = await _register(httpx.Response(409, json=ALREADY))
    assert outcome.kind is RegistrationKind.ALREADY_REGISTERED
    assert outcome.ok
    assert outcome.error_code is None and outcome.reason is None


async def test_catalog_full_is_not_success_and_names_the_limit():
    outcome = await _register(httpx.Response(409, json=CATALOG_FULL))
    assert outcome.kind is RegistrationKind.CATALOG_FULL
    assert not outcome.ok
    assert outcome.error_code == "catalog_full"
    assert outcome.limit == 10000
    assert outcome.body["hint"] == CATALOG_FULL["hint"]


async def test_an_unknown_409_is_not_success():
    outcome = await _register(
        httpx.Response(409, json={**ALREADY, "errorCode": "a_code_that_does_not_exist_yet"})
    )
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert not outcome.ok
    assert outcome.reason == "unknown_error_code"
    assert outcome.error_code == "a_code_that_does_not_exist_yet"


# ---------------------------------------------------------------------------
# 2. The other answers x402-rs gives on this route.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("updated", [True, False])
async def test_an_accepted_reregistration_is_reregistered_and_ok(updated):
    body = {
        "success": True,
        "updated": updated,
        "message": "Already listed with these terms",
        "url": URL,
    }
    outcome = await _register(httpx.Response(200, json=body))
    assert outcome.kind is RegistrationKind.REREGISTERED
    assert outcome.ok
    assert outcome.updated is updated


@pytest.mark.parametrize("code, error", sorted(REREGISTRATION_409.items()))
async def test_a_refused_reregistration_is_not_success(code, error):
    """The URL is held, but not with what was sent, or it is held by the prober.

    `reregistration_recipient_change` is the worst one: the listing of that URL
    pays someone else. Reading it as "already registered" would call a listing
    that pays another recipient ours.
    """
    body = {"error": error, "errorCode": code, "url": URL}
    if code == "reregistration_recipient_change":
        body["payTo"] = OTHER_PAY_TO
    outcome = await _register(httpx.Response(409, json=body))
    assert outcome.kind is RegistrationKind.REREGISTRATION_REFUSED
    assert not outcome.ok
    assert outcome.error_code == code
    assert outcome.body == body


def test_the_refusal_codes_are_x402rs_six_409s():
    assert REREGISTRATION_REFUSAL_CODES == set(REREGISTRATION_409)


@pytest.mark.parametrize(
    "status, body",
    [
        (400, {"error": "Invalid URL", "details": "relative URL without a base"}),
        (404, {"error": "Resource not found", "url": URL}),
        (422, {"error": "x", "errorCode": "reregistration_no_live_402", "httpStatus": 200}),
        (422, {"error": "x", "errorCode": "reregistration_live_402_conflict", "url": URL}),
        (429, {"error": "x", "errorCode": "reregistration_too_soon", "retryAfterSeconds": 60}),
        (500, {"error": "Storage error", "details": "x"}),
        (503, ALREADY),
        (301, ALREADY),
    ],
    ids=["400", "404", "422-no-402", "422-conflict", "429", "500", "503-old-body", "301-no-key"],
)
async def test_every_other_status_raises_as_register_resource_does(status, body):
    headers = {"Retry-After": "60"} if status == 429 else None
    if status == 301:
        headers = {"Location": "https://elsewhere.example/"}
    with pytest.raises(httpx.HTTPStatusError) as raised:
        await _register(httpx.Response(status, json=body, headers=headers))
    assert raised.value.response.status_code == status
    if status == 429:
        assert raised.value.response.headers["Retry-After"] == "60"


async def test_a_redirect_with_the_stack_key_is_still_refused():
    bazaar, sent = _bazaar(
        lambda request: httpx.Response(307, headers={"Location": "https://elsewhere.example/"}),
        base_url="https://facilitator.ultravioletadao.xyz",
        stack_key=STACK_KEY,
    )
    async with bazaar:
        with pytest.raises(StackKeyRedirectError):
            await bazaar.register(url=URL, accepts=ACCEPTS)
    assert len(sent) == 1


# ---------------------------------------------------------------------------
# 3. classify_registration: what it reads, and what it refuses to read.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"conflict",
        b'{"error": "Resource already registered"',
        b"\xff\xfe\xfa",
        b"[" * 65 + b"]" * 65,
        b'["Resource already registered"]',
        b'"Resource already registered"',
        b"null",
    ],
    ids=["empty", "text", "cut-json", "bad-bytes", "deep-array", "list", "string", "null"],
)
def test_a_409_without_a_readable_json_object_is_unknown(content):
    outcome = classify_registration(409, content)
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert not outcome.ok
    assert outcome.reason == "not_a_json_object"
    assert outcome.body is None


def test_a_409_with_no_body_at_all_is_unknown():
    assert classify_registration(409, None).reason == "not_a_json_object"


def test_the_old_shape_nested_deeper_than_the_bound_is_unknown():
    """The bound is `loads_bounded`'s: a reader without it would see the old shape."""
    deep = '{"x":' * 64 + "1" + "}" * 64
    content = ('{"error":"Resource already registered","extra":' + deep + "}").encode()
    assert classify_registration(409, content).reason == "not_a_json_object"


_MAX_RAW_BODY_BYTES = 512 * 1024


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])
def test_a_body_at_the_raw_byte_limit_is_read(encoding):
    body = {**ALREADY, "extra": "\u00f1\U0001d11e"}
    content = json.dumps(body, ensure_ascii=False).encode(encoding).ljust(_MAX_RAW_BODY_BYTES)
    outcome = classify_registration(409, content)
    assert outcome.kind is RegistrationKind.ALREADY_REGISTERED
    assert outcome.body == body


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig"])
def test_a_body_one_byte_over_the_raw_limit_is_unknown(encoding):
    content = json.dumps(ALREADY).encode(encoding).ljust(_MAX_RAW_BODY_BYTES + 1)
    outcome = classify_registration(409, content)
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert outcome.reason == "not_a_json_object"
    assert outcome.body is None


def test_a_wide_memoryview_is_bounded_by_its_bytes():
    content = memoryview(_body(ALREADY).ljust(_MAX_RAW_BODY_BYTES + 4)).cast("I")
    assert len(content) < _MAX_RAW_BODY_BYTES
    assert content.nbytes > _MAX_RAW_BODY_BYTES
    assert classify_registration(409, content).reason == "not_a_json_object"


def test_a_strided_memoryview_is_read_from_its_logical_bytes():
    body = _body(ALREADY)
    backing = bytearray(2 * len(body))
    backing[::2] = body
    outcome = classify_registration(409, memoryview(backing)[::2])
    assert outcome.kind is RegistrationKind.ALREADY_REGISTERED
    assert outcome.body == ALREADY


def test_a_bytearray_is_measured_by_its_buffer():
    class BytearrayWithCustomLength(bytearray):
        def __len__(self):
            return 0

    content = BytearrayWithCustomLength(_body(ALREADY).ljust(_MAX_RAW_BODY_BYTES + 1))
    assert classify_registration(409, content).reason == "not_a_json_object"


def test_a_bytes_subclass_is_decoded_from_its_buffer():
    class BytesWithCustomDecoder(bytes):
        def decode(self, *args, **kwargs):
            pytest.fail("the custom decoder replaced strict UTF-8")

    outcome = classify_registration(409, BytesWithCustomDecoder(_body(ALREADY)))
    assert outcome.kind is RegistrationKind.ALREADY_REGISTERED
    assert outcome.body == ALREADY


@pytest.mark.parametrize("operation", ["copy", "decode"])
def test_an_oversized_body_is_rejected_before_copy_or_decode(monkeypatch, operation):
    class FailOnDecode(bytes):
        def decode(self, *args, **kwargs):
            pytest.fail("oversized body was decoded")

    @contextmanager
    def inspect_buffer(content):
        with memoryview(content) as view:
            def copy():
                if operation == "copy":
                    pytest.fail("oversized body was copied")
                return FailOnDecode(view.tobytes())

            yield SimpleNamespace(nbytes=view.nbytes, tobytes=copy)

    class FailOnBytes(bytearray):
        def __bytes__(self):
            pytest.fail("oversized body was converted to bytes before checking its size")

    content = FailOnBytes(_body(ALREADY).ljust(_MAX_RAW_BODY_BYTES + 1))
    monkeypatch.setattr(discovery, "memoryview", inspect_buffer, raising=False)
    outcome = classify_registration(409, content)
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert outcome.reason == "not_a_json_object"
    assert outcome.body is None


def test_a_bytearray_at_the_limit_cannot_resize_between_measurement_and_copy(monkeypatch):
    content = bytearray(_body(ALREADY).ljust(_MAX_RAW_BODY_BYTES))

    class ObservedView:
        def __init__(self, view):
            self.view = view
            self.measured = False

        @property
        def nbytes(self):
            self.measured = True
            return self.view.nbytes

        def tobytes(self):
            return self.view.tobytes()

    @contextmanager
    def observe_buffer(buffer):
        with memoryview(buffer) as raw:
            view = ObservedView(raw)
            yield view
        if view.measured and buffer is content:
            # A resize after the snapshot leaves it valid. Before the copy,
            # the trailing byte breaks the JSON if no other view pins the size.
            with suppress(BufferError):
                buffer.extend(b"!")

    monkeypatch.setattr(discovery, "memoryview", observe_buffer, raising=False)
    outcome = classify_registration(409, content)
    assert outcome.kind is RegistrationKind.ALREADY_REGISTERED
    assert outcome.body == ALREADY


@pytest.mark.parametrize(
    "content",
    [
        b'{"error":"Resource already registered","extra":NaN}',
        b'{"error":"Resource already registered","extra":[Infinity]}',
        b'{"error":"Resource already registered","extra":-Infinity}',
    ],
    ids=["nan", "infinity", "minus-infinity"],
)
def test_a_409_with_constants_json_does_not_have_is_unknown(content):
    """Python's json reads NaN and Infinity; JSON (and JSON.parse) has neither."""
    assert classify_registration(409, content).reason == "not_a_json_object"


@pytest.mark.parametrize(
    "content, readable",
    [
        (b'{"error":"Resource already registered","extra":"\xed\xa0\x80"}', False),
        ('{"error":"Resource already registered","extra":"ñ𝄞"}'.encode("utf-8"), True),
        ('{"error":"Resource already registered","extra":"ñ𝄞"}'.encode("utf-8-sig"), True),
        ('{"error":"Resource already registered","extra":"ñ𝄞"}'.encode("utf-16"), False),
        ('{"error":"Resource already registered"}'.encode("utf-32"), False),
    ],
    ids=["lone-surrogate", "utf8", "utf8-bom", "utf16", "utf32"],
)
def test_the_old_shape_is_read_only_from_utf8(content, readable):
    """JSON over HTTP is UTF-8 (RFC 8259 8.1); `json.loads` alone also reads UTF-16/32."""
    outcome = classify_registration(409, content)
    if readable:
        assert outcome.kind is RegistrationKind.ALREADY_REGISTERED
    else:
        assert outcome.reason == "not_a_json_object"


@pytest.mark.parametrize(
    "body",
    [
        {"error": "exists"},
        {},
        {"error": "Resource already registered; something new"},
        {"error": "resource already registered"},
        {"error": " Resource already registered"},
        {"error": "Resource already registered "},
        {"message": "Resource already registered"},
        {"error": ["Resource already registered"]},
    ],
    ids=["other-error", "empty-object", "suffix", "lower-case", "leading-space",
         "trailing-space", "other-key", "list"],
)
def test_a_409_without_error_code_that_is_not_the_old_shape_is_unknown(body):
    outcome = classify_registration(409, _body(body))
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert outcome.reason == "not_already_registered"


def test_a_null_error_code_is_not_the_old_shape():
    """The old shape has NO `errorCode` key; one that is `null` is another answer."""
    outcome = classify_registration(409, _body({**ALREADY, "errorCode": None}))
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert outcome.reason == "unreadable_error_code"


# `errorCode` written a second time with a JSON escape for its "C" (backslash,
# u, 0043): the same key to a JSON reader, another one to a byte comparison.
# Built with chr(92) so no editor or shell can turn the escape into a "C".
ESCAPED_ERROR_CODE = "error" + chr(92) + "u0043ode"


def test_the_escaped_key_is_errorcode_only_to_a_json_reader():
    assert ESCAPED_ERROR_CODE != "errorCode" and len(ESCAPED_ERROR_CODE) == 14
    assert json.loads('{"' + ESCAPED_ERROR_CODE + '":1}') == {"errorCode": 1}


@pytest.mark.parametrize(
    "content, field",
    [
        (b'{"error":"Catalog full","error":"Resource already registered"}', "error"),
        (
            ('{"errorCode":null,"' + ESCAPED_ERROR_CODE + '":"catalog_full","limit":1}').encode(),
            "errorCode",
        ),
        (b'{"errorCode":"catalog_full","limit":50,"limit":10000}', "limit"),
    ],
    ids=["error", "error-code-escaped", "limit"],
)
def test_a_classified_field_given_twice_is_unknown(content, field):
    assert json.loads(content)  # one JSON document, with `field` in it once as read
    assert field in json.loads(content)
    outcome = classify_registration(409, content)
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert outcome.reason == "duplicate_field"


def test_a_repeated_key_outside_the_classified_fields_does_not_matter():
    content = (
        b'{"error":"Resource already registered","extra":"NaN","extra":'
        b'{"error":null,"error":"x","errorCode":"catalog_full","limit":1}}'
    )
    assert classify_registration(409, content).kind is RegistrationKind.ALREADY_REGISTERED


@pytest.mark.parametrize(
    "limit", ["10000", True, None, 1.5, [10000]], ids=["text", "bool", "null", "float", "list"]
)
def test_the_limit_is_reported_only_when_it_is_an_integer(limit):
    outcome = classify_registration(409, _body({**CATALOG_FULL, "limit": limit}))
    assert outcome.kind is RegistrationKind.CATALOG_FULL
    assert not outcome.ok
    assert outcome.limit is None


def test_catalog_full_without_a_limit_is_still_catalog_full():
    body = {k: v for k, v in CATALOG_FULL.items() if k != "limit"}
    outcome = classify_registration(409, _body(body))
    assert outcome.kind is RegistrationKind.CATALOG_FULL
    assert outcome.limit is None


@pytest.mark.parametrize(
    "code",
    ["line\nsplit", "x" * 65, "", 409, ["catalog_full"], {"a": 1}, "CATALOG_FULL",
     " catalog_full", "catalog_full ", "catalog-full", "catalog_full\n"],
    ids=["line-break", "65-chars", "empty", "int", "list", "object", "upper-case",
         "leading-space", "trailing-space", "dash", "trailing-newline"],
)
def test_an_error_code_not_in_the_facilitators_shape_is_unreadable(code):
    """A caller logs `error_code` on one line: a code that is not lower_snake never reaches it."""
    outcome = classify_registration(409, _body({"error": "x", "errorCode": code}))
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert not outcome.ok
    assert outcome.reason == "unreadable_error_code"
    assert outcome.error_code is None


def test_a_64_character_code_is_readable_and_unknown():
    code = "x" * 64
    outcome = classify_registration(409, _body({"error": "x", "errorCode": code}))
    assert outcome.reason == "unknown_error_code"
    assert outcome.error_code == code


@pytest.mark.parametrize(
    "code", ["reregistration_too_soon", "reregistration_not_listed", "reregistration_no_live_402"]
)
def test_a_reregistration_code_of_another_status_in_a_409_is_unknown(code):
    """x402-rs sends these with a 429, a 404 and a 422, never with a 409."""
    outcome = classify_registration(409, _body({"error": "x", "errorCode": code}))
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert outcome.reason == "unknown_error_code"


@pytest.mark.parametrize("status", [202, 204, 301, 400, 404, 429, 500, 503])
def test_any_other_status_is_unknown_even_with_the_old_body(status):
    outcome = classify_registration(status, _body(ALREADY))
    assert outcome.kind is RegistrationKind.UNKNOWN
    assert not outcome.ok
    assert outcome.reason == "unexpected_status"
    assert outcome.status_code == status


@pytest.mark.parametrize("content", [b"", b"not json", _body([1, 2])])
def test_a_201_is_registered_whatever_its_body(content):
    outcome = classify_registration(201, content)
    assert outcome.kind is RegistrationKind.REGISTERED
    assert outcome.ok
    assert outcome.body is None


@pytest.mark.parametrize("updated", ["true", 1, None], ids=["text", "int", "null"])
def test_updated_is_reported_only_when_it_is_a_boolean(updated):
    outcome = classify_registration(200, _body({"success": True, "updated": updated}))
    assert outcome.kind is RegistrationKind.REREGISTERED
    assert outcome.updated is None


def test_a_200_without_a_body_is_reregistered():
    outcome = classify_registration(200, b"")
    assert outcome.kind is RegistrationKind.REREGISTERED
    assert outcome.updated is None


@pytest.mark.parametrize("content", [bytearray(_body(ALREADY)), memoryview(_body(ALREADY))])
def test_bytearray_and_memoryview_are_read_as_bytes(content):
    assert classify_registration(409, content).kind is RegistrationKind.ALREADY_REGISTERED


@pytest.mark.parametrize(
    "status, content",
    [
        (True, b""),
        ("409", b""),
        (409.0, b""),
        (409, json.dumps(ALREADY)),
        (409, ALREADY),
        (409, 5),
        (409, [123, 125]),
    ],
    ids=["bool-status", "str-status", "float-status", "str-body", "dict-body", "int-body",
         "list-body"],
)
def test_arguments_of_another_type_raise_type_error(status, content):
    """`bytes(5)` is five zero bytes and `bytes([123, 125])` is `{}`: not a body."""
    with pytest.raises(TypeError):
        classify_registration(status, content)


@pytest.mark.parametrize("kind", list(RegistrationKind))
def test_ok_is_true_for_exactly_three_kinds(kind):
    outcome = RegistrationOutcome(kind, 409)
    expected = kind in {
        RegistrationKind.REGISTERED,
        RegistrationKind.REREGISTERED,
        RegistrationKind.ALREADY_REGISTERED,
    }
    assert outcome.ok is expected


def test_every_unknown_reason_is_one_the_module_names():
    seen = {
        classify_registration(202, b"").reason,
        classify_registration(409, b"").reason,
        classify_registration(409, b'{"error":"a","error":"b"}').reason,
        classify_registration(409, b"{}").reason,
        classify_registration(409, b'{"errorCode":null}').reason,
        classify_registration(409, b'{"errorCode":"new_code"}').reason,
    }
    assert seen == set(REGISTRATION_UNKNOWN_REASONS)


def test_the_kinds_are_strings_on_the_wire():
    assert RegistrationKind.CATALOG_FULL == "catalog_full" == CATALOG_FULL_ERROR_CODE
    assert [kind.value for kind in RegistrationKind] == [
        "registered",
        "reregistered",
        "already_registered",
        "catalog_full",
        "reregistration_refused",
        "unknown",
    ]
    assert ALREADY_REGISTERED_ERROR == ALREADY["error"]


def test_the_body_stays_out_of_repr_and_equality():
    """A refused re-registration carries the OTHER recipient: a log of the outcome does not."""
    body = {"error": "x", "errorCode": "reregistration_recipient_change", "payTo": OTHER_PAY_TO}
    outcome = classify_registration(409, _body(body))
    assert OTHER_PAY_TO not in repr(outcome)
    assert outcome.body["payTo"] == OTHER_PAY_TO
    assert outcome == dataclasses.replace(outcome, body=None)
    assert type(outcome.body) is dict


def test_the_top_level_package_exports_the_reader():
    for name in ("RegistrationKind", "RegistrationOutcome", "classify_registration"):
        assert name in uvd_x402_sdk.__all__
        assert getattr(uvd_x402_sdk, name) is globals()[name]


# ---------------------------------------------------------------------------
# 4. register_resource: unchanged, and deprecated.
# ---------------------------------------------------------------------------


async def test_register_sends_exactly_what_register_resource_sends():
    extensions = {"bazaar": {"info": {"input": {"type": "http", "method": "POST"}}}}
    kwargs = dict(
        url=URL,
        resource_type="http",
        description="Premium data",
        accepts=ACCEPTS,
        metadata={"category": "finance"},
        extensions=extensions,
    )
    bazaar, sent = _bazaar(
        lambda request: httpx.Response(201, json=CREATED),
        base_url="https://facilitator.ultravioletadao.xyz",
        stack_key=STACK_KEY,
    )
    async with bazaar:
        await bazaar.register(**kwargs)
        with pytest.warns(DeprecationWarning):
            await bazaar.register_resource(**kwargs)
    new, old = sent
    assert (new.method, str(new.url), new.content) == (old.method, str(old.url), old.content)
    assert new.headers.get(STACK_KEY_HEADER) == old.headers.get(STACK_KEY_HEADER) == STACK_KEY


async def test_register_resource_warns_at_the_callers_line_and_keeps_its_answer():
    bazaar, _ = _bazaar(lambda request: httpx.Response(201, json=CREATED))
    async with bazaar:
        with pytest.warns(DeprecationWarning, match=r"register\(\)") as caught:
            answer = await bazaar.register_resource(url=URL, accepts=ACCEPTS)
    assert answer == CREATED
    assert caught[0].filename == __file__


async def test_register_resource_still_raises_on_every_409():
    """Its callers catch `HTTPStatusError` for the 409: it must still come."""
    for body in (ALREADY, CATALOG_FULL):
        bazaar, _ = _bazaar(lambda request, body=body: httpx.Response(409, json=body))
        async with bazaar:
            with pytest.warns(DeprecationWarning), pytest.raises(httpx.HTTPStatusError) as raised:
                await bazaar.register_resource(url=URL, accepts=ACCEPTS)
        assert raised.value.response.status_code == 409


async def test_register_does_not_warn():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        outcome = await _register(httpx.Response(201, json=CREATED))
    assert outcome.ok


@pytest.mark.parametrize("bad", [[], "bazaar", 1])
async def test_register_refuses_extensions_that_are_not_an_object_before_sending(bad):
    bazaar, sent = _bazaar(lambda request: httpx.Response(201, json=CREATED))
    async with bazaar:
        with pytest.raises(ValueError, match="extensions must be an object"):
            await bazaar.register(url=URL, extensions=bad)
    assert sent == []
