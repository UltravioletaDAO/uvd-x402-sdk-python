"""``uvd_x402_sdk.bearer``: which tokens of the OAuth issuer a server accepts, and
what it answers to the rest.

Offline. Every key is made in the test, and the issuer's key set comes from an
httpx transport in this process. ``tests/fixtures/bearer-cases.json`` holds the
decisions that need no key, for the TypeScript twin to run too.

``MUTANTS`` at the end removes one guard at a time from the module's source and
runs the named test against the result, which has to fail.
"""

import asyncio
import base64
import hashlib
import hmac
import importlib.util
import inspect
import json
import logging
import re
import sys
import threading
import time
from pathlib import Path
from types import ModuleType

import httpx
import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils

import uvd_x402_sdk
from uvd_x402_sdk import bearer as shipped

# The module under test. The mutants put theirs here, so every test reads it from here.
bearer = shipped

CASES = json.loads(
    (Path(__file__).parent / "fixtures" / "bearer-cases.json").read_text(encoding="utf-8")
)
NOW = CASES["now"]
ISSUER = CASES["policy"]["issuer"]
RESOURCE = CASES["policy"]["resource"]
JWKS_URL = ISSUER + "/.well-known/jwks.json"
OTHER = "https://other.example.com"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


KEY = new_key()


def jwk(key, kid="key-1", **changes):
    point = key.public_key().public_numbers()
    entry = {
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "use": "sig",
        "alg": "ES256",
        "x": b64(point.x.to_bytes(32, "big")),
        "y": b64(point.y.to_bytes(32, "big")),
    }
    entry.update(changes)
    return entry


def segments(header=None, claims=None, without=()):
    head = {**CASES["header"], **(header or {})}
    body = {**CASES["claims"], **(claims or {})}
    for path in without:
        part, _, name = path.partition(".")
        (head if part == "header" else body).pop(name)
    return b64(json.dumps(head).encode()) + "." + b64(json.dumps(body).encode())


def raw_signature(key, signed: str) -> bytes:
    r, s = utils.decode_dss_signature(key.sign(signed.encode(), ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def token(key=None, **changes) -> str:
    signed = segments(**changes)
    return signed + "." + b64(raw_signature(key or KEY, signed))


class Clock:
    def __init__(self):
        self.now = NOW

    def __call__(self):
        return self.now


class KeyServer(httpx.BaseTransport):
    """The issuer's web server: answers a key set and keeps every request."""

    def __init__(self, *entries):
        self.entries = list(entries)
        self.requests = []
        self.answer = None

    def handle_request(self, request):
        self.requests.append(request)
        if self.answer is not None:
            return self.answer(request)
        return httpx.Response(200, json={"keys": self.entries})


def verifier(server=None, clock=None, **options):
    settings = {
        "issuers": ISSUER,
        "resource": RESOURCE,
        "required_scopes": CASES["policy"]["required_scopes"],
        "clock": clock or Clock(),
        "transport": server if server is not None else KeyServer(jwk(KEY)),
        **options,
    }
    return bearer.BearerVerifier(**settings)


def outcome(checker, authorization, **options) -> str:
    """``"ok"`` or the code. An error always names its own status and text."""
    try:
        checker.verify(authorization, **options)
    except bearer.BearerError as error:
        assert (error.status, error.message) == bearer.BEARER_ERRORS[error.code]
        assert error.retryable == (error.status == 503)
        return error.code
    return "ok"


# --- what a token says -------------------------------------------------------


def test_a_good_token_names_the_wallet():
    principal = verifier().verify("Bearer " + token())
    assert principal == bearer.BearerPrincipal(
        wallet="0xabcdef0123456789abcdef0123456789abcdef01",
        subject="eip155:8453:0xAbCdEf0123456789aBcDeF0123456789AbCdEf01",
        issuer=ISSUER,
        audience=RESOURCE,
        scopes=frozenset({"example:read", "example:write"}),
        client_id="https://client.example.com/client.json",
        token_id="token-1",
        session_id="session-1",
        issued_at=1799999900,
        expires_at=1800000800,
    )
    assert principal.via == "bearer"


def check_case(name):
    case = next(case for case in CASES["cases"] if case["name"] == name)
    changes = {part: case[part] for part in ("header", "claims", "without") if part in case}
    options = {"clock_skew": CASES["policy"]["clock_skew"]}
    assert outcome(verifier(**options), "Bearer " + token(**changes)) == case["expect"]


@pytest.mark.parametrize("name", [case["name"] for case in CASES["cases"]])
def test_each_shared_case(name):
    check_case(name)


def test_the_case_names_are_unique():
    names = [case["name"] for case in CASES["cases"]]
    assert len(names) == len(set(names))


def test_every_code_is_reached_by_a_case_or_a_test_here():
    source = Path(__file__).read_text(encoding="utf-8")
    reached = {case["expect"] for case in CASES["cases"]}
    for code in shipped.BEARER_ERRORS:
        assert code in reached or f'"{code}"' in source, code


ODD_VALUES = [
    None,
    True,
    0,
    -1,
    1.5,
    10**400,
    float("inf"),
    [],
    {},
    [[]],
    "",
    " ",
    "\x00",
    "\ud800",
]


@pytest.mark.parametrize(
    "path", [*(f"header.{x}" for x in CASES["header"]), *(f"claims.{x}" for x in CASES["claims"])]
)
def test_an_odd_value_in_a_signed_token_is_refused_and_never_raises_anything_else(path):
    part, _, name = path.partition(".")
    checker = verifier()
    for value in ODD_VALUES:
        assert outcome(checker, "Bearer " + token(**{part: {name: value}})) != "ok", value


@pytest.mark.parametrize("length, expected", [(512, "ok"), (513, "client_invalid")])
def test_the_length_of_a_client_id(length, expected):
    good = verifier()
    assert outcome(good, "Bearer " + token(claims={"client_id": "c" * length})) == expected


def test_the_margin_can_be_removed():
    strict = verifier(clock_skew=0)
    assert outcome(strict, "Bearer " + token(claims={"exp": NOW + 1})) == "ok"
    assert outcome(strict, "Bearer " + token(claims={"exp": NOW})) == "token_expired"
    ahead = {"iat": NOW + 1, "exp": NOW + 100}
    assert outcome(strict, "Bearer " + token(claims=ahead)) == "token_not_yet_valid"


# --- the header --------------------------------------------------------------


def test_the_authorization_header():
    good = token()
    checker = verifier()
    accepted = [f"Bearer {good}", f"bearer {good}", f"BEARER {good}", [f"Bearer {good}"]]
    assert [outcome(checker, value) for value in accepted] == ["ok"] * 4
    missing = [None, "", [], (), "Basic dTpw", good, "Bearerx " + good, 'Signature keyid="x"']
    assert [outcome(checker, value) for value in missing] == ["credential_missing"] * 8
    malformed = [
        "Bearer",
        "Bearer ",
        f"Bearer  {good}",
        f"Bearer {good} ",
        f"Bearer {good}\n",
        f"Bearer {good}, Bearer {good}",
        [f"Bearer {good}", f"Bearer {good}"],
        ["Basic dTpw", f"Bearer {good}"],
        "Bearer an-opaque-session-token",
        f"Bearer {good}.{good}",
    ]
    assert [outcome(checker, value) for value in malformed] == ["token_malformed"] * 10


def test_a_token_over_the_ceiling_is_refused_unread():
    server = KeyServer(jwk(KEY))
    long = token(claims={"padding": "p" * 4096})
    assert len(long) > bearer.MAX_TOKEN_LENGTH
    assert outcome(verifier(server), "Bearer " + long) == "token_malformed"
    assert server.requests == []


@pytest.mark.parametrize(
    "part", [b"[]", b"1", b"null", b"{", b"\xff\xfe\xfd", b"[" * 1000, b'{"exp":' + b"9" * 3000]
)
def test_a_segment_that_is_not_a_json_object(part):
    checker = verifier()
    head, body = segments().split(".")
    tail = b64(b"s" * 64)
    assert outcome(checker, f"Bearer {b64(part)}.{body}.{tail}") == "token_malformed"
    assert outcome(checker, f"Bearer {head}.{b64(part)}.{tail}") == "token_malformed"


# --- the signature -----------------------------------------------------------


def hs256_tokens():
    """The public key used as an HMAC secret, in each form an attacker has it."""
    public = KEY.public_key()
    pem = serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    der = serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    secrets = [public.public_bytes(*pem), public.public_bytes(*der), json.dumps(jwk(KEY)).encode()]
    signed = segments(header={"alg": "HS256"})
    return [
        signed + "." + b64(hmac.new(secret, signed.encode(), hashlib.sha256).digest())
        for secret in [*secrets, b""]
    ]


def test_algorithm_confusion_is_refused_before_any_key_is_read():
    server = KeyServer(jwk(KEY))
    checker = verifier(server)
    unsigned = segments(header={"alg": "none"})
    rs256 = segments(header={"alg": "RS256"})
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    from cryptography.hazmat.primitives.asymmetric import padding

    rsa_signature = rsa_key.sign(rs256.encode(), padding.PKCS1v15(), hashes.SHA256())
    forged = [*hs256_tokens(), f"{unsigned}.{b64(b'0' * 64)}", f"{rs256}.{b64(rsa_signature)}"]
    assert [outcome(checker, "Bearer " + one) for one in forged] == ["alg_unsupported"] * 6
    # With no third segment at all it is not a JWS this server reads.
    assert outcome(checker, f"Bearer {unsigned}.") == "token_malformed"
    assert server.requests == []


def test_the_algorithm_list_is_closed():
    assert bearer.BEARER_ALGORITHMS == ("ES256",)


def test_a_signature_by_another_key_is_refused():
    assert outcome(verifier(), "Bearer " + token(key=new_key())) == "signature_invalid"


def test_changed_claims_do_not_verify():
    head, _, signature = token().split(".")
    body = segments(claims={"wallet": "0x" + "1" * 40}).split(".")[1]
    assert outcome(verifier(), f"Bearer {head}.{body}.{signature}") == "signature_invalid"


def test_the_shape_of_a_signature():
    signed = segments()
    good = raw_signature(KEY, signed)
    der = KEY.sign(signed.encode(), ec.ECDSA(hashes.SHA256()))
    checker = verifier()
    # The same two integers in 65 bytes: a decoder that only reads numbers would take it.
    padded = good[:32] + b"\x00" + good[32:]
    for wrong in (good[:63], padded, der, b"\x00" * 64, b"\xff" * 64):
        assert outcome(checker, f"Bearer {signed}.{b64(wrong)}") == "signature_invalid"
    # base64url decoders skip what is outside the alphabet; here it is refused.
    for junk in ("$$$$", "====", "\u00e9", "%20", "+/+/"):
        assert outcome(checker, f"Bearer {signed}.{b64(good)}{junk}") == "token_malformed"


def test_both_forms_of_s_are_accepted():
    """The issuer emits the low form. The high one is the same signature over the same
    claims, and nothing here is keyed by the token's bytes."""
    signed = segments()
    good = raw_signature(KEY, signed)
    other_s = P256_ORDER - int.from_bytes(good[32:], "big")
    flipped = good[:32] + other_s.to_bytes(32, "big")
    checker = verifier()
    assert outcome(checker, f"Bearer {signed}.{b64(good)}") == "ok"
    assert outcome(checker, f"Bearer {signed}.{b64(flipped)}") == "ok"


# --- which issuer ------------------------------------------------------------


def test_a_foreign_issuer_is_never_contacted():
    server = KeyServer(jwk(KEY))
    checker = verifier(server)
    header = {"jku": OTHER + "/keys", "jwk": jwk(KEY)}
    for issuer in (OTHER, "http://169.254.169.254", "file:///etc/passwd"):
        forged = token(header=header, claims={"iss": issuer})
        assert outcome(checker, "Bearer " + forged) == "issuer_mismatch"
    assert server.requests == []


def test_the_keys_come_only_from_the_configured_url():
    server = KeyServer(jwk(KEY))
    assert outcome(verifier(server), "Bearer " + token(header={"jku": OTHER + "/keys"})) == "ok"
    (request,) = server.requests
    assert (request.method, str(request.url)) == ("GET", JWKS_URL)
    assert "authorization" not in request.headers


class TwoIssuers(httpx.BaseTransport):
    def __init__(self, keys):
        self.keys = keys

    def handle_request(self, request):
        return httpx.Response(200, json={"keys": [jwk(self.keys[request.url.host])]})


def test_one_issuer_cannot_sign_for_another():
    other_key = new_key()
    hosts = {"issuer.example.com": KEY, "other.example.com": other_key}
    checker = verifier(TwoIssuers(hosts), issuers=[ISSUER, bearer.BearerIssuer(OTHER)])
    assert checker.issuers == (ISSUER, OTHER)
    assert checker.verify("Bearer " + token()).issuer == ISSUER
    assert checker.verify("Bearer " + token(other_key, claims={"iss": OTHER})).issuer == OTHER
    assert outcome(checker, "Bearer " + token(claims={"iss": OTHER})) == "signature_invalid"
    assert outcome(checker, "Bearer " + token(other_key)) == "signature_invalid"
    good = "Bearer " + token(other_key, claims={"iss": OTHER})
    assert asyncio.run(checker.verify_async(good)).issuer == OTHER
    for crossed in (token(claims={"iss": OTHER}), token(other_key)):
        with pytest.raises(bearer.BearerError) as refused:
            asyncio.run(checker.verify_async("Bearer " + crossed))
        assert refused.value.code == "signature_invalid"


def test_the_lifetime_ceiling_is_each_issuer_s():
    checker = verifier(issuers=bearer.BearerIssuer(ISSUER, max_token_lifetime=100))
    assert outcome(checker, "Bearer " + token(claims={"exp": NOW})) == "ok"
    longer = token(claims={"exp": NOW + 1})
    assert outcome(checker, "Bearer " + longer) == "token_lifetime_invalid"


# --- the key set: cache, rotation, brake -------------------------------------


def test_the_key_set_is_read_once_while_it_is_fresh():
    server, clock = KeyServer(jwk(KEY)), Clock()
    checker = verifier(server, clock)
    for elapsed in (0, 1, bearer.JWKS_TTL_SECONDS - 1):
        clock.now = NOW + elapsed
        assert outcome(checker, "Bearer " + token()) == "ok"
    assert len(server.requests) == 1
    assert server.requests[0].headers["accept-encoding"] == "identity"
    clock.now = NOW + bearer.JWKS_TTL_SECONDS
    assert outcome(checker, "Bearer " + token()) == "ok"
    assert len(server.requests) == 2


def test_a_rotated_key_is_found_with_one_early_read():
    server, clock, second = KeyServer(jwk(KEY)), Clock(), new_key()
    checker = verifier(server, clock)
    assert outcome(checker, "Bearer " + token()) == "ok"
    server.entries = [jwk(KEY), jwk(second, "key-2")]
    clock.now += 1
    rotated = token(second, header={"kid": "key-2"})
    assert outcome(checker, "Bearer " + rotated) == "ok"
    assert outcome(checker, "Bearer " + token()) == "ok"
    assert len(server.requests) == 2


def test_forged_key_ids_share_one_early_read_per_window():
    server, clock = KeyServer(jwk(KEY)), Clock()
    checker = verifier(server, clock)
    assert outcome(checker, "Bearer " + token()) == "ok"
    for i in range(20):
        forged = token(new_key(), header={"kid": f"forged-{i}"})
        assert outcome(checker, "Bearer " + forged) == "key_unknown"
    assert len(server.requests) == 2
    clock.now += bearer.JWKS_REREAD_SECONDS - 1
    assert outcome(checker, "Bearer " + token(header={"kid": "forged"})) == "key_unknown"
    assert len(server.requests) == 2
    clock.now += 1
    assert outcome(checker, "Bearer " + token(header={"kid": "forged"})) == "key_unknown"
    assert len(server.requests) == 3


def test_an_unknown_key_id_on_a_cold_cache_reads_once():
    server = KeyServer(jwk(KEY))
    assert outcome(verifier(server), "Bearer " + token(header={"kid": "forged"})) == "key_unknown"
    assert len(server.requests) == 1


def test_a_removed_key_stops_verifying_when_the_set_expires():
    server, clock = KeyServer(jwk(KEY)), Clock()
    checker = verifier(server, clock)
    assert outcome(checker, "Bearer " + token()) == "ok"
    server.entries = []
    clock.now += bearer.JWKS_TTL_SECONDS
    assert outcome(checker, "Bearer " + token()) == "key_unknown"


def unreachable(request):
    raise httpx.ConnectError("no route", request=request)


def test_an_expired_set_is_not_used_when_the_issuer_is_down():
    server, clock = KeyServer(jwk(KEY)), Clock()
    checker = verifier(server, clock)
    assert outcome(checker, "Bearer " + token()) == "ok"
    server.answer = unreachable
    clock.now += bearer.JWKS_TTL_SECONDS
    assert outcome(checker, "Bearer " + token()) == "jwks_unavailable"


def test_an_issuer_that_is_down_is_503_and_asked_once_per_backoff():
    server, clock = KeyServer(jwk(KEY)), Clock()
    server.answer = unreachable
    checker = verifier(server, clock)
    for _ in range(5):
        assert outcome(checker, "Bearer " + token()) == "jwks_unavailable"
    assert len(server.requests) == 1
    clock.now += bearer.JWKS_BACKOFF_SECONDS
    server.answer = None
    assert outcome(checker, "Bearer " + token()) == "ok"
    assert len(server.requests) == 2


def test_a_failed_early_read_is_503_and_leaves_the_known_keys_working():
    server, clock = KeyServer(jwk(KEY)), Clock()
    checker = verifier(server, clock)
    assert outcome(checker, "Bearer " + token()) == "ok"
    server.answer = unreachable
    unknown = token(new_key(), header={"kid": "key-2"})
    assert outcome(checker, "Bearer " + unknown) == "jwks_unavailable"
    # Past the backoff and inside the window: still not looked up, still not read again.
    clock.now += bearer.JWKS_BACKOFF_SECONDS
    assert outcome(checker, "Bearer " + unknown) == "jwks_unavailable"
    assert outcome(checker, "Bearer " + token()) == "ok"
    assert len(server.requests) == 2


def test_a_clock_set_back_does_not_keep_an_old_set():
    server, clock = KeyServer(jwk(KEY)), Clock()
    clock.now = NOW + 86_400
    checker = verifier(server, clock)
    assert (
        outcome(checker, "Bearer " + token(claims={"iat": NOW + 86_300, "exp": NOW + 87_000}))
        == "ok"
    )
    server.entries = []
    clock.now = NOW
    assert outcome(checker, "Bearer " + token()) == "key_unknown"


# --- the key set: what is downloaded -----------------------------------------


def test_a_redirect_is_not_followed():
    server = KeyServer(jwk(KEY))

    def redirect(request):
        if str(request.url) == JWKS_URL:
            return httpx.Response(302, headers={"Location": OTHER + "/keys"})
        return httpx.Response(200, json={"keys": [jwk(KEY)]})

    server.answer = redirect
    assert outcome(verifier(server), "Bearer " + token()) == "jwks_unavailable"
    assert [str(request.url) for request in server.requests] == [JWKS_URL]


def check_answer(response, expected="jwks_unavailable"):
    server = KeyServer()
    server.answer = lambda request: response
    assert outcome(verifier(server), "Bearer " + token()) == expected


def test_only_a_200_is_a_key_set():
    for status in (201, 204, 404, 500, 503):
        check_answer(httpx.Response(status, json={"keys": [jwk(KEY)]}))


class Chunks(httpx.SyncByteStream):
    def __init__(self, chunks, pause=0.0):
        self.chunks, self.pause, self.sent = chunks, pause, 0

    def __iter__(self):
        for chunk in self.chunks:
            time.sleep(self.pause)
            self.sent += 1
            yield chunk


def test_the_size_ceiling():
    padding = bearer.JWKS_MAX_BYTES - len(json.dumps({"keys": [jwk(KEY)], "p": ""}))
    exact = json.dumps({"keys": [jwk(KEY)], "p": "p" * padding}).encode()
    assert len(exact) == bearer.JWKS_MAX_BYTES
    check_answer(httpx.Response(200, content=exact), "ok")
    check_answer(httpx.Response(200, content=exact + b" "))


def test_an_endless_answer_is_cut_at_the_ceiling():
    endless = Chunks([b" " * 16_384] * 1_000)
    check_answer(httpx.Response(200, stream=endless))
    assert endless.sent == 5


def test_a_compressed_answer_is_refused_before_it_is_expanded():
    import gzip

    body = gzip.compress(json.dumps({"keys": [jwk(KEY)]}).encode())
    stream = Chunks([body])
    check_answer(httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=stream))
    assert stream.sent == 0


def test_the_time_ceiling(monkeypatch):
    monkeypatch.setattr(bearer, "JWKS_TIMEOUT_SECONDS", 0.3)
    good = json.dumps({"keys": [jwk(KEY)]}).encode()
    slow = Chunks([good, *[b" "] * 100], pause=0.05)
    started = time.monotonic()
    check_answer(httpx.Response(200, stream=slow))
    assert time.monotonic() - started < 2
    time.sleep(0.3)
    sent = slow.sent
    time.sleep(0.2)
    assert slow.sent == sent, "the download went on after its deadline"


@pytest.mark.parametrize(
    "body", [b"", b"<html>", b"[]", b"{}", b'{"keys": {}}', b'{"keys": ' + b"[" * 5_000]
)
def test_an_answer_that_is_not_a_key_set(body):
    check_answer(httpx.Response(200, content=body))


def test_the_keys_of_a_set_that_are_not_used():
    point = jwk(KEY)
    off_curve = b64(
        (int.from_bytes(base64.urlsafe_b64decode(point["x"] + "="), "big") ^ 1).to_bytes(32, "big")
    )
    unusable = [
        [],
        ["key-1", None, 1, []],
        [jwk(KEY, use="enc")],
        [jwk(KEY, alg="ES384")],
        [jwk(KEY, kty="RSA")],
        [jwk(KEY, crv="secp256k1")],
        [jwk(KEY, x=off_curve)],
        [jwk(KEY, x=None)],
        [jwk(KEY, y="$" + point["y"])],
        # Two keys under one id: which one signed is not a guess to make.
        [jwk(KEY), jwk(new_key())],
        [jwk(new_key()), jwk(KEY)],
    ]
    for entries in unusable:
        server = KeyServer(*entries)
        assert outcome(verifier(server), "Bearer " + token()) == "key_unknown", entries
    bare = {name: value for name, value in point.items() if name not in ("use", "alg")}
    for entries in ([bare], ["noise", bare], [bare, jwk(new_key(), "key-2")]):
        assert outcome(verifier(KeyServer(*entries)), "Bearer " + token()) == "ok"


def test_the_live_key_set_of_the_issuer_parses():
    """``https://emporium.ultravioletadao.xyz/.well-known/jwks.json`` as read on 2026-12-25:
    public keys only. The issuer names a key after the sha256 of its SPKI."""
    entry = {
        "alg": "ES256",
        "crv": "P-256",
        "kid": "LZKEgp2Q0J8BBms9",
        "kty": "EC",
        "use": "sig",
        "x": "yS73A7eTwwdqKYMGwQugvoRnHDxazFq0rPoLcyCpBdE",
        "y": "jsA4godraqP5S_8O5tPiNi4oBQ5MnkgogM6RJGyWA7w",
    }
    key = bearer._public_key({"keys": [entry]}, entry["kid"])
    spki = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert b64(hashlib.sha256(spki).digest())[:16] == entry["kid"]
    assert bearer.BearerIssuer("https://emporium.ultravioletadao.xyz").jwks_uri == (
        "https://emporium.ultravioletadao.xyz/.well-known/jwks.json"
    )


# --- threads and event loops -------------------------------------------------


def held(server):
    """Make ``server`` wait until the returned event is set."""
    release = threading.Event()

    def wait(request):
        release.wait(10)
        return httpx.Response(200, json={"keys": server.entries})

    server.answer = wait
    return release


def test_concurrent_threads_share_one_download():
    server = KeyServer(jwk(KEY))
    release = held(server)
    checker, good, results = verifier(server), "Bearer " + token(), []
    threads = [
        threading.Thread(target=lambda: results.append(outcome(checker, good))) for _ in range(20)
    ]
    for thread in threads:
        thread.start()
    time.sleep(0.2)
    release.set()
    for thread in threads:
        thread.join(10)
    assert results == ["ok"] * 20
    assert len(server.requests) == 1


def test_async_requests_share_one_download_and_do_not_block_the_loop():
    server = KeyServer(jwk(KEY))
    release = held(server)
    checker, good = verifier(server), "Bearer " + token()

    async def run():
        tasks = [asyncio.ensure_future(checker.verify_async(good)) for _ in range(20)]
        await asyncio.sleep(0.05)
        # The loop still runs, and one caller that leaves does not take the rest with it.
        tasks[0].cancel()
        await asyncio.sleep(0.05)
        release.set()
        return await asyncio.gather(*tasks, return_exceptions=True)

    first, *rest = asyncio.run(run())
    assert isinstance(first, asyncio.CancelledError)
    assert [principal.token_id for principal in rest] == ["token-1"] * 19
    assert len(server.requests) == 1


def test_verify_async_decides_as_verify():
    checker = verifier()

    async def code(authorization, **options):
        try:
            await checker.verify_async(authorization, **options)
        except bearer.BearerError as error:
            return error.code, error.scopes
        return "ok"

    good = "Bearer " + token()
    assert asyncio.run(code(good)) == "ok"
    assert asyncio.run(code(None)) == ("credential_missing", ("example:read",))
    assert asyncio.run(code(good, scopes="example:admin")) == (
        "scope_insufficient",
        ("example:read", "example:admin"),
    )
    server = KeyServer()
    server.answer = unreachable
    checker = verifier(server)
    assert asyncio.run(code(good)) == ("jwks_unavailable", ("example:read",))


def test_a_download_that_never_ends_does_not_hold_the_callers(monkeypatch):
    monkeypatch.setattr(bearer, "JWKS_TIMEOUT_SECONDS", 0.2)
    server, clock = KeyServer(jwk(KEY)), Clock()
    release = held(server)
    checker, good = verifier(server, clock), "Bearer " + token()
    started = time.monotonic()
    assert outcome(checker, good) == "jwks_unavailable"

    async def asked_async():
        with pytest.raises(bearer.BearerError) as refused:
            await verifier(server).verify_async(good)
        return refused.value.code

    assert asyncio.run(asked_async()) == "jwks_unavailable"
    # The lost download counts as a failure: a backoff, then a new one.
    asked = len(server.requests)
    assert outcome(checker, good) == "jwks_unavailable"
    assert time.monotonic() - started < 2
    assert len(server.requests) == asked
    server.answer = None
    clock.now += bearer.JWKS_BACKOFF_SECONDS
    assert outcome(checker, good) == "ok"
    assert len(server.requests) == asked + 1
    # When the lost one ends at last, it does not count against the one that replaced it.
    release.set()
    time.sleep(0.2)
    assert outcome(checker, good) == "ok"
    assert outcome(checker, "Bearer " + token(header={"kid": "forged"})) == "key_unknown"


def test_no_thread_to_download_with_is_503(monkeypatch):
    checker = verifier()

    def cannot_start(self):
        raise RuntimeError("can't start new thread")

    with monkeypatch.context() as patch:
        patch.setattr(threading.Thread, "start", cannot_start)
        assert outcome(checker, "Bearer " + token()) == "jwks_unavailable"


# --- the answer --------------------------------------------------------------


@pytest.mark.parametrize("case", CASES["challenges"], ids=lambda case: case["code"])
def test_the_headers_of_a_refusal(case):
    error = bearer.BearerError(case["code"])
    error.scopes = ("example:read",)
    assert error.status == case["status"]
    assert verifier().response_headers(error) == case["headers"]
    assert error.body() == {"error": error.code, "message": error.message}


def test_the_challenge_names_what_the_call_required():
    checker = verifier()
    with pytest.raises(bearer.BearerError) as refused:
        checker.verify("Bearer " + token(), scopes=["example:admin", "example:read"])
    assert refused.value.code == "scope_insufficient"
    challenge = checker.response_headers(refused.value)["WWW-Authenticate"]
    assert challenge.endswith('scope="example:read example:admin"')
    assert outcome(checker, "Bearer " + token(), scopes="example:write") == "ok"


def test_a_challenge_without_scopes_names_none():
    checker = verifier(required_scopes=())
    assert outcome(checker, "Bearer " + token(claims={"scope": ""})) == "ok"
    with pytest.raises(bearer.BearerError) as refused:
        checker.verify(None)
    assert "scope=" not in checker.response_headers(refused.value)["WWW-Authenticate"]


def test_every_text_fits_a_quoted_string():
    for _, text in bearer.BEARER_ERRORS.values():
        assert re.fullmatch(r"[\x20-\x7e]+", text) and '"' not in text and "\\" not in text


def test_nothing_of_the_token_is_shown(caplog):
    caplog.set_level(logging.DEBUG)
    server = KeyServer(jwk(KEY))
    marks = {"client_id": "mark-client", "jti": "mark-jti", "sid": "mark-sid", "aud": "mark-aud"}
    wrong = token(claims=marks)
    shown = []
    for checker in (verifier(server), verifier(KeyServer())):
        with pytest.raises(bearer.BearerError) as refused:
            checker.verify("Bearer " + wrong)
        error = refused.value
        shown += [str(error), repr(error), str(error.body()), str(checker.response_headers(error))]
    shown.append(repr(verifier().verify("Bearer " + token())))
    text = " ".join(shown) + caplog.text
    assert "mark-" not in text
    for one in (wrong, token()):
        assert not any(part in text for part in one.split("."))


def test_a_failed_download_is_logged_without_the_answer(caplog):
    server = KeyServer()
    server.answer = lambda request: httpx.Response(502, text="internal detail")
    assert outcome(verifier(server), "Bearer " + token()) == "jwks_unavailable"
    (record,) = [entry for entry in caplog.records if entry.name.endswith("bearer")]
    assert record.getMessage() == f"JWKS not read from {JWKS_URL}: HTTP 502"


# --- a session is not a payment ----------------------------------------------


def test_payment_scopes_are_recognized():
    table = CASES["payment_scopes"]
    assert [scope for scope in table["refused"] if not bearer.is_payment_scope(scope)] == []
    assert [scope for scope in table["allowed"] if bearer.is_payment_scope(scope)] == []


def test_a_payment_scope_cannot_be_required():
    checker = verifier()
    for scope in CASES["payment_scopes"]["refused"]:
        with pytest.raises(ValueError):
            verifier(required_scopes=[scope])
        with pytest.raises(ValueError):
            checker.verify("Bearer " + token(), scopes=scope)


def test_a_payment_scope_never_reaches_the_principal():
    # The last one is no scope at all, and would name one to a caller that splits on any space.
    scope = " ".join(["example:read", *CASES["payment_scopes"]["refused"], "x\tagent:approve"])
    principal = verifier().verify("Bearer " + token(claims={"scope": scope}))
    assert principal.scopes == {"example:read"}


# --- the configuration -------------------------------------------------------

BAD_URLS = [
    "",
    None,
    "http://api.example.com",
    "HTTPS://api.example.com",
    "https://",
    "https://API.example.com",
    "https://user:pass@api.example.com",
    "https://api.example.com?x=1",
    "https://api.example.com#x",
    'https://api.example.com/"',
    "https://api.example.com/a b",
    "https://api.example.com\\@other.example.com",
    "https://api.example.com\n",
    "https://api.example.com:port",
]


@pytest.mark.parametrize("url", BAD_URLS)
def test_a_url_that_cannot_be_configured(url):
    for build in (
        lambda: verifier(resource=url),
        lambda: verifier(issuers=[url]),
        lambda: bearer.BearerIssuer(url),
        lambda: bearer.protected_resource_metadata_url(url),
        lambda: bearer.protected_resource_metadata(url, authorization_servers=ISSUER),
        lambda: bearer.protected_resource_metadata(RESOURCE, authorization_servers=[url]),
    ):
        with pytest.raises(ValueError):
            build()


def test_the_key_set_has_to_be_on_the_issuer():
    own = bearer.BearerIssuer(ISSUER, ISSUER + "/oauth/keys")
    assert own.jwks_uri == ISSUER + "/oauth/keys"
    assert bearer.BearerIssuer(ISSUER + "/").jwks_uri == JWKS_URL
    for uri in (
        OTHER + "/keys",
        "http://issuer.example.com/keys",
        ISSUER + ":8443/keys",
        ISSUER + ".evil.example/keys",
    ):
        with pytest.raises(ValueError):
            bearer.BearerIssuer(ISSUER, uri)


def test_the_rest_of_the_configuration():
    for options in (
        {"issuers": []},
        {"issuers": [ISSUER, ISSUER]},
        {"clock_skew": -1},
        {"clock_skew": 61},
        {"clock_skew": True},
        {"clock_skew": 1.5},
        {"required_scopes": ["a b"]},
        {"required_scopes": [""]},
        {"required_scopes": ['a"b']},
        {"required_scopes": [None]},
    ):
        with pytest.raises(ValueError):
            verifier(**options)
    for lifetime in (0, 3601, True, "900"):
        with pytest.raises(ValueError):
            bearer.BearerIssuer(ISSUER, max_token_lifetime=lifetime)
    assert verifier(required_scopes="b a b").required_scopes == ("b", "a")


# --- the metadata document ---------------------------------------------------


@pytest.mark.parametrize("resource, url", CASES["metadata_urls"])
def test_where_the_metadata_is_served(resource, url):
    assert bearer.protected_resource_metadata_url(resource) == url
    assert verifier(resource=resource).resource_metadata_url == url


def test_the_metadata_document():
    assert bearer.protected_resource_metadata(
        RESOURCE,
        authorization_servers=ISSUER,
        scopes_supported="example:read example:write",
        resource_name="Example",
    ) == {
        "resource": RESOURCE,
        "authorization_servers": [ISSUER],
        "scopes_supported": ["example:read", "example:write"],
        "bearer_methods_supported": ["header"],
        "resource_name": "Example",
    }
    # RFC 9728 section 3.2: a parameter with no values is omitted.
    assert bearer.protected_resource_metadata(RESOURCE, authorization_servers=[ISSUER, OTHER]) == {
        "resource": RESOURCE,
        "authorization_servers": [ISSUER, OTHER],
        "bearer_methods_supported": ["header"],
    }
    with pytest.raises(ValueError):
        bearer.protected_resource_metadata(RESOURCE, authorization_servers=[])


# --- the package -------------------------------------------------------------


def test_the_names_at_the_top_of_the_package():
    for name in (
        "BearerError",
        "BearerIssuer",
        "BearerPrincipal",
        "BearerVerifier",
        "protected_resource_metadata",
        "protected_resource_metadata_url",
    ):
        assert getattr(uvd_x402_sdk, name) is getattr(shipped, name)
        assert name in uvd_x402_sdk.__all__
    assert all(hasattr(shipped, name) for name in shipped.__all__)


def test_without_cryptography_it_fails_when_built(monkeypatch):
    monkeypatch.setitem(sys.modules, "cryptography", None)
    with pytest.raises(ImportError, match=r"uvd-x402-sdk\[bearer\]"):
        verifier()


def test_the_extra_brings_cryptography():
    tomllib = pytest.importorskip("tomllib")
    manifest = Path(__file__).resolve().parents[1] / "pyproject.toml"
    extras = tomllib.loads(manifest.read_text(encoding="utf-8"))["project"]["optional-dependencies"]
    assert any(requirement.startswith("cryptography") for requirement in extras["bearer"])
    assert "bearer" in extras["all"][0]


# --- the FastAPI example -----------------------------------------------------


@pytest.fixture
def example():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    path = Path(__file__).resolve().parents[1] / "examples" / "fastapi_bearer_example.py"
    spec = importlib.util.spec_from_file_location("fastapi_bearer_example", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    server = KeyServer(jwk(KEY))
    module.verifier = shipped.BearerVerifier(
        issuers=ISSUER,
        resource=module.RESOURCE,
        required_scopes="example:read",
        clock=Clock(),
        transport=server,
    )
    client = TestClient(module.app)
    client.server, client.resource = server, module.RESOURCE
    return client


def test_the_example_signs_in(example):
    good = {"Authorization": "Bearer " + token(claims={"aud": example.resource})}
    answer = example.get("/me", headers=good)
    assert answer.status_code == 200
    assert answer.json() == {"wallet": CASES["claims"]["wallet"]}
    assert example.post("/notes", headers=good).status_code == 200


def test_the_example_sends_a_client_to_the_issuer(example):
    answer = example.get("/me")
    assert answer.status_code == 401
    url = re.search(r'resource_metadata="([^"]+)"', answer.headers["www-authenticate"]).group(1)
    assert url == shipped.protected_resource_metadata_url(example.resource)
    document = example.get(httpx.URL(url).path).json()
    assert document["resource"] == example.resource
    assert document["authorization_servers"] == ["https://emporium.ultravioletadao.xyz"]


def test_the_example_refuses(example):
    def get(path, method="GET", **claims):
        one = token(claims={"aud": example.resource, **claims})
        return example.request(method, path, headers={"Authorization": "Bearer " + one})

    assert get("/me", aud="https://other.example.com").status_code == 401
    readonly = get("/notes", "POST", scope="example:read")
    assert readonly.status_code == 403
    assert 'scope="example:read example:write"' in readonly.headers["www-authenticate"]
    good = "Bearer " + token(claims={"aud": example.resource})
    twice = example.get("/me", headers=[("Authorization", good), ("Authorization", good)])
    assert twice.status_code == 401


def test_the_example_answers_503_when_the_issuer_is_down(example):
    example.server.answer = unreachable
    good = {"Authorization": "Bearer " + token(claims={"aud": example.resource})}
    answer = example.get("/me", headers=good)
    assert answer.status_code == 503
    assert answer.headers["retry-after"] == "5"
    assert "www-authenticate" not in answer.headers


# --- every guard, removed ----------------------------------------------------


def mutant(old: str, new: str) -> ModuleType:
    """``uvd_x402_sdk.bearer`` with ``old`` -> ``new``, which must appear exactly once."""
    source = Path(shipped.__file__).read_text(encoding="utf-8")
    assert source.count(old) == 1, f"mutation site not found exactly once: {old!r}"
    spec = importlib.util.spec_from_loader("uvd_x402_sdk._mutant_bearer", loader=None)
    module = importlib.util.module_from_spec(spec)
    module.__package__ = "uvd_x402_sdk"
    module.__file__ = shipped.__file__
    sys.modules[spec.name] = module
    exec(compile(source.replace(old, new), shipped.__file__, "exec"), module.__dict__)
    return module


def case(name):
    return test_each_shared_case, {"name": name}


#: id, the guard, what replaces it, the test that has to fail and its arguments.
MUTANTS = [
    ("M01-alg", 'if header.get("alg") not in BEARER_ALGORITHMS:', "if False:", *case("alg HS256")),
    (
        "M02-alg-list",
        'BEARER_ALGORITHMS = ("ES256",)',
        'BEARER_ALGORITHMS = ("ES256", "HS256", "none")',
        test_algorithm_confusion_is_refused_before_any_key_is_read,
        {},
    ),
    ("M03-kid", "if not isinstance(kid, str) or not kid:", "if False:", *case("no kid")),
    (
        "M04-kid-empty",
        "if not isinstance(kid, str) or not kid:",
        "if not isinstance(kid, str):",
        *case("an empty kid"),
    ),
    (
        "M05-signature-length",
        "if len(signature) != 64:",
        "if False:",
        test_the_shape_of_a_signature,
        {},
    ),
    (
        "M06-typ",
        'if header.get("typ") not in ACCESS_TOKEN_TYPES:',
        "if False:",
        *case("the wallet proof the issuer signs with the same key"),
    ),
    ("M07-crit", 'if "crit" in header or "b64" in header:', 'if "b64" in header:', *case("crit")),
    ("M08-b64", 'if "crit" in header or "b64" in header:', 'if "crit" in header:', *case("b64")),
    ("M09-act", 'if "act" in claims:', 'if claims.get("act"):', *case("delegated, null")),
    (
        "M10-issuer",
        "self._issuers.get(issuer) if isinstance(issuer, str) else None",
        "next(iter(self._issuers.values()))",
        *case("another issuer"),
    ),
    (
        "M11-issuer-type",
        "self._issuers.get(issuer) if isinstance(issuer, str) else None",
        "self._issuers.get(issuer)",
        *case("the issuer in a list"),
    ),
    (
        "M12-signature",
        "if not _signature_holds(key, token.signature, token.signed):",
        "if False:",
        test_a_signature_by_another_key_is_refused,
        {},
    ),
    (
        "M13-audience",
        'if claims.get("aud") != self.resource:',
        "if False:",
        *case("the audience of another server"),
    ),
    (
        "M14-audience-list",
        'if claims.get("aud") != self.resource:',
        'if self.resource not in (claims.get("aud") or ()):',
        *case("the audience as a list"),
    ),
    (
        "M15-audience-slash",
        'if claims.get("aud") != self.resource:',
        'if str(claims.get("aud")).rstrip("/") != self.resource:',
        *case("the audience with a slash"),
    ),
    ("M16-exp", "if now >= expires_at + skew:", "if False:", *case("expired at the margin")),
    (
        "M17-exp-margin",
        "if now >= expires_at + skew:",
        "if now >= expires_at:",
        *case("expired within the margin"),
    ),
    (
        "M18-exp-edge",
        "if now >= expires_at + skew:",
        "if now > expires_at + skew:",
        *case("expired at the margin"),
    ),
    ("M19-iat", "if issued_at > now + skew:", "if False:", *case("issued ahead of the margin")),
    (
        "M20-iat-margin",
        "if issued_at > now + skew:",
        "if issued_at > now:",
        *case("issued ahead, within the margin"),
    ),
    (
        "M21-nbf",
        '"nbf" in claims and _whole_claim(claims, "nbf") > now + skew',
        "False",
        *case("nbf ahead of the margin"),
    ),
    (
        "M22-nbf-margin",
        '_whole_claim(claims, "nbf") > now + skew',
        '_whole_claim(claims, "nbf") > now',
        *case("nbf within the margin"),
    ),
    (
        "M23-lifetime",
        "if not 0 < expires_at - issued_at <= token.issuer.max_token_lifetime:",
        "if not 0 < expires_at - issued_at:",
        *case("one second longer than the policy"),
    ),
    (
        "M24-lifetime-floor",
        "if not 0 < expires_at - issued_at <= ",
        "if not expires_at - issued_at <= ",
        *case("no lifetime"),
    ),
    (
        "M25-whole",
        "    if isinstance(value, bool) or not isinstance(value, int):\n        raise BearerError",
        "    if not isinstance(value, (int, float)):\n        raise BearerError",
        *case("exp with a fraction"),
    ),
    (
        "M26-whole-bool",
        "    if isinstance(value, bool) or not isinstance(value, int):\n        raise BearerError",
        "    if not isinstance(value, int):\n        raise BearerError",
        *case("exp true"),
    ),
    (
        "M27-subject",
        "_SUBJECT.fullmatch(subject)",
        "_SUBJECT.match(subject)",
        *case("a subject with a line feed"),
    ),
    ("M28-chain", 'r"eip155:8453:(', r'r"eip155:\d+:(', *case("a wallet of another chain")),
    (
        "M29-wallet",
        'if account is None or claims.get("wallet") != account.group(1).lower():',
        "if account is None:",
        *case("a wallet that is not the subject"),
    ),
    (
        "M30-client",
        "if not isinstance(client_id, str) or not _PRINTABLE.fullmatch(client_id):",
        "if not isinstance(client_id, str):",
        *case("a client with a space"),
    ),
    (
        "M31-client-end",
        "_PRINTABLE.fullmatch(client_id)",
        're.match(_PRINTABLE.pattern + "$", client_id)',
        *case("a client with a line feed"),
    ),
    (
        "M32-client-length",
        r"{1,512}",
        "+",
        test_the_length_of_a_client_id,
        {"length": 513, "expected": "client_invalid"},
    ),
    (
        "M33-scope-type",
        "if not isinstance(scope, str):",
        "if scope is None:",
        *case("scope as a list"),
    ),
    ("M34-jti", '_text_claim(claims, "jti")', 'str(claims.get("jti"))', *case("no jti")),
    ("M35-sid", '_text_claim(claims, "sid")', 'str(claims.get("sid"))', *case("no sid")),
    (
        "M36-text-empty",
        "if not isinstance(value, str) or not _PRINTABLE.fullmatch(value):",
        "if not isinstance(value, str):",
        *case("an empty jti"),
    ),
    (
        "M37-scopes",
        "if not principal.scopes.issuperset(required):",
        "if False:",
        *case("another scope"),
    ),
    (
        "M38-payment-scope-kept",
        "if _SCOPE.fullmatch(name) and not is_payment_scope(name)",
        "if _SCOPE.fullmatch(name)",
        test_a_payment_scope_never_reaches_the_principal,
        {},
    ),
    (
        "M85-scope-grammar-of-a-token",
        "if _SCOPE.fullmatch(name) and not is_payment_scope(name)",
        "if name and not is_payment_scope(name)",
        test_a_payment_scope_never_reaches_the_principal,
        {},
    ),
    (
        "M39-payment-scope-required",
        "if any(is_payment_scope(name) for name in names):",
        "if False:",
        test_a_payment_scope_cannot_be_required,
        {},
    ),
    (
        "M40-payment-scope-case",
        "    name = scope.lower()\n",
        "    name = scope\n",
        test_payment_scopes_are_recognized,
        {},
    ),
    (
        "M41-token-length",
        "len(token) > MAX_TOKEN_LENGTH or ",
        "",
        test_a_token_over_the_ceiling_is_refused_unread,
        {},
    ),
    (
        "M42-segments",
        " or len(parts) != 3",
        " or len(parts) < 3",
        test_the_authorization_header,
        {},
    ),
    ("M43-two-headers", "if len(values) > 1:", "if False:", test_the_authorization_header, {}),
    (
        "M44-scheme",
        'if scheme.lower() != "bearer":',
        "if False:",
        test_the_authorization_header,
        {},
    ),
    (
        "M45-scheme-case",
        'if scheme.lower() != "bearer":',
        'if scheme != "Bearer":',
        test_the_authorization_header,
        {},
    ),
    (
        "M46-alphabet",
        "if not isinstance(value, str) or not _SEGMENT.fullmatch(value):",
        "if not isinstance(value, str):",
        test_the_shape_of_a_signature,
        {},
    ),
    (
        "M47-json-object",
        "return value if isinstance(value, dict) else None",
        "return value",
        test_a_segment_that_is_not_a_json_object,
        {"part": b"[]"},
    ),
    (
        "M48-json-error",
        "value = None if raw is None else loads_bounded(raw)\n    except ValueError:",
        "value = None if raw is None else loads_bounded(raw)\n    except KeyError:",
        test_a_segment_that_is_not_a_json_object,
        {"part": b"{"},
    ),
    (
        "M49-ttl",
        "fresh = self._within(self._read_at, JWKS_TTL_SECONDS)",
        "fresh = self._read_at != _NEVER",
        test_a_removed_key_stops_verifying_when_the_set_expires,
        {},
    ),
    (
        "M50-clock-back",
        "return 0 <= self._clock() - since < seconds",
        "return self._clock() - since < seconds",
        test_a_clock_set_back_does_not_keep_an_old_set,
        {},
    ),
    (
        "M51-shared-download",
        "if self._download is not None and self._download.remaining() > 0:",
        "if False:",
        test_concurrent_threads_share_one_download,
        {},
    ),
    (
        "M52-lost-download",
        "if self._download is not None and self._download.remaining() > 0:",
        "if self._download is not None:",
        test_a_download_that_never_ends_does_not_hold_the_callers,
        {},
    ),
    (
        "M53-backoff",
        "if self._within(self._failed_at, JWKS_BACKOFF_SECONDS):",
        "if False:",
        test_an_issuer_that_is_down_is_503_and_asked_once_per_backoff,
        {},
    ),
    (
        "M54-brake",
        "if self._within(self._reread_at, JWKS_REREAD_SECONDS):",
        "if False:",
        test_forged_key_ids_share_one_early_read_per_window,
        {},
    ),
    (
        "M55-no-early-read",
        "if self._within(self._reread_at, JWKS_REREAD_SECONDS):",
        "if True:",
        test_a_rotated_key_is_found_with_one_early_read,
        {},
    ),
    (
        "M56-failed-early-read",
        "if self._failed_at != _NEVER:",
        "if False:",
        test_a_failed_early_read_is_503_and_leaves_the_known_keys_working,
        {},
    ),
    (
        "M57-lost-download-ends",
        "if self._download is download:",
        "if True:",
        test_a_download_that_never_ends_does_not_hold_the_callers,
        {},
    ),
    (
        "M58-cancelled-caller",
        "        self.document.set_running_or_notify_cancel()\n",
        "",
        test_async_requests_share_one_download_and_do_not_block_the_loop,
        {},
    ),
    (
        "M59-no-thread",
        "except RuntimeError:",
        "except KeyError:",
        test_no_thread_to_download_with_is_503,
        {},
    ),
    (
        "M60-redirect",
        "follow_redirects=False",
        "follow_redirects=True",
        test_a_redirect_is_not_followed,
        {},
    ),
    (
        "M61-status",
        "if response.status_code != 200:",
        "if response.status_code >= 400:",
        test_only_a_200_is_a_key_set,
        {},
    ),
    (
        "M62-size",
        "if len(body) > JWKS_MAX_BYTES:",
        "if False:",
        test_an_endless_answer_is_cut_at_the_ceiling,
        {},
    ),
    (
        "M63-time",
        "if time.monotonic() > deadline:",
        "if False:",
        test_the_time_ceiling,
        {"monkeypatch": None},
    ),
    (
        "M64-compressed",
        'if response.headers.get("content-encoding", "identity") != "identity":',
        "if False:",
        test_a_compressed_answer_is_refused_before_it_is_expanded,
        {},
    ),
    (
        "M65-key-set",
        "if not isinstance(keys, list):",
        "if keys is None:",
        test_an_answer_that_is_not_a_key_set,
        {"body": b'{"keys": {}}'},
    ),
    (
        "M66-key-entries",
        "[key for key in keys if isinstance(key, dict)]",
        "keys",
        test_the_keys_of_a_set_that_are_not_used,
        {},
    ),
    (
        "M67-key-use",
        'jwk.get("use", "sig") != "sig"',
        "False",
        test_the_keys_of_a_set_that_are_not_used,
        {},
    ),
    (
        "M68-key-alg",
        ' or jwk.get("alg", "ES256") != "ES256"',
        "",
        test_the_keys_of_a_set_that_are_not_used,
        {},
    ),
    (
        "M69-key-curve",
        "except ValueError:  # not a point of the curve",
        "except KeyError:",
        test_the_keys_of_a_set_that_are_not_used,
        {},
    ),
    (
        "M70-key-origin",
        '    if _https_url(self.jwks_uri, "jwks_uri")[0] != origin:',
        "    if False:",
        test_the_key_set_has_to_be_on_the_issuer,
        {},
    ),
    (
        "M71-https",
        'r"(https://',
        'r"(https?://',
        test_a_url_that_cannot_be_configured,
        {"url": "http://api.example.com"},
    ),
    (
        "M72-url-end",
        "_HTTPS_URL.fullmatch(value)",
        "_HTTPS_URL.match(value)",
        test_a_url_that_cannot_be_configured,
        {"url": "https://api.example.com?x=1"},
    ),
    (
        "M73-one-issuer",
        "if not entries or len(self._issuers) != len(entries):",
        "if len(self._issuers) != len(entries):",
        test_the_rest_of_the_configuration,
        {},
    ),
    (
        "M74-issuer-twice",
        "if not entries or len(self._issuers) != len(entries):",
        "if not entries:",
        test_the_rest_of_the_configuration,
        {},
    ),
    (
        "M75-skew-range",
        '_check_whole(clock_skew, "clock_skew", 0, MAX_CLOCK_SKEW_SECONDS)',
        "pass",
        test_the_rest_of_the_configuration,
        {},
    ),
    (
        "M76-lifetime-range",
        '_check_whole(self.max_token_lifetime, "max_token_lifetime", 1, 3600)',
        "pass",
        test_the_rest_of_the_configuration,
        {},
    ),
    (
        "M77-scope-grammar",
        "if not isinstance(name, str) or not _SCOPE.fullmatch(name):",
        "if False:",
        test_the_rest_of_the_configuration,
        {},
    ),
    (
        "M78-503-challenge",
        "        if error.status == 503:\n            return",
        "        if False:\n            return",
        test_the_headers_of_a_refusal,
        {"case": CASES["challenges"][3]},
    ),
    (
        "M79-missing-credential",
        'if error.code != "credential_missing":',
        "if True:",
        test_the_headers_of_a_refusal,
        {"case": CASES["challenges"][0]},
    ),
    (
        "M80-metadata-servers",
        "    if not servers:\n",
        "    if False:\n",
        test_the_metadata_document,
        {},
    ),
    (
        "M81-metadata-resource",
        '    _https_url(resource, "resource")\n    servers',
        "    servers",
        test_a_url_that_cannot_be_configured,
        {"url": "http://api.example.com"},
    ),
    (
        "M82-metadata-empty",
        "    if scopes:  # RFC 9728 section 3.2: a parameter with no values is omitted",
        "    if True:",
        test_the_metadata_document,
        {},
    ),
    (
        "M83-metadata-path",
        "{'' if path == '/' else path}",
        "{path}",
        test_where_the_metadata_is_served,
        {"resource": CASES["metadata_urls"][1][0], "url": CASES["metadata_urls"][1][1]},
    ),
    (
        "M84-key-unknown",
        '        if key is None:\n            raise BearerError("key_unknown")\n',
        "",
        *case("a kid the issuer does not publish"),
    ),
    (
        "M85-async-issuer-keys",
        "await self._keys[token.issuer.issuer].key_async(token.kid)",
        "await next(iter(self._keys.values())).key_async(token.kid)",
        test_one_issuer_cannot_sign_for_another,
        {},
    ),
    (
        "M86-accept-encoding",
        '"Accept": "application/json", "Accept-Encoding": "identity"}',
        '"Accept": "application/json"}',
        test_the_key_set_is_read_once_while_it_is_fresh,
        {},
    ),
    (
        "M87-lost-download-backoff",
        "                self._download = None\n"
        "                self._failed_at = self._clock()\n"
        "            if self._within(",
        "                self._download = None\n            if self._within(",
        test_a_download_that_never_ends_does_not_hold_the_callers,
        {},
    ),
]


def run_with(module, monkeypatch, test, arguments):
    monkeypatch.setattr(sys.modules[__name__], "bearer", module)
    if "monkeypatch" in inspect.signature(test).parameters:
        arguments = {**arguments, "monkeypatch": monkeypatch}
    test(**arguments)


@pytest.mark.parametrize(
    "name, old, new, test, arguments", MUTANTS, ids=[row[0] for row in MUTANTS]
)
def test_removing_a_guard_turns_its_test_red(monkeypatch, name, old, new, test, arguments):
    # The same source, loaded the same way and unchanged, passes: what fails below is the mutation.
    run_with(mutant(old, old), monkeypatch, test, arguments)
    with pytest.raises((Exception, pytest.fail.Exception)):
        run_with(mutant(old, new), monkeypatch, test, arguments)


def test_the_mutants_have_unique_names():
    names = [row[0] for row in MUTANTS]
    assert len(names) == len(set(names))
