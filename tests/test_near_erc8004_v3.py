"""Arras v3's ERC-8004 verifier: payment-proof-v3.arras-escrow.near rates the payments of
v3.arras-escrow.near (arras 4ff92db8, docs/MAINNET.md 10.1, and 10.8 step 2).

It is the wasm of payment-proof.arras-escrow.near (arras 40eba87e) with
new({"escrow": "v3.arras-escrow.near"}): one verifier per escrow, so v2's verifier answers
E12 for a v3 payment and the rating is lost without an error. v1's and v2's rows do not move.
Neither account was on chain when this was written: the row lands in a release merged only
after both are deployed and keyless (the rule of every row of the table).

No identity checks against the package re-exports here: the mutation runner swaps this module's
object (test_near_erc8004_api.py pins them). No network, no credentials.
"""

import base64
import hashlib
import json

import pytest

from tests.test_near_erc8004 import (
    FIXTURE,
    MEASURED_V2_CONFIG,
    PAYMENT_PROOF,
    V1_VERIFIER,
    VERIFY,
    NoKey,
    SeedSigner,
    Signer,
    config,
    never_rpc,
    new_feedback_log,
    panicked,
    rpc_by_account,
    verifier_config,
    verify_outcome,
)
from uvd_x402_sdk import near_erc8004 as erc
from uvd_x402_sdk import near_escrow as es

NETWORK = "near:mainnet"
V1_ESCROW, V2_ESCROW = "v1.arras-escrow.near", "v2.arras-escrow.near"
V3_ESCROW = "v3.arras-escrow.near"
PAYMENT_PROOF_V3 = "payment-proof-v3.arras-escrow.near"
# The testnet rehearsal's verifier (arras docs/MAINNET.md 10.6): not registered anywhere.
V3_TESTNET_VERIFIER = "payment-proof-v3.arras-escrow-1102.testnet"
# The get_config v3's verifier answers, as arras docs/MAINNET.md 10.5 (4ff92db8) writes it: the
# same values as payment-proof.arras-escrow.near's (MEASURED_V2_CONFIG), escrow v3. Read on
# testnet with the testnet escrow (10.6); on mainnet it is not deployed yet.
V3_CONFIG = {
    "contract": "erc8004-arras-verifier",
    "escrow": V3_ESCROW,
    "min_gas_verify": "25000000000000",
    "gas_get_payment": "10000000000000",
    "gas_on_payment": "10000000000000",
}
PAIRS = [(V1_ESCROW, V1_VERIFIER), (V2_ESCROW, PAYMENT_PROOF), (V3_ESCROW, PAYMENT_PROOF_V3)]
# Every crossing that involves v3: its payment with another verifier, and the reverse.
CROSSED = [
    (V3_ESCROW, PAYMENT_PROOF),
    (V3_ESCROW, V1_VERIFIER),
    (V2_ESCROW, PAYMENT_PROOF_V3),
    (V1_ESCROW, PAYMENT_PROOF_V3),
]
CROSS = "verifier is not the ERC-8004 verifier of the payment's escrow"
PROOF = "9nySy6vTK95bgPUm5MkdsZtzC9XaGrSCV1EjNnRR6uyC"


def feedback(network=NETWORK, **options):
    return erc.build_erc8004_give_feedback_with_proof(
        network=network,
        signer_id="payer.near",
        config=config("reputation", network),
        agent_id="0",
        value="1",
        value_decimals=0,
        proof=PROOF,
        **options,
    )


def v3_config(**changes):
    return erc.parse_erc8004_config({**V3_CONFIG, **changes}, network=NETWORK, role="verifier")


# --- the row ------------------------------------------------------------------------------------


def test_v3_payments_are_rated_by_payment_proof_v3():
    assert erc.near_erc8004_verifier(NETWORK, V3_ESCROW) == PAYMENT_PROOF_V3
    assert dict(erc.NEAR_ERC8004_ESCROW_VERIFIERS[NETWORK]) == {
        V1_ESCROW: V1_VERIFIER,
        V2_ESCROW: PAYMENT_PROOF,
        V3_ESCROW: PAYMENT_PROOF_V3,
    }
    # One row per escrow the SDK signs for, in its order.
    assert tuple(erc.NEAR_ERC8004_ESCROW_VERIFIERS[NETWORK]) == es.NEAR_ESCROW_CONTRACTS[NETWORK]
    assert erc._verifiers(NETWORK) == {V1_VERIFIER, PAYMENT_PROOF, PAYMENT_PROOF_V3}
    with pytest.raises(TypeError):
        erc.NEAR_ERC8004_ESCROW_VERIFIERS[NETWORK][V3_ESCROW] = PAYMENT_PROOF


def test_v3_does_not_use_v2s_verifier_and_v1_v2_keep_theirs():
    assert erc.near_erc8004_verifier(NETWORK, V3_ESCROW) != PAYMENT_PROOF
    assert erc.near_erc8004_verifier(NETWORK, V2_ESCROW) == PAYMENT_PROOF
    assert erc.near_erc8004_verifier(NETWORK, V1_ESCROW) == V1_VERIFIER
    # The v1 constants, read by consumers of 0.113.0, are v1's pair as before.
    assert erc.NEAR_ERC8004_CONTRACTS[NETWORK]["verifier"] == V1_VERIFIER
    assert erc.NEAR_ERC8004_ESCROWS[NETWORK] == V1_ESCROW


def test_testnet_has_no_v3():
    assert dict(erc.NEAR_ERC8004_ESCROW_VERIFIERS["near:testnet"]) == {
        "arras-v1b-1101.testnet": "erc8004-verifier.arras-dev.testnet"
    }
    assert erc._verifiers("near:testnet") == {"erc8004-verifier.arras-dev.testnet"}
    for escrow in (V3_ESCROW, "v3.arras-escrow-1102.testnet"):
        with pytest.raises(ValueError, match="registered Arras contract"):
            erc.near_erc8004_verifier("near:testnet", escrow)
    with pytest.raises(ValueError):
        feedback("near:testnet", verifier=PAYMENT_PROOF_V3)
    client = erc.NearErc8004Client("near:testnet", rpc=never_rpc)
    with pytest.raises(ValueError, match="registered Arras contract"):
        client.get_config("verifier", escrow=V3_ESCROW)


# --- the config: read from v3's verifier, bound to v3 ---------------------------------------------


def test_v3s_config_is_read_from_payment_proof_v3():
    calls = []
    answers = {V1_VERIFIER: verifier_config(), PAYMENT_PROOF_V3: V3_CONFIG}
    client = erc.NearErc8004Client(NETWORK, rpc=rpc_by_account(answers, calls))
    by_account = client.get_config("verifier", verifier=PAYMENT_PROOF_V3)
    by_escrow = client.get_config("verifier", escrow=V3_ESCROW)
    assert calls == [PAYMENT_PROOF_V3, PAYMENT_PROOF_V3]
    assert dict(by_account.data) == dict(by_escrow.data) == V3_CONFIG
    captured = erc.parse_erc8004_config(
        V3_CONFIG, network=NETWORK, role="verifier", verifier=PAYMENT_PROOF_V3
    )
    for cfg in (by_account, by_escrow, captured, v3_config()):
        tx = erc.build_erc8004_verify_feedback_proof(config=cfg, escrow=V3_ESCROW, **VERIFY)
        assert tx["receiverId"] == PAYMENT_PROOF_V3
        assert tx["actions"][0]["params"]["gas"] == str(50 * erc.TGAS)
        assert tx["actions"][0]["params"]["deposit"] == "0"
        assert tx == erc.build_erc8004_verify_feedback_proof(config=cfg, **VERIFY)
    # The default is still v1's verifier.
    assert client.get_config("verifier").data["escrow"] == V1_ESCROW


@pytest.mark.parametrize("escrow,verifier", PAIRS)
def test_get_config_by_escrow_reads_its_own_verifier(escrow, verifier):
    calls = []
    answers = {
        V1_VERIFIER: verifier_config(),
        PAYMENT_PROOF: MEASURED_V2_CONFIG,
        PAYMENT_PROOF_V3: V3_CONFIG,
    }
    client = erc.NearErc8004Client(NETWORK, rpc=rpc_by_account(answers, calls))
    assert client.get_config("verifier", escrow=escrow).data["escrow"] == escrow
    assert client.get_config("verifier", verifier=verifier, escrow=escrow).data["escrow"] == escrow
    assert calls == [verifier, verifier]


def test_a_config_that_crosses_v2_and_v3_is_refused():
    # v2's verifier answering v3's config, and v3's answering v2's: another verifier's escrow.
    swapped = rpc_by_account({PAYMENT_PROOF: V3_CONFIG, PAYMENT_PROOF_V3: MEASURED_V2_CONFIG})
    for kwargs in (
        {"verifier": PAYMENT_PROOF},
        {"escrow": V2_ESCROW},
        {"verifier": PAYMENT_PROOF_V3},
        {"escrow": V3_ESCROW},
    ):
        with pytest.raises(ValueError, match="another verifier"):
            erc.NearErc8004Client(NETWORK, rpc=swapped).get_config("verifier", **kwargs)
    for snapshot, verifier in ((V3_CONFIG, PAYMENT_PROOF), (MEASURED_V2_CONFIG, PAYMENT_PROOF_V3)):
        with pytest.raises(ValueError, match="another verifier"):
            erc.parse_erc8004_config(snapshot, network=NETWORK, role="verifier", verifier=verifier)
    # A caller-held snapshot (no account given) is bound by its escrow alone.
    assert (
        erc.build_erc8004_verify_feedback_proof(config=v3_config(), **VERIFY)["receiverId"]
        == PAYMENT_PROOF_V3
    )


@pytest.mark.parametrize(
    "verifier",
    ["payment-proof-v3.evil.near", V3_TESTNET_VERIFIER, "PAYMENT-PROOF-V3.arras-escrow.near"],
)
def test_payment_proof_v3_is_trusted_by_its_account_not_its_config(verifier):
    impostor = rpc_by_account({verifier: V3_CONFIG})
    for network in ("near:mainnet", "near:testnet"):
        with pytest.raises(ValueError, match="unsupported verifier"):
            erc.NearErc8004Client(network, rpc=impostor).get_config("verifier", verifier=verifier)
    # An upper-case account is refused earlier, by the account grammar.
    with pytest.raises(ValueError, match="unsupported verifier|invalid verifier"):
        feedback(verifier=verifier)


# --- the proof paths: v3's payment goes to v3's verifier ------------------------------------------


def test_give_feedback_with_proof_on_v3():
    plain = feedback(verifier=PAYMENT_PROOF_V3)
    bound = feedback(verifier=PAYMENT_PROOF_V3, escrow=V3_ESCROW)
    # The escrow is checked, never sent.
    assert bound == plain
    assert bound["receiverId"] == erc.NEAR_ERC8004_CONTRACTS[NETWORK]["reputation"]
    assert bound["actions"][0]["params"]["args"]["verifier"] == PAYMENT_PROOF_V3
    cfg = config("reputation")
    assert erc.erc8004_args_json(
        bound, network=NETWORK, config=cfg, escrow=V3_ESCROW
    ) == erc.erc8004_args_json(bound, network=NETWORK, config=cfg)
    signed = erc.sign_erc8004_transaction(
        bound, Signer(), "1", "1" * 32, network=NETWORK, config=cfg, escrow=V3_ESCROW
    )
    assert isinstance(signed, str)


@pytest.mark.parametrize("escrow,verifier", CROSSED)
def test_a_crossed_v3_pair_is_refused_before_the_key_and_the_rpc(escrow, verifier):
    with pytest.raises(ValueError, match=CROSS):
        feedback(verifier=verifier, escrow=escrow)
    cfg = config("reputation")
    descriptor = feedback(verifier=verifier)
    with pytest.raises(ValueError, match=CROSS):
        erc.sign_erc8004_transaction(
            descriptor, NoKey(), "1", "1" * 32, network=NETWORK, config=cfg, escrow=escrow
        )
    with pytest.raises(ValueError, match=CROSS):
        erc.erc8004_args_json(descriptor, network=NETWORK, config=cfg, escrow=escrow)
    client = erc.NearErc8004Client(NETWORK, rpc=never_rpc)
    with pytest.raises(ValueError, match=CROSS):
        client.get_config("verifier", verifier=verifier, escrow=escrow)
    for view in (
        lambda **kw: client.get_verified_summary("0", verifier, context="em", **kw),
        lambda **kw: client.list_verified_feedback("0", verifier, from_index=0, limit=25, **kw),
        lambda **kw: client.get_proof_feedback(verifier, "p", "payer.near", **kw),
        lambda **kw: client.is_proof_pending(verifier, "p", "payer.near", **kw),
    ):
        with pytest.raises(ValueError, match=CROSS):
            view(escrow=escrow)


@pytest.mark.parametrize("cfg_escrow,escrow", [(V3_ESCROW, V2_ESCROW), (V2_ESCROW, V3_ESCROW)])
def test_verify_feedback_proof_escrow_must_be_its_configs(cfg_escrow, escrow):
    cfg = (
        v3_config()
        if cfg_escrow == V3_ESCROW
        else erc.parse_erc8004_config(MEASURED_V2_CONFIG, network=NETWORK, role="verifier")
    )
    with pytest.raises(ValueError, match=CROSS):
        erc.build_erc8004_verify_feedback_proof(config=cfg, escrow=escrow, **VERIFY)
    descriptor = erc.build_erc8004_verify_feedback_proof(config=cfg, **VERIFY)
    with pytest.raises(ValueError, match=CROSS):
        erc.sign_erc8004_transaction(
            descriptor, NoKey(), "1", "1" * 32, network=NETWORK, config=cfg, escrow=escrow
        )
    # Signing rebuilds the receiver from the config: a v3 quote never goes to v2's verifier.
    other = PAYMENT_PROOF if cfg_escrow == V3_ESCROW else PAYMENT_PROOF_V3
    with pytest.raises(ValueError, match="receiver"):
        erc.sign_erc8004_transaction(
            {**descriptor, "receiverId": other}, NoKey(), "1", "1" * 32, network=NETWORK, config=cfg
        )


# --- reading what v3's verifier did ---------------------------------------------------------------


def v3_feedback_outcome():
    """The recorded v1 rating (mainnet), as the same rating through payment-proof-v3 would read."""
    outcome = json.loads(
        json.dumps(FIXTURE["networks"][0]["transactions"][2]["result"]).replace(
            V1_VERIFIER, PAYMENT_PROOF_V3
        )
    )
    call = outcome["transaction"]["actions"][0]["FunctionCall"]
    args = json.loads(base64.b64decode(call["args"]))
    assert args["verifier"] == V1_VERIFIER
    call["args"] = base64.b64encode(
        json.dumps({**args, "verifier": PAYMENT_PROOF_V3}).encode()
    ).decode()
    return outcome


def test_a_v3_rating_parses_end_to_end():
    outcome = v3_feedback_outcome()
    parsed = erc.parse_erc8004_outcome(outcome, network=NETWORK, method="give_feedback_with_proof")
    assert parsed.status == "accepted"
    events = erc.parse_erc8004_receipt_events(outcome["receipts_outcome"], NETWORK)
    assert [e["data"][0]["proof"]["verifier"] for e in events if e["event"] == "new_feedback"] == [
        PAYMENT_PROOF_V3
    ]
    reputation = erc.NEAR_ERC8004_CONTRACTS[NETWORK]["reputation"]
    logs = [new_feedback_log(v) for v in (PAYMENT_PROOF_V3, V3_TESTNET_VERIFIER, PAYMENT_PROOF)]
    events = erc.parse_erc8004_events(logs, network=NETWORK, executor_id=reputation)
    assert [e["data"][0]["proof"]["verifier"] for e in events] == [PAYMENT_PROOF_V3, PAYMENT_PROOF]
    testnet = erc.parse_erc8004_events(
        [new_feedback_log(PAYMENT_PROOF_V3)],
        network="near:testnet",
        executor_id=erc.NEAR_ERC8004_CONTRACTS["near:testnet"]["reputation"],
    )
    assert testnet == []


def test_a_verify_outcome_from_payment_proof_v3_is_accepted():
    answer = {
        "counterparty": "worker-v3.arras-escrow.near",
        "role": "receiver",
        "context": "em",
        "weight": "100000",
    }
    outcome = verify_outcome(PAYMENT_PROOF_V3)
    outcome["status"] = {"SuccessValue": base64.b64encode(json.dumps(answer).encode()).decode()}
    parsed = erc.parse_erc8004_outcome(outcome, network=NETWORK, method="verify_feedback_proof")
    assert parsed.status == "accepted" and parsed.value == answer
    with pytest.raises(ValueError, match="provenance"):
        erc.parse_erc8004_outcome(
            verify_outcome(V3_TESTNET_VERIFIER), network=NETWORK, method="verify_feedback_proof"
        )


@pytest.mark.parametrize("code", ["ERC8004_ARV_E16", "ERC8004_ARV_E13", "ERC8004_ARV_E12"])
def test_a_payment_proof_v3_panic_is_an_error_code(code):
    # v3's verifier is v2's wasm: the same codes, E16 included.
    parsed = erc.parse_erc8004_outcome(
        panicked(code, PAYMENT_PROOF_V3), network=NETWORK, method="verify_feedback_proof"
    )
    assert parsed.status == "error" and parsed.panic == erc.Erc8004PanicCode(code)


# --- v2: not one byte moved ----------------------------------------------------------------------

# sha256 of v2's ERC-8004 outputs (payment-proof.arras-escrow.near, its measured config), recorded
# from origin/main 5754b64 (0.116.0) before v3's row, Ed25519 seed 01 x 32, with and without
# escrow=. Never re-record to make a change pass. v1's are test_near_erc8004.py::V1_DIGESTS.
V2_DIGESTS = {
    "give_feedback_with_proof descriptor": (
        "b042df1e3897c21fdc7539871c27abae317d05c8de3a53ed6e6e1e4f31619edd"
    ),
    "give_feedback_with_proof args": (
        "c070df4f029574f26248ab45bf36d457327d505e2ec5be123b9b44dde6df9ef9"
    ),
    "give_feedback_with_proof signed": (
        "32f7d54fa9d61d9bd75b8f91637de2721976766e9fd8c0b66b1066e5246cdd4d"
    ),
    "verify_feedback_proof descriptor": (
        "ebc7765d25cefd2d9388358339de658884f04ea953bd3c35bdd93279c2b4eccc"
    ),
    "verify_feedback_proof args": (
        "582ff1ccd9880a159a1bded7a7b02f704b1f63f7f1424984ac04220d2d2abede"
    ),
    "verify_feedback_proof signed": (
        "ca3cdbbdfd74bf959a3619765a5b089afba7da33b6ae2be3632b02338a083a96"
    ),
}


def v2_outputs(with_escrow):
    def digest(value):
        raw = value if isinstance(value, bytes) else value.encode()
        return hashlib.sha256(raw).hexdigest()

    bound = {"escrow": V2_ESCROW} if with_escrow else {}
    rep = config("reputation")
    ver = erc.parse_erc8004_config(MEASURED_V2_CONFIG, network=NETWORK, role="verifier")
    rating = erc.build_erc8004_give_feedback_with_proof(
        network=NETWORK,
        signer_id="payer.near",
        config=rep,
        agent_id="7",
        value="90",
        value_decimals=0,
        tag1="starred",
        verifier=PAYMENT_PROOF,
        proof=PROOF,
        **bound,
    )
    check = erc.build_erc8004_verify_feedback_proof(
        network=NETWORK,
        signer_id="payer.near",
        config=ver,
        client="payer.near",
        proof=PROOF,
        **bound,
    )
    seen = {}
    for name, tx, cfg in (
        ("give_feedback_with_proof", rating, rep),
        ("verify_feedback_proof", check, ver),
    ):
        seen[f"{name} descriptor"] = digest(json.dumps(tx, sort_keys=True, separators=(",", ":")))
        seen[f"{name} args"] = digest(
            erc.erc8004_args_json(tx, network=NETWORK, config=cfg, **bound)
        )
        seen[f"{name} signed"] = digest(
            erc.sign_erc8004_transaction(
                tx, SeedSigner(), "7", "1" * 32, network=NETWORK, config=cfg, **bound
            )
        )
    return seen


@pytest.mark.parametrize("with_escrow", [False, True])
def test_v2_outputs_did_not_move(with_escrow):
    assert v2_outputs(with_escrow) == V2_DIGESTS
