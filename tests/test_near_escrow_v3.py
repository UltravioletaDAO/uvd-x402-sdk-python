"""Arras v3 on NEAR mainnet: v3.arras-escrow.near (arras 4ff92db8, docs/MAINNET.md 10).

v3 is v2's reviewed wasm (arras ddc5121, sha256 1541525c...fa77), byte for byte, in a new
account whose `new` carries the caps of the owner's decisions 372 and 373: 1,000 USDC per
payment, 10,000 USDC of global TVL, and operator `em` without a cap per payer, with its
ticket mandatory. Not a line of any contract changed. So the SDK registers v3 after v1 and
v2 (a payment closes in the contract it was locked in), signs it as a v2 contract, and v1
and v2 do not move by one byte. The caps live on chain only: the SDK has no NEAR cap of its
own (near_events only parses the cap fields of the contract's events), and adds none.

No network, no credentials.
"""

import hashlib
import json

import pytest

from tests.test_near_escrow import V1, VECTORS, decode, options
from tests.test_near_escrow_v2 import LIFECYCLE, NoKey, t1_ticket
from uvd_x402_sdk import near_escrow as es
from uvd_x402_sdk import near_storage as storage

NETWORK = "near:mainnet"
V1_MAINNET = "v1.arras-escrow.near"
V2_MAINNET = "v2.arras-escrow.near"
V3_MAINNET = "v3.arras-escrow.near"
# The testnet rehearsal of v3 (arras docs/MAINNET.md 10.6): not registered, testnet adds nothing.
V3_TESTNET_REHEARSAL = "v3.arras-escrow-1102.testnet"
METHODS = ["authorize"] + sorted({m for m, _ in LIFECYCLE})


def v2_fields(vector):
    """A vector's terms with both v2 fields: dispute_deadline and the operator's ticket."""
    deadline = vector["release_deadline"]
    return {**vector, "dispute_deadline": deadline, "operator_ticket": t1_ticket()}


MSGS = {
    "v1-shaped": V1,
    "dispute_deadline": {**V1, "dispute_deadline": V1["release_deadline"]},
    "operator_ticket": {**V1, "operator_ticket": t1_ticket()},
    "both": v2_fields(V1),
}


def at(contract, **changes):
    return options(network=NETWORK, escrow_contract=contract, **changes)


def authorize(contract, msg, **changes):
    return es.sign_escrow_authorization(
        at(contract, **changes), token=es.NEAR_ESCROW_TOKENS[NETWORK], amount=V1["amount"], msg=msg
    )


# --- the registry: v3 is mainnet's third contract, and it runs v2's code ------------------------


def test_v3_is_registered_on_mainnet_after_v1_and_v2():
    assert es.NEAR_ESCROW_CONTRACTS[NETWORK] == (V1_MAINNET, V2_MAINNET, V3_MAINNET)
    assert isinstance(es.NEAR_ESCROW_CONTRACTS[NETWORK], tuple)
    # A consumer of 0.112.0 reads [0]: still v1's.
    assert es.NEAR_ESCROW_CONTRACTS[NETWORK][0] == V1_MAINNET
    # Nothing new on testnet.
    assert es.NEAR_ESCROW_CONTRACTS["near:testnet"] == ("arras-v1b-1101.testnet",)
    with pytest.raises(TypeError):
        es.NEAR_ESCROW_CONTRACTS[NETWORK][2] = "evil-sink.near"


def test_v3_runs_arras_v2s_code():
    assert es.NEAR_ESCROW_V2_CONTRACTS[NETWORK] == (V2_MAINNET, V3_MAINNET)
    assert isinstance(es.NEAR_ESCROW_V2_CONTRACTS[NETWORK], tuple)
    assert es.NEAR_ESCROW_V2_CONTRACTS["near:testnet"] == ()
    # The version names the code a contract runs, not its account: v3's get_config answers
    # "version": "arras-v2" (arras docs/MAINNET.md 10.5).
    assert es.near_escrow_contract_version(NETWORK, V3_MAINNET) == "v2"
    assert es.near_escrow_contract_version(NETWORK, V2_MAINNET) == "v2"
    assert es.near_escrow_contract_version(NETWORK, V1_MAINNET) == "v1"
    with pytest.raises(TypeError):
        es.NEAR_ESCROW_V2_CONTRACTS[NETWORK][1] = "evil-sink.near"


# --- v3 signs what v2 signs, toward v3 -----------------------------------------------------------


@pytest.mark.parametrize("msg", MSGS.values(), ids=MSGS.keys())
def test_a_v3_authorization_is_v2s_with_v3_as_the_receiver(msg):
    on_v3, on_v2 = decode(authorize(V3_MAINNET, msg)), decode(authorize(V2_MAINNET, msg))
    assert on_v3["args"]["receiver_id"] == V3_MAINNET
    assert on_v2["args"]["receiver_id"] == V2_MAINNET
    assert {**on_v3["args"], "receiver_id": V2_MAINNET} == on_v2["args"]
    # The canonical msg is the same: v2's fields go to v3 as they go to v2.
    assert on_v3["args"]["msg"] == es.build_escrow_msg(msg)
    for field in ("sender", "receiver", "method", "gas", "deposit", "nonce", "height"):
        assert on_v3[field] == on_v2[field], field
    assert on_v3["receiver"] == es.NEAR_ESCROW_TOKENS[NETWORK]


def test_the_v2_fields_are_signed_toward_v3_and_refused_toward_v1():
    msg = v2_fields(V1)
    payment = authorize(V3_MAINNET, msg)
    canonical = VECTORS["v2"]["msg_authorize"]["canonico_con_ticket_t1"]
    assert decode(payment)["args"]["msg"] == canonical
    with pytest.raises(ValueError, match="v2"):
        authorize(V1_MAINNET, msg, signer=NoKey())


@pytest.mark.parametrize("method,args", LIFECYCLE)
def test_v3_lifecycle_is_v2s_wire_on_the_v3_contract(method, args):
    on_v3 = decode(es.sign_escrow_lifecycle(at(V3_MAINNET), method, args))
    on_v2 = decode(es.sign_escrow_lifecycle(at(V2_MAINNET), method, args))
    assert on_v3["receiver"] == V3_MAINNET and on_v2["receiver"] == V2_MAINNET
    for field in ("sender", "method", "args_text", "gas", "deposit", "nonce", "height"):
        assert on_v3[field] == on_v2[field], field


def test_storage_deposit_on_the_v3_contract():
    def deposit(contract):
        return storage.build_arras_storage_deposit(
            network=NETWORK, payer_id="parent.near", escrow_contract=contract, account_id="a.near"
        )

    assert deposit(V3_MAINNET)["receiverId"] == V3_MAINNET
    assert deposit(V3_MAINNET)["actions"] == deposit(V2_MAINNET)["actions"]


# --- only v3 itself: no lookalike, no testnet, none of v3's other accounts -----------------------

LOOKALIKES = [
    ("near:mainnet", "V3.arras-escrow.near"),
    ("near:mainnet", " v3.arras-escrow.near"),
    ("near:mainnet", "v3.arras-escrow.near "),
    ("near:mainnet", "v3.arras-escrow.near\n"),
    ("near:mainnet", "v3.ａｒｒａｓ-escrow.near"),
    ("near:mainnet", "v3.arras-escrow.near.evil.near"),
    ("near:mainnet", "v4.arras-escrow.near"),
    # v3's verifier, capturer and arbiter are accounts of v3's deploy, not escrows.
    ("near:mainnet", "payment-proof-v3.arras-escrow.near"),
    ("near:mainnet", "em-capturer-v3.arras-escrow.near"),
    ("near:mainnet", "em-arbiter-v3.arras-escrow.near"),
    ("near:mainnet", V3_TESTNET_REHEARSAL),
    ("near:testnet", V3_MAINNET),
    ("near:testnet", V3_TESTNET_REHEARSAL),
]


@pytest.mark.parametrize("network,contract", LOOKALIKES)
@pytest.mark.parametrize("method", METHODS)
def test_v3_lookalikes_are_refused_before_the_key(network, contract, method):
    o = options(network=network, escrow_contract=contract, signer=NoKey())
    with pytest.raises(ValueError):
        if method == "authorize":
            es.sign_escrow_authorization(
                o, token=es.NEAR_ESCROW_TOKENS[network], amount=V1["amount"], msg=V1
            )
        else:
            es.sign_escrow_lifecycle(o, method, dict(LIFECYCLE)[method])


@pytest.mark.parametrize("network,contract", LOOKALIKES)
def test_v3_lookalikes_have_no_version_and_no_storage(network, contract):
    with pytest.raises(ValueError):
        es.near_escrow_contract_version(network, contract)
    with pytest.raises(ValueError):
        storage.build_arras_storage_deposit(
            network=network, payer_id="parent.near", escrow_contract=contract
        )


# --- v2: not one byte moved ----------------------------------------------------------------------

# sha256 of every v2 output on v2.arras-escrow.near, recorded from origin/main 5754b64 (0.116.0)
# before v3 was registered: the three vectors' msgs with both v2 fields, their authorizations
# with and without them, the lifecycle and the storage deposit. Never re-record to make a change
# pass. v1's outputs are pinned by test_near_escrow_v2.py::V1_DIGESTS.
V2_DIGESTS = {
    "V-1/msg+v2": "15b093af40d540678e90b05cc94c179102699837219dd5634f8f30bce99ebef9",
    "V-1/authorize": "bc4042391972dbbe28b2cc0969d65230a04db82a8459b008c35939e8f9906ef9",
    "V-1/authorize+v2": "98b578e61c1a24d4acd6060f14db574e9eeddfaee0144499a8f86486919843e4",
    "V-1/release": "9fe3be9c15f48073da5d82151938c2d76f20b556ce2b8caa0a0c8d681896c03d",
    "V-1/release+amount": "6fda1ac9657cb75bd793094f4e74f15410caa432768c17161e72559fba6f8ce2",
    "V-1/refund": "3164b57c50c21bac4cfc61eebdee61cf92e82fbb8f7952203e467f3b1ba49eb5",
    "V-1/reclaim": "fec4ff0530bbd1347c464b13b1ba897c536d5bf080875ff31a10b7c71da9e58a",
    "V-1/withdraw": "52f13bd772446f775a551779f15f876582dbbf8b57fab0b88afb04deb35e6b33",
    "V-1/withdraw_for": "eb8224d2653109a4fd8fa0dccb3f44e59371d234b59264861e210b7da3d0df87",
    "V-2/msg+v2": "54862b78f49333273e29903284b014ee4c02228a2abf85d15da25d94dc188232",
    "V-2/authorize": "bb22f0240f6d8aa256be6679f4d90c79f6d8c2ea17e353af17334a6a585d1c54",
    "V-2/authorize+v2": "0743d968a6d97a6890dda4c1a19d536146f0ab0a41bdb57389d6fffc7ecb055f",
    "V-2/release": "ab4a7dcd961a16bfaa82c7e0efe810f927a902281df11ada685a621bcc090246",
    "V-2/release+amount": "00a3fb39f590edbdd1cfdd737060653ce98f8b4252b34f1707613488da14e053",
    "V-2/refund": "d4ee44a11f791c698aaa9d23791eeef9528722aa1332ccf65eab41a0f6fbdac6",
    "V-2/reclaim": "09854269aca4c579b902eb8019f8c6f2202a758351a5e194930862c4b217442f",
    "V-2/withdraw": "52f13bd772446f775a551779f15f876582dbbf8b57fab0b88afb04deb35e6b33",
    "V-2/withdraw_for": "eb8224d2653109a4fd8fa0dccb3f44e59371d234b59264861e210b7da3d0df87",
    "V-3/msg+v2": "836324e6ec0f1103666224d47729637011e8ac7d60d07a877118841686fa3ba4",
    "V-3/authorize": "0e723149928965b3395db066e809682fa777e5d26a010bb6acd06fdff7856326",
    "V-3/authorize+v2": "2086a168b80d8f40c642cbcff21441afa8bf99bcc470497b8cb7ba2596cca82c",
    "V-3/release": "b7dd9d27c4641236e768bcecd163f7e5ead04701c5a6b9fe4c1ddaa9de087e1f",
    "V-3/release+amount": "8d4a8a84994dd0d913c2749e1b72823cb891d75885d5971095e3a6bd478c5991",
    "V-3/refund": "e09306e3fccd183a6868d4d06d92ea5fae56b551b5ff6da417c8e42456b45db7",
    "V-3/reclaim": "f6ff316cfc535cafd16e9b09d6f249264300354853efbf8a47e985966158406d",
    "V-3/withdraw": "49a6b4c6a4ebf12471ea7efe8837f273c34bfbe6ce2e9ca52d31b8b83688cfbf",
    "V-3/withdraw_for": "7e046fc75350a12442bd51b6b3472371e1f671ad573cd075ba7d50d96cc4e267",
    "storage": "adc4ed94b07fb5492d3067ac8fe10aa434b0c2f64d20fe52bf78efffa3e86490",
}


def _digest(value):
    if isinstance(value, str):
        return hashlib.sha256(value.encode("utf-8")).hexdigest()
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def v2_outputs():
    token = es.NEAR_ESCROW_TOKENS[NETWORK]
    seen = {}
    for v in VECTORS["payment_id"]["vectores"]:
        o = options(network=NETWORK, escrow_contract=V2_MAINNET, sender_id=v["payer"])
        seen[f"{v['id']}/msg+v2"] = _digest(es.build_escrow_msg(v2_fields(v)))
        seen[f"{v['id']}/authorize"] = _digest(
            es.sign_escrow_authorization(o, token=token, amount=v["amount"], msg=v)
        )
        seen[f"{v['id']}/authorize+v2"] = _digest(
            es.sign_escrow_authorization(o, token=token, amount=v["amount"], msg=v2_fields(v))
        )
        for name, method, args in (
            ("release", "release", {"payment_id": v["payment_id"]}),
            ("release+amount", "release", {"payment_id": v["payment_id"], "amount": "400000"}),
            ("refund", "refund", {"payment_id": v["payment_id"]}),
            ("reclaim", "reclaim", {"payment_id": v["payment_id"]}),
            ("withdraw", "withdraw", {}),
            ("withdraw_for", "withdraw_for", {"account": v["receiver"]}),
        ):
            seen[f"{v['id']}/{name}"] = _digest(es.sign_escrow_lifecycle(o, method, args))
    seen["storage"] = _digest(
        storage.build_arras_storage_deposit(
            network=NETWORK,
            payer_id="parent.near",
            escrow_contract=V2_MAINNET,
            account_id="agent.near",
        )
    )
    return seen


def test_v2_output_is_byte_for_byte_the_previous_release():
    assert v2_outputs() == V2_DIGESTS
