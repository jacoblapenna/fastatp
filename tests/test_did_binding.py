"""Continuity chains and did:plc audit logs are checked by the Rust core.

`tests/test_did_plc.py`, the continuity tests and the shelf tests hold the
behaviour, unchanged from when this was Python. These pin what the move
changed on purpose: input the old code crashed on is now refused with the
one error a resolver expects, and a timestamp is the format the directory
writes.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from fastatp import crypto
from fastatp.cid import CID
from fastatp.dagcbor import encode as dagcbor_encode
from fastatp.did.continuity import (
    ContinuityChain,
    check_rotation_key_hash,
    page_payload,
    rotation_key_hash,
)
from fastatp.did.document import build_did_document
from fastatp.did.plc import derive_did, verify_audit_log
from fastatp.exceptions import CryptoError, DIDDocumentInvalid, DIDNotFound

VECTORS = Path(__file__).parent / "vectors" / "plc" / "audit_log" / "valid"


@pytest.fixture
def log() -> list[dict]:
    return json.loads((VECTORS / "log_bnewbold_robocracy.json").read_text(encoding="utf-8"))


def _resign_cid(entry: dict) -> None:
    entry["cid"] = CID.for_dag_cbor(dagcbor_encode(entry["operation"])).encode()


# --- did:plc: what used to crash is refused ------------------------------------------


def test_an_operation_without_rotation_keys_is_refused(log):
    del log[0]["operation"]["rotationKeys"]
    _resign_cid(log[0])
    with pytest.raises(DIDDocumentInvalid, match="operation has no rotationKeys list"):
        verify_audit_log(log[0]["did"], log)


@pytest.mark.parametrize("keys", [1, True, "did:key:zQ3x", {"a": 1}])
def test_rotation_keys_that_are_not_a_list_are_refused(log, keys):
    log[0]["operation"]["rotationKeys"] = keys
    _resign_cid(log[0])
    with pytest.raises(DIDDocumentInvalid):
        verify_audit_log(log[0]["did"], log)


def _genesis_with_keys(rotation_keys, key):
    return _signed(
        {
            "type": "plc_operation",
            "rotationKeys": rotation_keys,
            "verificationMethods": {},
            "alsoKnownAs": [],
            "services": {},
            "prev": None,
        },
        key,
    )


def test_a_rotation_key_that_does_not_decode_is_passed_over():
    """It cannot have made the signature; the key beside it still verifies."""
    key = crypto.generate_keypair("k256")
    genesis = _genesis_with_keys(["did:key:nope", crypto.encode_did_key(key.public_key())], key)
    did = derive_did(genesis)
    assert verify_audit_log(did, [_entry(did, genesis, "2024-01-01T00:00:00.000Z")]) is not None


def test_a_rotation_key_that_is_not_a_string_is_refused():
    """The directory's schema makes `rotationKeys` a list of strings, so it
    never admitted this operation, whoever signed it."""
    key = crypto.generate_keypair("k256")
    genesis = _genesis_with_keys([7, crypto.encode_did_key(key.public_key())], key)
    did = derive_did(genesis)
    with pytest.raises(DIDDocumentInvalid, match="malformed 'rotationKeys' field"):
        verify_audit_log(did, [_entry(did, genesis, "2024-01-01T00:00:00.000Z")])


def test_a_sig_one_character_past_a_multiple_of_four_is_refused(log):
    sig = log[1]["operation"]["sig"]
    log[1]["operation"]["sig"] = sig[: len(sig) - len(sig) % 4 - 3]
    assert len(log[1]["operation"]["sig"]) % 4 == 1
    _resign_cid(log[1])
    with pytest.raises(DIDDocumentInvalid, match="not canonical unpadded base64url"):
        verify_audit_log(log[0]["did"], log)


@pytest.mark.parametrize("value", [1.5, 2**70, {1: "x"}])
def test_an_entry_the_data_model_cannot_hold_is_malformed(log, value):
    log[1]["extra"] = value
    with pytest.raises(DIDDocumentInvalid, match="malformed audit log entry 1"):
        verify_audit_log(log[0]["did"], log)


def test_what_is_wrong_earlier_in_the_log_is_reported_first(log):
    log[0]["cid"] = "bafyreinope"
    log[1]["extra"] = 1.5
    with pytest.raises(DIDDocumentInvalid, match="entry 0 served cid 'bafyreinope'"):
        verify_audit_log(log[0]["did"], log)


@pytest.mark.parametrize("empty", [None, [], ""])
def test_no_log_is_an_empty_log(empty):
    with pytest.raises(DIDDocumentInvalid, match="empty audit log"):
        verify_audit_log("did:plc:nhxcyu4ewwhl5pqil4dotqjo", empty)


@pytest.mark.parametrize("entries", [{"a": 1}, "x", [1], [None]])
def test_a_log_that_is_not_a_list_of_entries_is_malformed(entries):
    with pytest.raises(DIDDocumentInvalid, match="malformed audit log entry 0"):
        verify_audit_log("did:plc:nhxcyu4ewwhl5pqil4dotqjo", entries)


def test_a_did_with_a_trailing_newline_is_not_a_did_plc(log):
    with pytest.raises(DIDNotFound) as caught:
        verify_audit_log(log[0]["did"] + "\n", log)
    assert str(caught.value) == f"not a valid did:plc: {log[0]['did'] + chr(10)!r}"


def test_the_did_is_matched_in_lower_case(log):
    assert verify_audit_log(log[0]["did"].upper(), log) is not None


# --- did:plc: timestamps ---------------------------------------------------------------


@pytest.mark.parametrize(
    "stamp",
    [
        "2024-01-01T00:00:00.000Z",  # what the directory writes
        "2024-01-01T00:00:00Z",
        "2024-01-01T00:00:00.123456789Z",
        "2024-01-01T01:00:00+01:00",
        "2024-01-01 00:00:00+00:00",
    ],
)
def test_rfc_3339_timestamps_are_read(log, stamp):
    for entry in log:
        entry["createdAt"] = stamp
    assert verify_audit_log(log[0]["did"], log) is not None


@pytest.mark.parametrize(
    "stamp",
    [
        "2024-01-01",
        "2024-01-01T00:00:00",  # no zone: when is that?
        "2024-01-01T00:00Z",
        "20240101T000000Z",
        "2024-W01-1T00:00:00Z",
        "2024-01-01T00:00:00+0100",
        "2024-01-01T00:00:00,5Z",
        "2023-02-29T00:00:00Z",
        "2024-01-01T00:00:00z",
        "0000-01-01T00:00:00Z",
        20240101,
        None,
    ],
)
def test_other_timestamps_are_refused(log, stamp):
    log[0]["createdAt"] = stamp
    with pytest.raises(DIDDocumentInvalid) as caught:
        verify_audit_log(log[0]["did"], log)
    assert str(caught.value) == f"bad createdAt timestamp {stamp!r}"


def test_a_nullified_flag_that_is_any_object_is_a_yes(log):
    """`{"$bytes": ""}` is an object with a key in it, whatever it would decode to."""
    log[-1]["nullified"] = {"$bytes": ""}
    with pytest.raises(DIDDocumentInvalid, match="nullified flag disagrees"):
        verify_audit_log(log[0]["did"], log)


@pytest.mark.parametrize("methods", [[1], "x", 7, [], "", 0, False])
def test_verification_methods_that_are_not_an_object_are_refused(methods):
    from fastatp.did.plc import _document_from_op

    with pytest.raises(DIDDocumentInvalid, match="malformed document data in chain head"):
        _document_from_op("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", {"verificationMethods": methods})


# --- did:plc: the words stay the same -------------------------------------------------


def test_messages_quote_values_as_python_does(log):
    did = log[0]["did"]
    other = copy.deepcopy(log)
    other[1]["did"] = "did:plc:it's"
    with pytest.raises(DIDDocumentInvalid) as caught:
        verify_audit_log(did, other)
    assert str(caught.value) == f"""{did}: entry 1 is for "did:plc:it's\""""

    other = copy.deepcopy(log)
    del other[1]["did"]
    with pytest.raises(DIDDocumentInvalid) as caught:
        verify_audit_log(did, other)
    assert str(caught.value) == f"{did}: entry 1 is for None"

    other = copy.deepcopy(log)
    other[1]["operation"]["prev"] = "bafyreinope"
    _resign_cid(other[1])
    with pytest.raises(DIDDocumentInvalid) as caught:
        verify_audit_log(did, other)
    assert str(caught.value) == (
        f"{did}: entry 1 prev 'bafyreinope' is not an active operation "
        "(misordered, nullified, or unknown)"
    )

    other = copy.deepcopy(log)
    other[-1]["operation"]["type"] = "plc_unknown"
    _resign_cid(other[-1])
    with pytest.raises(DIDDocumentInvalid, match=r"does not verify|unknown operation type"):
        verify_audit_log(did, other)


def test_derive_did_is_the_genesis_hash(log):
    assert derive_did(log[0]["operation"]) == log[0]["did"]


# --- continuity ----------------------------------------------------------------------------


def _chain(pages: int = 1):
    signing = crypto.generate_keypair("k256")
    rotation = [crypto.generate_key(crypto.MLDSA87) for _ in range(pages + 1)]
    hashes = [rotation_key_hash(key.public_key()) for key in rotation]
    chain = ContinuityChain.create("shelf.example", signing.public_key(), hashes[:1])
    for i in range(pages):
        document = build_did_document(
            did=chain.twin_did,
            signing_key=crypto.generate_keypair("p256").public_key(),
            also_known_as=list(chain.genesis.also_known_as),
            next_rotation_key_hashes=[hashes[i + 1]],
        )
        chain.append(document, rotation[i])
    return chain, rotation, hashes


def test_a_chain_made_here_verifies_and_round_trips():
    chain, _rotation, _hashes = _chain(pages=2)
    chain.verify()
    again = ContinuityChain.from_json(json.loads(json.dumps(chain.to_json())))
    again.verify()
    assert again.to_json() == chain.to_json()


def test_the_signed_bytes_tie_a_page_to_the_one_before():
    chain, _rotation, _hashes = _chain(pages=1)
    payload = page_payload(chain.pages[1].document, chain.pages[0].document)
    key = crypto.decode_did_key(chain.pages[1].rotation_key)
    signature = chain.pages[1].signature
    assert signature is not None
    assert crypto.verify_any(key, payload, signature, context=b"fastatp/continuity")
    assert not crypto.verify_any(key, payload, signature, context=b"")


def test_a_genesis_with_a_2019_key_type_is_read_as_a_bare_point():
    """The 2019 verification key types carry the curve point itself, so a
    Multikey under one of them is not a key."""
    chain, _rotation, _hashes = _chain(pages=0)
    served = chain.to_json()
    served["chain"][0]["document"]["verificationMethod"][0]["type"] = (
        "EcdsaSecp256k1VerificationKey2019"
    )
    with pytest.raises(CryptoError):
        ContinuityChain.from_json(served).verify()


def test_chain_messages_quote_values_as_python_does():
    chain, rotation, hashes = _chain(pages=1)
    served = chain.to_json()
    served["chain"][1]["document"]["id"] = "did:web:other.example:abc"
    with pytest.raises(DIDDocumentInvalid) as caught:
        ContinuityChain.from_json(served).verify()
    assert str(caught.value) == "chain page 1 changed the twin id to 'did:web:other.example:abc'"

    with pytest.raises(DIDDocumentInvalid) as caught:
        check_rotation_key_hash("it's not a hash")
    assert str(caught.value) == (
        """"it's not a hash" is not a rotation key hash (a base58btc sha2-256 multihash)"""
    )

    stranger = build_did_document(
        did="did:web:other.example:abc",
        signing_key=crypto.generate_keypair("k256").public_key(),
        next_rotation_key_hashes=[hashes[1]],
    )
    with pytest.raises(DIDDocumentInvalid) as caught:
        chain.append(stranger, rotation[1])
    assert str(caught.value) == (
        f"a chain page must keep the twin id {chain.twin_did!r}, got 'did:web:other.example:abc'"
    )


def test_a_refused_page_changes_nothing():
    chain, rotation, hashes = _chain(pages=1)
    before = chain.to_json()
    spent_again = build_did_document(
        did=chain.twin_did,
        signing_key=crypto.generate_keypair("k256").public_key(),
        also_known_as=list(chain.genesis.also_known_as),
        next_rotation_key_hashes=[hashes[0]],
    )
    with pytest.raises(DIDDocumentInvalid, match="never be listed again"):
        chain.append(spent_again, rotation[1])
    assert chain.to_json() == before


def test_a_rotation_key_that_is_not_text_is_no_did_key():
    """JSON can hold a lone surrogate; a served chain with one is refused, not a crash."""
    chain, _rotation, _hashes = _chain(pages=1)
    served = json.loads(json.dumps(chain.to_json()))
    served["chain"][1]["rotationKey"] = "\ud800"
    with pytest.raises(DIDDocumentInvalid, match="bad rotation key"):
        ContinuityChain.from_json(served).verify()


def test_a_chain_emptied_by_its_caller_refuses_a_page():
    chain, rotation, hashes = _chain(pages=1)
    document = build_did_document(
        did=chain.twin_did,
        signing_key=crypto.generate_keypair("k256").public_key(),
        also_known_as=list(chain.genesis.also_known_as),
        next_rotation_key_hashes=[hashes[1]],
    )
    chain.pages.clear()
    with pytest.raises(DIDDocumentInvalid):
        chain.append(document, rotation[1])


def test_a_did_that_is_not_text_is_not_a_did_plc(log):
    """A lone surrogate cannot cross as text; it is still just not a did:plc."""
    with pytest.raises(DIDNotFound):
        verify_audit_log("did:plc:\ud800", log)


def _signed(op: dict, key) -> dict:
    import base64

    signature = crypto.sign_message(key, dagcbor_encode(op))
    return {**op, "sig": base64.urlsafe_b64encode(signature).rstrip(b"=").decode()}


def _entry(did: str, op: dict, stamp: str) -> dict:
    entry = {"did": did, "operation": op, "createdAt": stamp, "nullified": False}
    _resign_cid(entry)
    return entry


def test_an_operation_of_no_known_type_is_refused_wherever_it_sits():
    """Even where a later recovery would have nullified it."""
    key = crypto.generate_keypair("k256")
    body = {
        "type": "plc_operation",
        "rotationKeys": [crypto.encode_did_key(key.public_key())],
        "verificationMethods": {},
        "alsoKnownAs": [],
        "services": {},
        "prev": None,
    }
    genesis = _signed(body, key)
    did = derive_did(genesis)
    first = _entry(did, genesis, "2024-01-01T00:00:00.000Z")
    odd = _signed({**body, "type": "something_else", "prev": first["cid"]}, key)
    log = [first, _entry(did, odd, "2024-01-01T01:00:00.000Z")]
    with pytest.raises(DIDDocumentInvalid, match="unknown operation type 'something_else'"):
        verify_audit_log(did, log)


@pytest.mark.parametrize("pages", [0, 1])
def test_a_served_genesis_with_a_service_added_is_refused(pages):
    """Nothing certifies a genesis's service list, so a genuine one has none:
    whoever serves the chain cannot point readers at a server of their own."""
    chain, _rotation, _hashes = _chain(pages=pages)
    served = chain.to_json()
    ContinuityChain.from_json(copy.deepcopy(served)).verify()
    served["chain"][0]["document"]["service"] = [
        {
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": "https://evil.example",
        }
    ]
    with pytest.raises(DIDDocumentInvalid, match="not the one its slug certifies"):
        ContinuityChain.from_json(served).verify()


def test_a_field_added_to_a_served_page_is_refused():
    """A page is checked as it was served, as Rust checks it: a field added
    to the genesis after it was minted is not what its slug certifies. The
    document model would have dropped the field and passed the page."""
    chain, _rotation, _hashes = _chain(pages=0)
    served = chain.to_json()
    served["chain"][0]["document"]["controller"] = "did:web:evil.example"
    read = ContinuityChain.from_json(served)
    with pytest.raises(DIDDocumentInvalid, match="slug certifies"):
        read.verify()
    assert "controller" not in read.genesis.to_json_dict()


def test_a_legacy_create_operation_is_a_genesis_and_nothing_else():
    """The directory's schema gives ``create`` a null ``prev``, so it never
    accepts one that extends a log, whoever signed it."""
    key = crypto.generate_keypair("k256")
    did_key = crypto.encode_did_key(key.public_key())
    genesis = _signed(
        {
            "type": "plc_operation",
            "rotationKeys": [did_key],
            "verificationMethods": {},
            "alsoKnownAs": [],
            "services": {},
            "prev": None,
        },
        key,
    )
    did = derive_did(genesis)
    first = _entry(did, genesis, "2024-01-01T00:00:00.000Z")
    create = _signed(
        {
            "type": "create",
            "signingKey": did_key,
            "recoveryKey": did_key,
            "handle": "alice.example",
            "service": "https://pds.example",
            "prev": first["cid"],
        },
        key,
    )
    log = [first, _entry(did, create, "2024-01-01T01:00:00.000Z")]
    with pytest.raises(DIDDocumentInvalid) as caught:
        verify_audit_log(did, log)
    assert str(caught.value) == f"{did}: entry 1 is a legacy create operation after the genesis"
