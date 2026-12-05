"""Self-certifying did:web continuity primitives.

The slug commits to the genesis hash; each later page is signed by a single-use
rotation key whose hash the page before it listed (pre-rotation, ADR 0004);
verify() fails closed on any tamper, fork, broken link, spent key, or a chain
in the format before 0.4.0."""

import hashlib
import json

import pytest

from fastatp import crypto
from fastatp.did.continuity import (
    ROTATION_CONTEXT,
    SCID_PLACEHOLDER,
    ChainPage,
    ContinuityChain,
    build_genesis,
    build_pretty,
    check_rotation_key_hash,
    derive_slug,
    page_payload,
    rotation_key_hash,
)
from fastatp.did.document import build_did_document
from fastatp.exceptions import DIDDocumentInvalid
from fastatp.lex.types import base58btc_decode, base58btc_encode

DOMAIN = "example.com"
PRETTY = "did:web:example.com"


def _signing():
    return crypto.generate_keypair()


def _rotation():
    return crypto.generate_key(crypto.ROTATION_ALGORITHM)


def _hash(rk):
    return rotation_key_hash(rk.public_key())


def _page_doc(twin, signing_pub, next_hashes):
    return build_did_document(
        did=twin,
        signing_key=signing_pub,
        also_known_as=[PRETTY],
        next_rotation_key_hashes=next_hashes,
    )


def _chain():
    sk, rk = _signing(), _rotation()
    return ContinuityChain.create(DOMAIN, sk.public_key(), [_hash(rk)]), sk, rk


def test_slug_is_deterministic_and_well_formed():
    sk, rk = _signing(), _rotation()
    twin1, _ = build_genesis(DOMAIN, sk.public_key(), [_hash(rk)])
    twin2, _ = build_genesis(DOMAIN, sk.public_key(), [_hash(rk)])
    assert twin1 == twin2  # deterministic
    slug = twin1.rsplit(":", 1)[-1]
    assert len(slug) == 32
    assert all(c in "abcdefghijklmnopqrstuvwxyz234567" for c in slug)  # base32-lower
    assert twin1.startswith(PRETTY + ":")


def test_the_rotation_key_is_post_quantum():
    assert crypto.ROTATION_ALGORITHM == "mldsa-87"
    assert crypto.algorithm_of(_rotation()) == "mldsa-87"


def test_rotation_key_hash_is_a_sha256_multihash_of_the_tagged_key():
    rk = _rotation()
    tagged = base58btc_decode(crypto.encode_any_multikey(rk.public_key())[1:])
    assert _hash(rk) == "z" + base58btc_encode(b"\x12\x20" + hashlib.sha256(tagged).digest())
    assert _hash(rk) != _hash(_rotation())


def test_genesis_chain_self_certifies():
    chain, _, _ = _chain()
    chain.verify()  # slug == genesis hash, alsoKnownAs -> pretty
    assert chain.pretty_did == PRETTY
    assert chain.head is chain.genesis


def test_the_genesis_publishes_no_rotation_public_key():
    chain, _, rk = _chain()
    served = json.dumps(chain.to_json())
    assert crypto.encode_any_did_key(rk.public_key()) not in served
    assert chain.genesis.rotation_keys == []
    assert chain.genesis.next_rotation_key_hashes == [_hash(rk)]


def test_rotation_appends_a_page_that_reveals_and_spends_its_key():
    chain, sk, rk = _chain()
    sk2, rk2 = _signing(), _rotation()
    new_doc = _page_doc(chain.twin_did, sk2.public_key(), [_hash(rk2)])

    page = chain.append(new_doc, rk)  # signed by a key the head lists
    chain.verify()
    assert page.rotation_key == crypto.encode_any_did_key(rk.public_key())
    assert chain.spent_rotation_key_hashes() == {_hash(rk)}
    # the head now serves the rotated signing key; slug/twin unchanged (continuity)
    assert chain.head.get_verification_method().public_key_multibase == crypto.encode_multikey(
        sk2.public_key()
    )
    assert chain.twin_did == build_genesis(DOMAIN, sk.public_key(), [_hash(rk)])[0]


def test_any_listed_key_may_sign():
    # an operator can hold more than one cold key: any one listed may sign
    sk, first, second = _signing(), _rotation(), _rotation()
    chain = ContinuityChain.create(DOMAIN, sk.public_key(), [_hash(first), _hash(second)])
    chain.append(_page_doc(chain.twin_did, sk.public_key(), [_hash(_rotation())]), second)
    chain.verify()


def test_append_with_an_unlisted_key_fails_early():
    chain, sk, _ = _chain()
    new_doc = _page_doc(chain.twin_did, sk.public_key(), [_hash(_rotation())])
    with pytest.raises(DIDDocumentInvalid, match="not one the current head lists"):
        chain.append(new_doc, _rotation())
    assert len(chain.pages) == 1  # nothing appended


def test_a_page_must_list_a_next_key():
    chain, sk, rk = _chain()
    with pytest.raises(DIDDocumentInvalid, match="at least one next rotation key"):
        chain.append(_page_doc(chain.twin_did, sk.public_key(), []), rk)
    assert len(chain.pages) == 1


def test_a_spent_key_can_never_be_listed_again():
    chain, sk, rk = _chain()
    with pytest.raises(DIDDocumentInvalid, match="never be listed again"):
        chain.append(_page_doc(chain.twin_did, sk.public_key(), [_hash(rk)]), rk)
    assert len(chain.pages) == 1


def _forge(chain, signer, next_hashes):
    """Append a page signed by ``signer`` past ``append()``'s checks."""
    doc = _page_doc(chain.twin_did, _signing().public_key(), next_hashes)
    signature = crypto.sign_any(signer, page_payload(doc, chain.head), context=ROTATION_CONTEXT)
    chain.pages.append(ChainPage(doc, signature, crypto.encode_any_did_key(signer.public_key())))


def test_a_spent_key_cannot_sign_a_later_page():
    # A spent key can only sign again if a page lists it again, and listing
    # it again is refused on that page. Without the relisting, its next
    # signature is from a key the head doesn't list.
    chain, sk, rk = _chain()
    chain.append(_page_doc(chain.twin_did, sk.public_key(), [_hash(_rotation())]), rk)
    with pytest.raises(DIDDocumentInvalid, match="not one the current head lists"):
        chain.append(_page_doc(chain.twin_did, sk.public_key(), [_hash(_rotation())]), rk)
    _forge(chain, rk, [_hash(_rotation())])
    with pytest.raises(DIDDocumentInvalid, match="does not list"):
        chain.verify()


def test_a_served_page_relisting_its_own_spent_key_fails_closed():
    # forged past append: page one is signed by rk and lists rk again
    chain, _, rk = _chain()
    _forge(chain, rk, [_hash(rk)])
    with pytest.raises(DIDDocumentInvalid, match="lists a spent rotation key again"):
        chain.verify()


def test_a_served_page_relisting_an_earlier_spent_key_fails_closed():
    # page one spends rk and lists rk2; page two, signed by rk2, lists rk again
    chain, sk, rk = _chain()
    rk2 = _rotation()
    chain.append(_page_doc(chain.twin_did, sk.public_key(), [_hash(rk2)]), rk)
    _forge(chain, rk2, [_hash(rk)])
    with pytest.raises(DIDDocumentInvalid, match="chain page 2 lists a spent rotation key again"):
        chain.verify()


def test_append_rejects_id_change():
    chain, sk, rk = _chain()
    off_twin = _page_doc("did:web:evil.example:aaaa", sk.public_key(), [_hash(_rotation())])
    with pytest.raises(DIDDocumentInvalid, match="keep the twin id"):
        chain.append(off_twin, rk)


def test_tampered_genesis_fails_closed():
    """A hijacker who edits the served genesis (e.g. swaps in their own next key)
    breaks the slug commitment."""
    chain, _, _ = _chain()
    chain.pages[0].document.next_rotation_key_hashes = [_hash(_rotation())]
    with pytest.raises(DIDDocumentInvalid, match="does not match the genesis hash"):
        chain.verify()


def test_forged_successor_signature_fails_closed():
    """A domain thief serves a new head but holds no key the previous page listed."""
    chain, _, _ = _chain()
    thief_rot, thief_pen = _rotation(), _signing()
    thief_doc = _page_doc(chain.twin_did, thief_pen.public_key(), [_hash(thief_rot)])
    signature = crypto.sign_any(
        thief_rot, page_payload(thief_doc, chain.head), context=ROTATION_CONTEXT
    )
    chain.pages.append(
        ChainPage(thief_doc, signature, crypto.encode_any_did_key(thief_rot.public_key()))
    )
    with pytest.raises(DIDDocumentInvalid, match="does not list"):
        chain.verify()


def test_a_listed_key_signing_other_bytes_fails_closed():
    chain, sk, rk = _chain()
    chain.append(_page_doc(chain.twin_did, sk.public_key(), [_hash(_rotation())]), rk)
    other = _page_doc(chain.twin_did, _signing().public_key(), [_hash(_rotation())])
    chain.pages[1].signature = crypto.sign_any(
        rk, page_payload(other, chain.genesis), context=ROTATION_CONTEXT
    )
    with pytest.raises(DIDDocumentInvalid, match="does not verify"):
        chain.verify()


def test_a_signature_without_the_rotation_context_fails_closed():
    chain, sk, rk = _chain()
    chain.append(_page_doc(chain.twin_did, sk.public_key(), [_hash(_rotation())]), rk)
    page = chain.pages[1]
    page.signature = crypto.sign_any(rk, page_payload(page.document, chain.genesis))
    with pytest.raises(DIDDocumentInvalid, match="does not verify"):
        chain.verify()


def test_an_old_format_chain_is_refused_with_what_to_do():
    chain, _, _ = _chain()
    old = crypto.encode_did_key(crypto.generate_keypair("k256").public_key())
    chain.pages[0].document.rotation_keys = [old]
    with pytest.raises(DIDDocumentInvalid, match=r"minted on 0\.4\.0"):
        chain.verify()


def test_json_round_trip_preserves_verifiability():
    chain, _sk, rk = _chain()
    chain.append(_page_doc(chain.twin_did, _signing().public_key(), [_hash(_rotation())]), rk)

    restored = ContinuityChain.from_json(chain.to_json())
    restored.verify()
    assert restored.twin_did == chain.twin_did
    assert len(restored.pages) == 2
    assert restored.pages[0].signature is None
    assert restored.pages[0].rotation_key is None
    assert restored.pages[1].signature == chain.pages[1].signature
    assert restored.pages[1].rotation_key == chain.pages[1].rotation_key


def test_key_loss_is_a_visible_rebirth_not_a_silent_swap():
    """With every cold key lost, a new identity is a NEW genesis -> NEW
    slug/twin. It verifies on its own, but it is a different DID: a visible
    rebirth, never a quiet substitution under the old name."""
    original, _, _ = _chain()
    reborn, _, _ = _chain()
    original.verify()
    reborn.verify()
    assert reborn.twin_did != original.twin_did  # different slug = visible rebirth


def test_placeholder_is_valid_base32_shape():
    assert len(SCID_PLACEHOLDER) == 32
    assert all(c in "abcdefghijklmnopqrstuvwxyz234567" for c in SCID_PLACEHOLDER)
    # build_pretty binds alsoKnownAs -> twin
    sk = _signing()
    twin, _ = build_genesis(DOMAIN, sk.public_key(), [_hash(_rotation())])
    pretty = build_pretty(DOMAIN, sk.public_key(), twin)
    assert pretty.id == PRETTY
    assert pretty.also_known_as == [twin]
    assert "nextRotationKeyHashes" not in pretty.to_json_dict()  # pretty did.json unchanged
    assert callable(derive_slug)  # imported symbol used


# --- a hash list holds hashes, nothing else ------------------------------------


def _not_hashes():
    rk = _rotation()
    good = _hash(rk)
    return {
        "a did:key": crypto.encode_any_did_key(rk.public_key()),
        "a multikey": crypto.encode_any_multikey(rk.public_key()),
        "no z prefix": good[1:],
        "not base58": "z0OIl" + good[5:],
        "sha2-512 code": "z" + base58btc_encode(b"\x13\x20" + bytes(32)),
        "short digest": "z" + base58btc_encode(b"\x12\x20" + bytes(31)),
        "long digest": "z" + base58btc_encode(b"\x12\x20" + bytes(33)),
        "empty": "",
    }


def test_a_rotation_key_hash_passes_the_check():
    check_rotation_key_hash(_hash(_rotation()))


@pytest.mark.parametrize("name", list(_not_hashes()))
def test_anything_else_is_refused_at_genesis(name):
    value = _not_hashes()[name]
    with pytest.raises(DIDDocumentInvalid, match="not a rotation key hash"):
        build_genesis(DOMAIN, _signing().public_key(), [value])
    with pytest.raises(DIDDocumentInvalid, match="not a rotation key hash"):
        ContinuityChain.create(DOMAIN, _signing().public_key(), [_hash(_rotation()), value])


def test_a_did_key_is_refused_on_a_new_page():
    # the curator demo's bug: a did:key where a hash belongs locks the chain
    chain, sk, rk = _chain()
    did = crypto.encode_any_did_key(_rotation().public_key())
    with pytest.raises(DIDDocumentInvalid, match="not a rotation key hash"):
        chain.append(_page_doc(chain.twin_did, sk.public_key(), [did]), rk)
    assert len(chain.pages) == 1


def test_a_served_chain_listing_a_non_hash_fails_closed():
    chain, sk, rk = _chain()
    chain.append(_page_doc(chain.twin_did, sk.public_key(), [_hash(_rotation())]), rk)
    payload = chain.to_json()
    payload["chain"][1]["document"]["nextRotationKeyHashes"] = [
        crypto.encode_any_did_key(_rotation().public_key())
    ]
    with pytest.raises(DIDDocumentInvalid, match="not a rotation key hash"):
        ContinuityChain.from_json(payload).verify()


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"chain": "nope"},
        {"chain": [1]},
        {"chain": [{"document": "nope"}]},
        {"chain": [{"document": {}, "rotationKey": 7}]},
        {"chain": [{"document": {}, "signature": ["x"]}]},
    ],
)
def test_a_malformed_chain_fails_as_an_invalid_document(payload):
    with pytest.raises(DIDDocumentInvalid):
        ContinuityChain.from_json(payload)


def test_a_bad_signature_encoding_fails_as_an_invalid_document():
    chain, sk, rk = _chain()
    chain.append(_page_doc(chain.twin_did, sk.public_key(), [_hash(_rotation())]), rk)
    payload = chain.to_json()
    payload["chain"][1]["signature"] = "not base64!"
    with pytest.raises(DIDDocumentInvalid, match="malformed"):
        ContinuityChain.from_json(payload)
