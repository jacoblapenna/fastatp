"""Expiry, supersession and the delegation walk are decided by the Rust core.

`tests/test_authz.py`, `tests/test_delegation.py` and the rest hold the
behaviour, unchanged from when this was Python. These pin the seam: the
core is told the time and handed the records, it never reads a repo, and an
expiry it cannot read has passed.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from fastatp import _core
from fastatp.authz.attestation import Attestation
from fastatp.authz.capability import Capability, live_capabilities, micros, rkey_sort_key
from fastatp.authz.delegation import Delegation, live_delegations, walk_delegation_chain
from fastatp.tid import encode_tid

NOW = datetime(2026, 12, 5, 20, 0, 0, tzinfo=UTC)
ALICE, BOB, CAROL = "did:web:alice.example", "did:web:bob.example", "did:web:carol.example"
PEN = "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme"


class FakeRepo:
    def __init__(self, nsid: str, rows: list[tuple[str, dict | None]]) -> None:
        self.nsid, self.rows = nsid, rows

    def list_records(self, collection: str) -> list[tuple[str, str]]:
        return [(rkey, "cid") for rkey, _ in self.rows] if collection == self.nsid else []

    def get_record(self, collection: str, rkey: str) -> dict | None:
        return dict(self.rows).get(rkey)


def test_the_core_is_told_the_time_in_microseconds() -> None:
    assert micros(datetime(1970, 1, 1, tzinfo=UTC)) == 0
    assert micros(NOW) == 1_796_500_800_000_000
    assert micros(NOW.astimezone(timezone(timedelta(hours=-8)))) == micros(NOW)
    assert micros(NOW + timedelta(microseconds=1)) == micros(NOW) + 1


def test_a_grant_expires_at_its_expiry_not_after() -> None:
    cap = Capability(subject=BOB, actions=["subscribe"], expires_at="2026-12-05T12:00:00-08:00")
    assert not cap.is_expired(NOW - timedelta(microseconds=1))
    assert cap.is_expired(NOW)
    assert not Capability(subject=BOB, actions=[]).is_expired(NOW)


def test_digits_past_a_microsecond_are_dropped() -> None:
    cap = Capability(subject=BOB, actions=[], expires_at="2026-12-05T20:00:00.0000019Z")
    assert not cap.is_expired(NOW)
    assert cap.is_expired(NOW + timedelta(microseconds=1))


@pytest.mark.parametrize(
    "expiry",
    ["", "soon", "2099-01-01", "2099-01-01T00:00:00", "20990101T000000Z", "2099-02-30T00:00:00Z"],
)
def test_an_expiry_that_is_not_an_atproto_datetime_has_passed(expiry: str) -> None:
    # validation refuses these; a record built around validation fails closed
    for model in (Capability, Delegation, Attestation):
        assert model.model_construct(expires_at=expiry).is_expired(NOW)


def test_a_naive_now_is_an_error_when_a_grant_can_expire() -> None:
    naive = datetime(2026, 12, 5, 20, 0, 0)
    assert not Capability(subject=BOB, actions=[]).is_expired(naive)
    with pytest.raises(TypeError):
        Capability(subject=BOB, actions=[], expires_at="2099-01-01T00:00:00Z").is_expired(naive)
    repo = FakeRepo(Capability.nsid, [("self", {"subject": BOB, "actions": []})])
    assert set(live_capabilities(repo, naive)) == {BOB}


def test_record_keys_supersede_by_when_they_were_minted() -> None:
    old, new = encode_tid(5_000, 3), encode_tid(5_001, 0)
    assert rkey_sort_key(old) == (5_000, old)
    assert rkey_sort_key("literal") == (0, "literal")
    assert _core.authz_rkey_minted("\ud800") == 0
    rows = [
        (old, {"subject": BOB, "actions": ["send"]}),
        (new, {"subject": BOB, "actions": ["subscribe"]}),
        ("literal", {"subject": BOB, "actions": ["other"]}),
        ("gone", None),
    ]
    live = live_capabilities(FakeRepo(Capability.nsid, rows), NOW)
    assert live[BOB][0] == new
    assert live[BOB][1].actions == ["subscribe"]


def test_newest_live_answers_positions_in_first_seen_order() -> None:
    old, new = encode_tid(5_000, 0), encode_tid(6_000, 0)
    grants = [
        (old, BOB, None, None),
        (encode_tid(5_500, 0), CAROL, None, None),
        (new, BOB, None, None),
        (encode_tid(7_000, 0), BOB, None, "2020-01-01T00:00:00Z"),
    ]
    assert _core.authz_newest_live(grants, micros(NOW)) == [2, 1]
    assert _core.authz_newest_live([], 0) == []


def test_a_delegation_in_another_name_cannot_shadow() -> None:
    honest, forged = encode_tid(5_000, 0), encode_tid(6_000, 0)
    rows = [
        (honest, {"subject": PEN, "issuer": ALICE}),
        (forged, {"subject": PEN, "issuer": BOB}),
    ]
    repo = FakeRepo(Delegation.nsid, rows)
    assert live_delegations(repo, NOW, issuer=ALICE)[PEN][0] == honest
    assert live_delegations(repo, NOW)[PEN][0] == forged


def test_the_walk_names_one_repo_at_a_time_and_never_one_twice() -> None:
    walk = _core.DelegationWalk("pen", "root")
    assert walk.wanted() == "root"
    assert walk.chain() is None  # not ended yet
    walk.supply([("r1", "a"), ("r2", "b")])
    assert walk.wanted() == "a"
    walk.supply([("a1", "b"), ("a2", "root")])
    assert walk.wanted() == "b"
    walk.supply(None)
    assert walk.wanted() is None
    assert walk.chain() is None
    walk.supply([("x", "pen")])  # an ended walk stays ended
    assert walk.chain() is None


def test_the_walk_answers_the_chain_from_the_root_down() -> None:
    walk = _core.DelegationWalk("pen", "root")
    walk.supply([("r1", "a")])
    walk.supply([("a1", "pen")])
    assert walk.wanted() is None
    assert walk.chain() == [("root", "r1", "a"), ("a", "a1", "pen")]
    assert _core.DelegationWalk("root", "root").chain() == []


async def test_walk_delegation_chain_reads_only_what_the_core_asks_for() -> None:
    repos = {
        ALICE: FakeRepo(
            Delegation.nsid,
            [
                (encode_tid(1, 0), {"subject": BOB, "issuer": ALICE}),
                (encode_tid(2, 0), {"subject": CAROL, "issuer": ALICE}),
            ],
        ),
        CAROL: FakeRepo(Delegation.nsid, [(encode_tid(3, 0), {"subject": PEN, "issuer": CAROL})]),
    }
    asked: list[str] = []

    async def source(did: str) -> FakeRepo | None:
        asked.append(did)
        return repos.get(did)  # bob's repo cannot be read

    chain = await walk_delegation_chain(PEN, ALICE, source, now=NOW)
    assert chain is not None
    assert [(link.issuer, link.delegation.subject) for link in chain] == [
        (ALICE, CAROL),
        (CAROL, PEN),
    ]
    assert asked == [ALICE, BOB, CAROL]
    del repos[CAROL]
    assert await walk_delegation_chain(PEN, ALICE, source, now=NOW) is None
