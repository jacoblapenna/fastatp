"""WireGuard hardening audit (no privileges).

The audit items that close at unit level, plus test cases adapted from the
MIT-licensed WireGuard packages. Cases copied from MIT sources are attributed in
the test docstring per the license wall; the netns-backed items (IPv6 e2e,
revocation latency) live in tests/test_wireguard_rootless_netns.py where a real
tunnel can prove them.
"""

import base64
import ipaddress
import subprocess

import pytest

from fastatp.authz.wireguard import (
    OVERLAY_PREFIX,
    WgToolInterface,
    build_wireguard_service,
    build_wireguard_uri,
    check_overlay_support,
    generate_wireguard_keypair,
    overlay_address,
    parse_wireguard_service,
    parse_wireguard_uri,
    validate_wireguard_key,
)
from fastatp.crypto import generate_keypair
from fastatp.did.document import build_did_document
from fastatp.exceptions import EnforcementError, FastATPError

# --- audit item 1: wg show allowed-ips parsing (netns-probed grammar) -----------
#
# Real `wg show <if> allowed-ips` output, captured in a rootless netns probe:
# a TAB separates pubkey from ips, SPACES separate multiple CIDRs, and a peer
# with no allowed-ips prints the literal "(none)".

_PK1 = "cglp3p/AzuQmga2aJnr//moPFYHmkBygENhfXSUQMkM="
_PK2 = "Sw5ZYnZ89nKzCW+op6R7v2tIG/2MggITTV81MFI1xCo="


def test_peers_parses_multi_cidr_and_none_rows():
    show = f"{_PK1}\t10.0.0.1/32 10.0.0.2/32 fd00::1/128\n{_PK2}\t(none)\n"
    peers = WgToolInterface("wg0", run_command=lambda argv: show).peers()
    # multiple CIDRs (v4 + v6) become a comma list; nothing lost or reordered
    assert peers[_PK1] == "10.0.0.1/32,10.0.0.2/32,fd00::1/128"
    # a "(none)" peer normalizes to an empty allowed-ips, not the literal token
    assert peers[_PK2] == ""


# --- audit item 2: key validation strictness ------------------------------------
#
# Negative inputs harvested from fictive-kin/wireguard v1.0.2 (MIT) — their
# tests accept "something" as a public key (they never validate); we invert
# that into the contract that we reject it. And the padded-length edges.


@pytest.mark.parametrize(
    "bad",
    [
        "something",  # from fictive-kin/wireguard test_config.py:125 (they accept it)
        "",  # empty
        "A" * 43,  # unpadded (wg keys are 44 chars incl. one '=')
        "A" * 43 + "B",  # 44 chars, decodes to 33 bytes (no padding)
        "AAAA",  # valid base64, wrong length
    ],
)
def test_key_validation_rejects(bad):
    with pytest.raises(EnforcementError):
        validate_wireguard_key(bad)


def test_key_validation_rejects_whitespace_wrapped():
    _, pub = generate_wireguard_keypair()
    for framed in (f" {pub}", f"{pub} ", f"{pub}\n"):
        with pytest.raises(EnforcementError):
            validate_wireguard_key(framed)


def test_own_pubkey_is_format_valid_documented_nonissue():
    """A peer's own public key is format-valid; validate can't (and needn't)
    reject it. The reconciler keys peers by pubkey, so a self-grant is inert,
    not dangerous — recorded as a non-issue, pinned so the reasoning holds."""
    _, pub = generate_wireguard_keypair()
    assert validate_wireguard_key(pub) == pub


def test_wireguard_keypair_roundtrip_invariant():
    """Round-trip invariant harvested from fictive-kin/wireguard (MIT) and
    django-wireguard (MIT), both of which assert b64 key round-trips: our
    generated keys are exactly 44-char standard base64 of 32 raw bytes."""
    import base64

    priv, pub = generate_wireguard_keypair()
    for k in (priv, pub):
        assert len(k) == 44
        assert len(base64.b64decode(k, validate=True)) == 32


# --- audit item 6: error taxonomy — never a raw CalledProcessError --------------


def test_wg_failure_becomes_enforcement_error():
    """A wg command failure surfaces as EnforcementError with context, even
    when a custom run_command raises the raw subprocess error (the netns
    harness's injected runner does exactly this)."""

    def boom(argv: list[str]) -> str:
        raise subprocess.CalledProcessError(1, argv, stderr="No such device")

    iface = WgToolInterface("wg-missing", run_command=boom)
    for call in (
        iface.peers,
        lambda: iface.add_peer(generate_wireguard_keypair()[1], "10.0.0.1/32"),
        lambda: iface.remove_peer(generate_wireguard_keypair()[1]),
    ):
        with pytest.raises(EnforcementError, match="No such device"):
            call()


def test_missing_binary_becomes_enforcement_error():
    """A missing wg binary is one clear EnforcementError naming the fix —
    whether the runner raises FileNotFoundError or the built-in guard fires.
    (Missing-interface negative case pattern from django-wireguard, MIT.)"""

    def not_found(argv: list[str]) -> str:
        raise FileNotFoundError(argv[0])

    with pytest.raises(EnforcementError, match="wireguard-tools"):
        WgToolInterface("wg0", run_command=not_found).peers()
    # and the built-in runner's own missing-binary guard
    with pytest.raises(EnforcementError, match="not found"):
        WgToolInterface("wg0")._run_wg(["definitely-not-a-binary-xyzzy", "show"])


def test_enforcement_error_passes_through_unwrapped():
    """A runner that already raises EnforcementError is not double-wrapped."""

    def raises_enf(argv: list[str]) -> str:
        raise EnforcementError("custom reason")

    with pytest.raises(EnforcementError, match=r"^custom reason$"):
        WgToolInterface("wg0", run_command=raises_enf).peers()


# --- audit item 3 (unit half): IPv6 through the full URI/service/peer path -------
#
# The netns v6 tunnel proof is in test_wireguard_rootless_netns.py; here the
# data path: the overlay address is a pure function of the key — the same on
# every peer, never carried — and yields a /128 allowed-ips. The vector pins
# the function: a change here is a change to every peer's address at once.


def test_overlay_address_is_derived_from_the_key_and_pinned():
    key = base64.b64encode(bytes(range(32))).decode()
    assert overlay_address(key) == "fd5a:7a7f:9c3e:0:630d:cd29:66c4:3366"
    net = ipaddress.IPv6Network(OVERLAY_PREFIX)
    assert ipaddress.IPv6Address(overlay_address(key)) in net
    assert net.prefixlen == 64  # 64 bits of key hash per address
    _, pub = generate_wireguard_keypair()
    _, pub2 = generate_wireguard_keypair()
    assert overlay_address(pub) == overlay_address(pub)  # deterministic
    assert overlay_address(pub) != overlay_address(pub2)  # one address per key
    with pytest.raises(EnforcementError):
        overlay_address("not-a-key")


def test_overlay_address_survives_uri_service_and_peer_info():
    _, pub = generate_wireguard_keypair()
    uri = build_wireguard_uri(pub)
    info = parse_wireguard_uri(uri)
    assert info.tunnel_ip == overlay_address(pub)
    assert info.allowed_ips == f"{overlay_address(pub)}/128"  # /128: one key, one address
    doc = build_did_document(
        did="did:web:v6.example",
        signing_key=generate_keypair("k256").public_key(),
        extra_services=[build_wireguard_service(pub)],
    )
    assert parse_wireguard_service(doc).allowed_ips == f"{overlay_address(pub)}/128"


def test_check_overlay_support_names_the_sysctl(tmp_path):
    knob = tmp_path / "sys" / "net" / "ipv6" / "conf" / "wg0" / "disable_ipv6"
    knob.parent.mkdir(parents=True)
    knob.write_text("1\n", encoding="utf-8")
    with pytest.raises(EnforcementError, match=r"net\.ipv6\.conf\.wg0\.disable_ipv6=0"):
        check_overlay_support("wg0", proc_root=str(tmp_path))
    knob.write_text("0\n", encoding="utf-8")
    check_overlay_support("wg0", proc_root=str(tmp_path))  # enabled: silent
    check_overlay_support("wg1", proc_root=str(tmp_path))  # not visible: silent
    (tmp_path / "sys" / "net" / "ipv6" / "conf" / "all").mkdir()
    (tmp_path / "sys" / "net" / "ipv6" / "conf" / "all" / "disable_ipv6").write_text(
        "1", encoding="utf-8"
    )
    with pytest.raises(EnforcementError, match=r"net\.ipv6\.conf\.all\.disable_ipv6=0"):
        check_overlay_support("wg1", proc_root=str(tmp_path))


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("10.0.0.1/32,10.0.0.2/32", "10.0.0.1/32,10.0.0.2/32"),
        ("10.0.0.1/32 10.0.0.2/32", "10.0.0.1/32,10.0.0.2/32"),
        ("10.0.0.1/32, 10.0.0.2/32", "10.0.0.1/32,10.0.0.2/32"),
        ("10.0.0.1/32,,10.0.0.2/32,", "10.0.0.1/32,10.0.0.2/32"),
        ("  10.0.0.1/32  ", "10.0.0.1/32"),
        ("10.0.0.1/32\t10.0.0.2/32", "10.0.0.1/32,10.0.0.2/32"),
    ],
)
def test_add_peer_normalizes_allowed_ips(raw, expected):
    sent = {}
    _, pub = generate_wireguard_keypair()

    def capture(argv: list[str]) -> str:
        sent["ips"] = argv[argv.index("allowed-ips") + 1]
        return ""

    WgToolInterface("wg0", run_command=capture).add_peer(pub, raw)
    assert sent["ips"] == expected


# --- cross-impl interop KAT (fictive-kin/wireguard, MIT) -------------------------


def test_x25519_known_answer_cross_impl():
    """Two X25519 private->public pairs generated by PyNaCl (fictive-kin/
    wireguard v1.0.2 test_json.py, MIT). FastATP's cryptography-based
    derivation must reproduce the public key byte-exactly — the interop
    guarantee against any libsodium/PyNaCl-based WireGuard peer."""
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519

    pairs = [
        (
            "9ZFnCUpTWG3/rOLWXr1Yx5nHY6TawlthxoVl9WsPWJk=",
            "clrrtKlXuXnbDXN7nM00fMytLHDzaAGChERA1Pmvqns=",
        ),
        (
            "aJ7VaCMQNg0qIQ5Xa3xYJQpF9OZaWk/PQRFYtHxyWVE=",
            "ZJMdTDweEMnyoSxa88HWulr3NUtkqhldHHNG/Oup9iM=",
        ),
    ]
    for priv_b64, pub_b64 in pairs:
        priv = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64))
        derived = priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        assert base64.b64encode(derived).decode() == pub_b64


# --- audit items 5 & 7: reconciler idempotency, heal, endpoint roaming ----------


async def _reconciler_fixture(interface):
    """A reconciler over an in-memory repo + a single did:web grantee whose
    document advertises a WG identity WITH a (roaming) endpoint."""
    import asyncio  # noqa: F401 - imported by callers' asyncio.run

    _wg_priv, wg_pub = generate_wireguard_keypair()
    did_b = "did:web:grantee.example"
    doc = build_did_document(
        did=did_b,
        signing_key=generate_keypair("k256").public_key(),
        extra_services=[build_wireguard_service(wg_pub, "roamer.example:51820")],
    )

    async def resolver(did: str):
        return doc if did == did_b else None

    from fastatp.authz.reconciler import WireGuardReconciler
    from fastatp.repo.repo import Repo

    rec = WireGuardReconciler(
        await Repo.create("did:web:host.example", generate_keypair("k256")), interface, resolver
    )
    return rec, did_b, wg_pub


async def test_reconcile_is_idempotent():
    """Audit item 5: after a grant, reconcile is a no-op and repeats stay
    no-ops — the _ips_key comparison prevents add_peer churn."""

    from fastatp.authz.wireguard import MemoryWireGuardInterface

    async def run():
        iface = MemoryWireGuardInterface()
        rec, did_b, pub = await _reconciler_fixture(iface)
        await rec.grant(did_b)
        assert (await rec.reconcile()).changed is False
        assert (await rec.reconcile()).changed is False
        assert list(iface.peers()) == [pub]

    await run()


async def test_partial_failure_heals_on_next_reconcile():
    """Audit item 5: grant commits the capability record BEFORE touching the
    interface, so a wg failure (now an EnforcementError, item 6) leaves the
    record but no peer — and the next reconcile adds it. Records first, teeth
    second, heal in the safe direction."""

    from fastatp.authz.wireguard import MemoryWireGuardInterface
    from fastatp.exceptions import EnforcementError

    class FlakyOnce(MemoryWireGuardInterface):
        def __init__(self):
            super().__init__()
            self.calls = 0

        def add_peer(self, pk, ips):
            self.calls += 1
            if self.calls == 1:
                raise EnforcementError("simulated wg set failure")
            super().add_peer(pk, ips)

    async def run():
        iface = FlakyOnce()
        rec, did_b, pub = await _reconciler_fixture(iface)
        with pytest.raises(EnforcementError):
            await rec.grant(did_b)
        assert iface.peers() == {}  # teeth not applied
        report = await rec.reconcile()  # heals
        assert pub in iface.peers()
        assert report.added == [did_b]

    await run()


async def test_endpoint_roaming_never_pinned():
    """Audit item 7: a grantee's published endpoint is informational only.
    allowed-ips is the /128 overlay address derived from the key (the stable
    address the doorman routes on), and the reconciler never sends the
    roaming external endpoint to the interface — WireGuard learns it from
    the handshake."""

    from fastatp.authz.wireguard import MemoryWireGuardInterface, parse_wireguard_service

    async def run():
        iface = MemoryWireGuardInterface()
        rec, did_b, pub = await _reconciler_fixture(iface)
        info = parse_wireguard_service(await rec.resolver(did_b))
        assert info.endpoint == "roamer.example:51820"  # present in the doc
        assert info.allowed_ips == f"{overlay_address(pub)}/128"  # derived from the key only
        await rec.grant(did_b)
        # the interface stores exactly the derived /128 allowed-ips, no endpoint anywhere
        assert iface.peers()[pub] == f"{overlay_address(pub)}/128"

    await run()


# --- shipping study: graceful degradation with no wg binary ---------------------


async def test_graceful_degradation_without_wg_binary():
    """WG enforcement is an optional adapter: with NO `wg` on PATH, the
    package still imports and the whole enforcement API is constructible;
    only the FIRST actual interface call fails, as one clear EnforcementError
    naming the missing capability. Proven in a subprocess with a PATH that
    has no wg (so this holds on any OS / a plain-pip install)."""
    import subprocess
    import sys
    import textwrap

    program = textwrap.dedent(
        """
        import fastatp                       # imports with no wg present
        from fastatp.authz import WgToolInterface
        from fastatp.authz.wireguard import generate_wireguard_keypair
        from fastatp.exceptions import EnforcementError
        iface = WgToolInterface("wg-fastatp")   # construction needs no binary
        _priv, pub = generate_wireguard_keypair()  # key ops are pure-python
        try:
            iface.peers()                    # first real use is where it fails
        except EnforcementError as e:
            assert "wireguard-tools" in str(e), str(e)
            print("OK")
        else:
            raise SystemExit("expected EnforcementError with no wg on PATH")
        """
    )
    # a PATH with no `wg` (an empty dir); keep the venv's site-packages via -S off
    import os
    import tempfile

    with tempfile.TemporaryDirectory() as empty:
        env = dict(os.environ, PATH=empty)
        proc = subprocess.run(
            [sys.executable, "-c", program], capture_output=True, text=True, env=env
        )
    assert proc.returncode == 0, proc.stderr
    assert "OK" in proc.stdout


def test_an_interface_says_its_own_key_and_sends_a_peer_where_it_is_told():
    """ADR 0012: every tunnel to a host is addressed to its interface's one
    key, so the interface is asked for it, and the side that sends the
    first packet is told where to send."""
    from fastatp.authz.wireguard import MemoryWireGuardInterface, generate_wireguard_keypair

    _priv, own = generate_wireguard_keypair()
    _priv, peer = generate_wireguard_keypair()
    calls: list[list[str]] = []

    def runner(argv: list[str]) -> str:
        calls.append(argv)
        if argv[-1] == "public-key":
            return f"{own}\n"
        return f"{peer}\tfd00::2/128\n" if argv[-1] == "allowed-ips" else ""

    wg = WgToolInterface("wg0", run_command=runner, check_overlay=False)
    assert wg.public_key() == own
    wg.set_endpoint(peer, "host.example:51820")
    wg.set_endpoint(peer, "[fd00::1]:51820")
    listed = ["wg", "show", "wg0", "allowed-ips"]
    assert calls == [
        ["wg", "show", "wg0", "public-key"],
        listed,
        ["wg", "set", "wg0", "peer", peer, "endpoint", "host.example:51820"],
        listed,
        ["wg", "set", "wg0", "peer", peer, "endpoint", "[fd00::1]:51820"],
    ]
    # `wg set` would make a peer of a key that is not one, and a peer may
    # shake hands: an endpoint never admits
    with pytest.raises(EnforcementError, match="add it first"):
        wg.set_endpoint(own, "host.example:51820")
    assert calls.pop() == listed
    # an endpoint comes out of a record somebody else signed: anything that
    # is not a host and a port never reaches the tool
    for junk in (
        "host.example",
        "host.example:0",
        "host.example:99999",
        ":51820",
        "a b:1",
        "-x:1 y",
        "[fd00::1:51820",
        "fd00::1:51820",
        "[nonsense]:51820",
    ):
        with pytest.raises(EnforcementError, match="not a WireGuard endpoint"):
            wg.set_endpoint(peer, junk)
    assert len(calls) == 5
    # an interface with no key of its own says so, and one that answers with
    # something that is not a key is not believed
    with pytest.raises(EnforcementError, match="has no private key"):
        WgToolInterface(
            "wg0", run_command=lambda argv: "(none)\n", check_overlay=False
        ).public_key()
    with pytest.raises(FastATPError):
        WgToolInterface("wg0", run_command=lambda argv: "junk\n", check_overlay=False).public_key()

    # the in-memory one is given a key or makes one up, and keeps it
    memory = MemoryWireGuardInterface()
    assert memory.public_key() == memory.public_key() != MemoryWireGuardInterface().public_key()
    assert MemoryWireGuardInterface(public_key=own).public_key() == own
    with pytest.raises(EnforcementError, match="add it first"):
        memory.set_endpoint(peer, "host.example:51820")
    memory.add_peer(peer, "fd00::2/128")
    memory.set_endpoint(peer, "host.example:51820")
    assert memory.endpoints() == {peer: "host.example:51820"}
    memory.remove_peer(peer)
    assert memory.endpoints() == {}
