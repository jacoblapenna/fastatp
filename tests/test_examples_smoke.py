"""Smoke runs for the examples no other test exercises.

Examples are how people learn the library, so they must not rot silently.
These checks only assert that each example runs to completion (exit 0); what
an example demonstrates is its own business, not a test expectation.

Already covered elsewhere: board_rendezvous (test_board_rendezvous),
hosted_peer (test_hosted_peer_e2e), the bluesky_peer pipeline
(test_bluesky_peer_pipeline) and sensorthings_interop
(test_sensorthings_interop).

Nothing here touches the network or needs root: every example below is
self-contained by design.
"""

import contextlib
import http.server
import json
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

import httpx
import pytest

from tests._ports import free_port
from tests.conftest import REPO_ROOT

EXAMPLES = REPO_ROOT / "examples"

# self-contained scripts: `python examples/<name>.py` with no arguments
STANDALONE = ["two_peers.py", "workorder.py", "wireguard_authz.py"]


@pytest.mark.parametrize("script", STANDALONE)
def test_standalone_example_runs(script, tmp_path):
    # run from an empty directory so an example can't lean on the repo's cwd
    proc = subprocess.run(
        [sys.executable, str(EXAMPLES / script)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, f"{script} exited {proc.returncode}:\n{proc.stderr[-2000:]}"


def test_signup_recipe_is_valid_javascript():
    """signup.example.js is a recipe, not a runnable module: it needs a real
    OAuth sign-in at the user's own host, so it can't run here. Node's syntax
    check at least keeps it from rotting into invalid JavaScript."""
    node = shutil.which("node")
    # fail, never skip: the check is cheap and node is on every CI runner
    assert node, "node not found on PATH (needed to syntax-check the JS recipe)"
    proc = subprocess.run(
        [node, "--check", str(EXAMPLES / "bluesky_signup" / "signup.example.js")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr


# ---- the operator runbook: bluesky_peer + hygiene, end to end, offline ----

DOMAIN = "alice.example.com"
PDS = "https://peer.example.com"


def _run_example(path, *args, cwd):
    # plain `python <script>` (not -I): the bluesky_peer scripts import their
    # sibling records.py from the script's own directory, as a user's run does
    proc = subprocess.run(
        [sys.executable, str(EXAMPLES / path), *map(str, args)],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return proc


def _ok(proc, what):
    assert proc.returncode == 0, f"{what} exited {proc.returncode}:\n{proc.stderr[-2000:]}"
    return proc.stdout


def _rotation_pen(bootstrap_stdout: str) -> str:
    """bootstrap_identity.py prints the rotation pen once, on the line after
    its 'ROTATION PEN' banner, so the operator can store it cold; rotate.py
    and recover.py print the next one the same way."""
    lines = bootstrap_stdout.splitlines()
    i = next(n for n, line in enumerate(lines) if "ROTATION PEN" in line)
    pen = lines[i + 1].strip()
    assert re.fullmatch(r"[0-9a-f]{64}", pen), f"unexpected pen line: {pen!r}"
    return pen


@contextlib.contextmanager
def _peer_running(state, cwd, *args):
    """peer.py as its operator runs it, until the block ends. Gives its public
    URL and its intake's, once both answer."""
    port, intake = free_port(), free_port()
    log = cwd / f"peer-{port}.log"
    with log.open("w") as out:
        proc = subprocess.Popen(
            [
                sys.executable,
                str(EXAMPLES / "bluesky_peer/peer.py"),
                *("--domain", DOMAIN, "--state", str(state)),
                *("--port", str(port), "--intake-port", str(intake)),
                *map(str, args),
            ],
            cwd=cwd,
            stdout=out,
            stderr=subprocess.STDOUT,
        )
    urls = [f"http://127.0.0.1:{port}", f"http://127.0.0.1:{intake}"]
    try:
        deadline = time.monotonic() + 30
        for url in urls if {"--device", "--hub"} & set(args) else urls[:1]:
            while True:
                try:
                    httpx.get(url, timeout=2)  # any answer means it is up
                    break
                except httpx.TransportError:
                    if proc.poll() is not None or time.monotonic() > deadline:
                        pytest.fail(f"peer.py never served (rc={proc.poll()}):\n{log.read_text()}")
                    time.sleep(0.05)
        yield proc, *urls
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def _published(url: str, collection: str, rkey: str, saying: str) -> bool:
    """Whether the public repo proves it holds a record there saying so."""
    where = {"did": f"did:web:{DOMAIN}", "collection": collection, "rkey": rkey}
    r = httpx.get(f"{url}/xrpc/com.atproto.sync.getRecord", params=where, timeout=5)
    r.raise_for_status()
    return saying.encode() in r.content


def test_operator_runbook(tmp_path):
    """Mint an identity, post from a device, back up (no pen goes in), restore into a
    fresh state dir, recover a new signing pen there with the rotation pen,
    post under it, then rotate routinely with the next pen. A wrong rotation
    pen is refused without changing anything."""
    state, static = tmp_path / "state", tmp_path / "static"
    out = _ok(
        _run_example(
            "bluesky_peer/bootstrap_identity.py",
            "--domain",
            DOMAIN,
            "--pds",
            PDS,
            "--state",
            state,
            "--out",
            static,
            cwd=tmp_path,
        ),
        "bootstrap_identity",
    )
    pen_file = tmp_path / "pen.hex"
    pen_file.write_text(_rotation_pen(out) + "\n")
    pen_file.chmod(0o600)

    device = ("bluesky_peer/device.py", "--state", tmp_path / "laptop")
    out = _ok(_run_example(*device, "init", cwd=tmp_path), "device init")
    laptop = "laptop=" + out.split()[-1]

    def post_from_the_laptop(home, text):
        """Start the peer on ``home``, post, take a second post back."""
        with _peer_running(home, tmp_path, "--device", laptop) as (_, url, intake):
            to = (*device, "--peer", intake)
            said = _ok(_run_example(*to, "post", text, "--lang", "en", cwd=tmp_path), "post")
            kept = said.split()[-1]
            assert _published(url, "app.bsky.feed.post", kept, text)
            said = _ok(_run_example(*to, "post", "a mistake", cwd=tmp_path), "post")
            _ok(_run_example(*to, "delete", said.split()[-1], cwd=tmp_path), "delete")
            for old in earlier:  # the peer still knows whose they were
                _ok(_run_example(*to, "delete", old, cwd=tmp_path), "delete an earlier post")
            earlier[:] = [kept]

    earlier: list[str] = []
    post_from_the_laptop(state, "hi")
    _ok(
        _run_example(
            "hygiene/backup.py", "--state", state, "--dest", tmp_path / "bk", cwd=tmp_path
        ),
        "backup",
    )
    assert not (tmp_path / "bk" / "signing.key").exists(), "a backup carried the pen"

    restored = tmp_path / "restored"
    out = _ok(
        _run_example(
            "hygiene/restore.py", "--backup", tmp_path / "bk", "--state", restored, cwd=tmp_path
        ),
        "restore",
    )
    assert "recover.py" in out and not (restored / "signing.key").exists()

    recover = ("hygiene/recover.py", "--state", restored, "--pds", PDS)
    wrong = tmp_path / "wrong.hex"
    wrong.write_text("11" * 32 + "\n")
    refused = _run_example(*recover, "--out", tmp_path / "s-bad", "--pen-file", wrong, cwd=tmp_path)
    assert refused.returncode != 0, "recover accepted a pen that is not a rotationKey"
    assert "nothing changed" in (refused.stdout + refused.stderr)
    assert not (restored / "signing.key").exists()

    out = _ok(
        _run_example(*recover, "--out", tmp_path / "s2", "--pen-file", pen_file, cwd=tmp_path),
        "recover",
    )
    assert (restored / "signing.key").exists(), "recover wrote no new pen"
    post_from_the_laptop(restored, "after recovery")

    # the pen recover.py printed is the next rotation pen; the one it took is spent
    pen_file.write_text(_rotation_pen(out) + "\n")
    rotate = ("hygiene/rotate.py", "--state", restored, "--pds", PDS)
    key_before = (restored / "signing.key").read_bytes()
    _ok(
        _run_example(*rotate, "--out", tmp_path / "s3", "--pen-file", pen_file, cwd=tmp_path),
        "rotate",
    )
    assert (restored / "signing.key").read_bytes() != key_before, "signing pen did not change"
    post_from_the_laptop(restored, "after rotation")


def test_a_post_through_the_hub(tmp_path):
    """The guide's private hub, as real processes: the peer is given the hub's
    DID and no device's, and the laptop pushes to the hub."""
    state = tmp_path / "state"
    mint = ("bluesky_peer/bootstrap_identity.py", "--domain", DOMAIN, "--state", state)
    _ok(_run_example(*mint, cwd=tmp_path), "bootstrap_identity")
    did = {}
    for name in ("hub", "laptop"):
        init = ("bluesky_peer/device.py", "--state", tmp_path / name, "init")
        did[name] = _ok(_run_example(*init, cwd=tmp_path), f"{name} init").split()[-1]
    port = free_port()
    hub_at = f"http://127.0.0.1:{port}"
    # the peer first: it finds the hub when the hub is there
    with _peer_running(state, tmp_path, "--hub", did["hub"], "--hub-at", hub_at) as (_, url, to):
        hub = subprocess.Popen(
            [
                *(sys.executable, str(EXAMPLES / "bluesky_peer/hub.py")),
                *("--state", str(tmp_path / "hub"), "--device", f"laptop={did['laptop']}"),
                *("--port", str(port), "--peer", to),
            ],
            cwd=tmp_path,
        )
        try:
            post = ("bluesky_peer/device.py", "--state", tmp_path / "laptop", "--peer", hub_at)
            deadline = time.monotonic() + 30
            while (said := _run_example(*post, "post", "hi", cwd=tmp_path)).returncode:
                assert time.monotonic() < deadline, said.stderr
                time.sleep(0.2)
            assert _published(url, "app.bsky.feed.post", said.stdout.split()[-1], "hi")
        finally:
            hub.terminate()
            hub.wait(timeout=10)


def _stored_head(state, did: str) -> str:
    """The identity's durable head: in its sqlite, beside the blocks."""
    import asyncio

    from fastatp.repo.head import SqliteHeadStore

    head = asyncio.run(SqliteHeadStore(state / "blocks.sqlite").load(did))
    assert head is not None
    return head.cid.encode()


@pytest.mark.skipif(not hasattr(signal, "SIGHUP"), reason="the peer is told with SIGHUP")
def test_peer_serves_the_repo(tmp_path):
    """peer.py is a long-running server: start it, read the repo head over
    the sync API, have it publish a profile, stop it."""
    state = tmp_path / "state"
    _ok(
        _run_example(
            "bluesky_peer/bootstrap_identity.py",
            "--domain",
            DOMAIN,
            "--pds",
            PDS,
            "--state",
            state,
            "--out",
            tmp_path / "static",
            cwd=tmp_path,
        ),
        "bootstrap_identity",
    )
    head = _stored_head(state, f"did:web:{DOMAIN}")

    profile = tmp_path / "profile.json"
    profile.write_text(json.dumps({"name": "Alice", "bio": "hello"}))
    with _peer_running(state, tmp_path, "--profile", profile) as (proc, url, intake):
        r = httpx.get(
            f"{url}/xrpc/com.atproto.sync.getLatestCommit",
            params={"did": f"did:web:{DOMAIN}"},
            timeout=5,
        )
        assert r.status_code == 200, r.text
        assert r.json()["cid"] == head
        # with no device there is no intake, and it is never on the public port
        with pytest.raises(httpx.TransportError):
            httpx.post(f"{intake}/post", timeout=2)
        assert httpx.post(f"{url}/post", timeout=2).status_code in (404, 405)

        # the profile is published when the running peer is told to, not before
        proc.send_signal(signal.SIGHUP)
        deadline = time.monotonic() + 10
        while _stored_head(state, f"did:web:{DOMAIN}") == head:
            assert time.monotonic() < deadline, "SIGHUP published nothing"
            time.sleep(0.05)
        assert _published(url, "app.bsky.actor.profile", "self", "Alice")
        assert _published(url, "chat.bsky.actor.declaration", "self", "allowIncoming")


def test_request_crawl_posts_to_the_chosen_relay(tmp_path):
    """request_crawl.py has no default relay (the anti-registry rule): it
    contacts exactly the one you name. Name a stand-in on loopback and check
    it received the requestCrawl, so nothing reaches a real relay."""
    received = []

    class Relay(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("content-length", 0)))
            received.append((self.path, json.loads(body)))
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Relay)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        relay = f"http://127.0.0.1:{server.server_address[1]}"
        _ok(
            _run_example(
                "bluesky_peer/request_crawl.py",
                "--relay",
                relay,
                "--hostname",
                "peer.example.com",
                cwd=tmp_path,
            ),
            "request_crawl",
        )
    finally:
        server.shutdown()
        server.server_close()
    assert received == [("/xrpc/com.atproto.sync.requestCrawl", {"hostname": "peer.example.com"})]
