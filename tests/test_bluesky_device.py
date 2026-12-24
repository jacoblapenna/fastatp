"""The bluesky_peer example, offline: a post a device signs reaches whoever
reads the public firehose, and nothing else pushed to the peer does."""

import asyncio
import subprocess
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
import uvicorn
import websockets

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "examples"))

from bluesky_peer import records  # noqa: E402
from bluesky_peer.device import Device, read_post  # noqa: E402
from bluesky_peer.hub import build_hub  # noqa: E402
from bluesky_peer.intake import TAKE_BACK_PATH, WRITE_PATH, Intake  # noqa: E402
from bluesky_peer.peer import build_server, delegate, publish_profile  # noqa: E402

from fastatp import Identity, build_did_document  # noqa: E402
from fastatp.authz import Delegation  # noqa: E402
from fastatp.did.document import Service  # noqa: E402
from fastatp.repo.sync import RepoMirror  # noqa: E402
from fastatp.server.peer_server import FIREHOSE_PATH  # noqa: E402
from fastatp.tid import generate_tid  # noqa: E402

DOMAIN = "alice.device.test"
POST = records.Post.nsid


@asynccontextmanager
async def _serving(app):
    server = uvicorn.Server(uvicorn.Config(app, port=0, log_level="error", lifespan="off"))
    task = asyncio.create_task(server.serve())
    while not server.started:
        if task.done():
            task.result()
        await asyncio.sleep(0.01)
    try:
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        await task


class _Setup:
    """The peer with its two ports up, and one device."""

    async def device(self, name: str) -> Device:
        identity = await Identity.bootstrap(state_dir=self.folder / name)
        return Device(identity, self.pushes)

    async def push(self, proof: bytes, path: str = WRITE_PATH) -> tuple[int, str]:
        async with httpx.AsyncClient() as client:
            r = await client.post(self.pushes + path, content=proof)
        return r.status_code, r.text

    def held(self, rkey: str):
        return self.server.repo.get_record(POST, rkey)


@pytest.fixture
async def up(tmp_path):
    setup = _Setup()
    setup.folder = tmp_path
    identity, setup.server = await build_server(DOMAIN, tmp_path / "state", mint=True)
    setup.document = build_did_document(
        did=identity.did, signing_key=identity.signing_key.public_key()
    )
    intake = Intake(setup.server, tmp_path / "state")
    async with _serving(setup.server.app) as setup.url, _serving(intake.app) as setup.pushes:
        setup.laptop = await setup.device("laptop")
        await delegate(setup.server, {"laptop": setup.laptop.repo.did})
        yield setup


async def test_a_devices_post_reaches_a_reader_of_the_public_firehose(up):
    async def resolver(did):
        return up.document if did == up.document.id else None

    mirror = RepoMirror(up.document.id, resolver=resolver)
    url = up.url.replace("http", "ws") + FIREHOSE_PATH + "?cursor=0"
    async with websockets.connect(url) as relay, asyncio.timeout(10):
        rkey = await up.laptop.post("hello https://example.com.", langs=["en"])
        while mirror.get_record(POST, rkey) is None:
            await mirror.handle_frame(await relay.recv())
        seen = mirror.get_record(POST, rkey)
        # the same record under the same key, now in the account's own repo
        assert seen == up.laptop.repo.get_record(POST, rkey)
        assert seen["langs"] == ["en"]
        assert seen["facets"][0]["features"][0]["uri"] == "https://example.com"

        await up.laptop.take_back(rkey)
        while mirror.get_record(POST, rkey) is not None:
            await mirror.handle_frame(await relay.recv())


async def test_a_reply_names_what_it_answers_and_the_conversation(up):
    async def resolver(did):
        if did != up.document.id:
            return None
        # where its repo is served is a port of this machine here, which no
        # document that is checked may name
        document = up.document.model_copy(deep=True)
        document.service = [Service.model_construct(id="#atproto_pds", service_endpoint=up.url)]
        return document

    first = await up.laptop.post("the first")
    at = f"at://{up.document.id}/{POST}/"
    answer = records.answer_to(*await read_post(at + first, resolver))
    assert answer["root"] == answer["parent"]
    assert answer["root"]["uri"] == at + first
    second = await up.laptop.post("the second", reply=answer)

    page = f"https://bsky.app/profile/{up.document.id}/post/{second}"
    deeper = records.answer_to(*await read_post(page, resolver))
    assert deeper["root"] == answer["root"]
    assert deeper["parent"]["uri"] == at + second
    third = await up.laptop.post("the third", reply=deeper)
    assert up.held(third)["reply"] == deeper


async def test_a_post_is_not_read_in_the_clear_from_another_machine(up):
    async def resolver(did):
        document = up.document.model_copy(deep=True)
        there = Service.model_construct(id="#atproto_pds", service_endpoint="http://pds.example")
        document.service = [there]
        return document

    with pytest.raises(ValueError, match="not https"):
        await read_post(f"at://{up.document.id}/{POST}/{generate_tid()}", resolver)


async def test_a_stranger_is_refused_and_so_is_a_device_that_was_removed(up):
    stranger = await up.device("stranger")
    with pytest.raises(httpx.HTTPStatusError) as no:
        await stranger.post("let me in")
    assert no.value.response.status_code == 403
    # it was refused, so the device keeps no copy of it either
    assert stranger.repo.list_records(POST) == []

    await delegate(up.server, {})
    with pytest.raises(httpx.HTTPStatusError):
        await up.laptop.post("am I still here?")
    assert up.server.repo.list_records(POST) == []


async def test_a_post_that_was_taken_back_stays_gone(up):
    rkey = await up.laptop.post("oh no")
    written = up.laptop.repo.prove(POST, rkey)
    # pushed again while it is there, nothing changes
    assert await up.push(written) == (200, "written already")
    await up.laptop.take_back(rkey)
    assert up.held(rkey) is None

    # the first proof is still sound, and is not acted on twice
    assert await up.push(written) == (403, "that post was taken back")
    assert up.held(rkey) is None
    # taking it back again is no error, so a device may always ask again
    await up.laptop.take_back(rkey)


async def test_a_post_noted_and_never_written_is_written_when_pushed_again(up):
    rkey = await up.laptop.post("half way")
    # as if the peer had stopped between its note and the write
    await up.server.delete_record(POST, rkey)
    assert await up.push(up.laptop.repo.prove(POST, rkey)) == (200, "written")
    assert up.held(rkey) is not None


async def test_only_the_device_that_wrote_a_post_can_take_it_back(up):
    phone = await up.device("phone")
    await delegate(up.server, {"laptop": up.laptop.repo.did, "phone": phone.repo.did})
    before = up.laptop.repo
    rkey = generate_tid()
    not_yet = before.prove_absent(POST, rkey)
    await before.put_record(POST, rkey, records.post("mine"))
    assert await up.push(before.prove(POST, rkey)) == (200, "written")

    where = f"{TAKE_BACK_PATH}?rkey={rkey}"
    # true of the phone's repo, which never held it, and it says nothing
    await phone.repo.put_record(POST, generate_tid(), records.post("a newer commit"))
    no = (403, "no post was written there for this device")
    assert await up.push(phone.repo.prove_absent(POST, rkey), where) == no
    # and true of the laptop's own, before it wrote the post
    assert await up.push(not_yet, where) == (403, "that proof is older than the post")
    # nor may the phone write over it
    await phone.repo.put_record(POST, rkey, records.post("no, mine"))
    assert await up.push(phone.repo.prove(POST, rkey)) == (403, "that key is taken")
    assert up.held(rkey)["text"] == "mine"


async def test_a_device_may_ask_for_a_plain_post_and_nothing_else(up):
    repo = (await Identity.bootstrap(state_dir=up.folder / "bold")).repo
    await delegate(up.server, {"bold": repo.did})
    honest = records.post("see https://example.com")
    lying = {**honest, "facets": [dict(honest["facets"][0])]}
    lying["facets"][0]["features"] = [
        {"$type": "app.bsky.richtext.facet#link", "uri": "https://evil.example"}
    ]
    asked = [
        (records.PROFILE, "self", records.profile("Mallory")),
        ("app.bsky.graph.follow", generate_tid(), records.follow(repo.did)),
        ("com.example.elsewhere", generate_tid(), honest),
        (POST, "not-a-tid", honest),
        (POST, generate_tid(), records.post("  ")),
        (POST, generate_tid(), records.post("x" * 301)),
        (POST, generate_tid(), lying),
        (POST, generate_tid(), {**honest, "labels": {"$type": "com.example.labels"}}),
    ]
    # a field nobody reads, inside the reply, where a reader may not look
    ref = {"uri": f"at://{repo.did}/{POST}/{generate_tid()}", "cid": str(repo.commit_cid)}
    for reply in (
        {"root": ref, "parent": ref, "more": "x"},
        {"root": {**ref, "more": "x"}, "parent": ref},
    ):
        asked.append((POST, generate_tid(), records.post("hidden", reply=reply)))
    head = up.server.repo.rev
    for collection, rkey, record in asked:
        await repo.put_record(collection, rkey, record)
        status, why = await up.push(repo.prove(collection, rkey))
        assert status in (400, 403), (collection, rkey, why)
    assert (await up.push(b"not a proof"))[0] == 400
    assert (await up.push(b"x" * ((1 << 20) + 1)))[0] == 413
    assert up.server.repo.rev == head, "something refused was written"
    async with httpx.AsyncClient() as client:
        assert (await client.get(up.pushes + WRITE_PATH)).status_code == 405


async def _until(true):
    async with asyncio.timeout(10):
        while not await true():
            await asyncio.sleep(0.02)


async def test_with_a_hub_the_public_repo_names_the_hub_and_no_device(up):
    hub_state = up.folder / "hub"
    hub_did = (await Identity.bootstrap(state_dir=hub_state)).did
    peer = Intake(up.server, up.folder / "state", hub=hub_did)
    laptop, me = up.laptop, up.server.repo.did
    async with _serving(peer.app) as intake:
        hub = await build_hub(hub_state, {"laptop": laptop.repo.did}, intake)
        async with _serving(hub.app) as hub_at:
            await delegate(up.server, {"hub": hub_did}, served_at=hub_at)
            await peer.trust.follow_delegates()
            try:
                await _until(lambda: peer.trust.speaks_for(laptop.repo.did, me))
                # all the public repo says of it: the hub, at an address on this machine
                named = up.server.repo.list_records(Delegation.nsid)
                assert [name for name, _ in named] == ["hub"]
                public = up.server.repo.get_record(Delegation.nsid, "hub")
                assert (public["subject"], public["servedAt"]) == (hub_did, hub_at)
                assert laptop.repo.did.encode() not in up.server.repo.export_car()

                laptop.peer = hub_at
                rkey = await laptop.post("through the hub")
                assert up.held(rkey) == laptop.repo.get_record(POST, rkey)
                await laptop.take_back(rkey)
                assert up.held(rkey) is None
                # what the peer refuses, the device hears refused
                await laptop.repo.put_record(POST, rkey, records.post("again"))
                up.pushes = hub_at
                again = await up.push(laptop.repo.prove(POST, rkey))
                assert again == (403, "that post was taken back")

                stranger = await up.device("stranger")
                await stranger.repo.put_record(POST, rkey, records.post("let me in"))
                status, why = await up.push(stranger.repo.prove(POST, rkey))
                assert status == 403 and "not a device of this hub" in why
                # the hub's key vouches for devices, and cannot post
                hubs = (await Identity.bootstrap(state_dir=up.folder / "copy")).repo
                posing = Intake(up.server, up.folder / "state", hub=hubs.did)
                await hubs.put_record(POST, generate_tid(), records.post("I am the hub"))
                key, _ = hubs.list_records(POST)[0]
                await delegate(up.server, {"hub": hubs.did})
                async with _serving(posing.app) as up.pushes:
                    status, why = await up.push(hubs.prove(POST, key))
                assert status == 403 and "not a device of this peer" in why
                await delegate(up.server, {"hub": hub_did}, served_at=hub_at)
                await _until(lambda: peer.trust.speaks_for(laptop.repo.did, me))

                # taken off the hub, a device is refused, and the public repo never moved
                before = up.server.repo.rev
                await delegate(hub.trust.server, {})
                with pytest.raises(httpx.HTTPStatusError):
                    await laptop.post("am I still here?")
                gone = await _gone(peer.trust, laptop.repo.did, me)
                assert gone and up.server.repo.rev == before
            finally:
                await peer.trust.aclose()


async def _gone(trust, did, me) -> bool:
    async def refused():
        return not await trust.speaks_for(did, me)

    await _until(refused)
    return True


async def test_a_post_is_kept_when_the_hub_cannot_reach_the_peer(up):
    hub_state = up.folder / "hub"
    await Identity.bootstrap(state_dir=hub_state)
    hub = await build_hub(hub_state, {"laptop": up.laptop.repo.did}, "http://127.0.0.1:1")
    async with _serving(hub.app) as up.laptop.peer:
        with pytest.raises(RuntimeError, match="It may be public"):
            await up.laptop.post("anyone there?")
    assert len(up.laptop.repo.list_records(POST)) == 1


async def test_the_public_port_takes_no_proof(up):
    rkey = generate_tid()
    await up.laptop.repo.put_record(POST, rkey, records.post("wrong door"))
    async with httpx.AsyncClient() as client:
        r = await client.post(up.url + WRITE_PATH, content=up.laptop.repo.prove(POST, rkey))
    assert r.status_code in (404, 405)
    assert up.held(rkey) is None


async def test_the_profile_is_what_the_file_says(up):
    file = up.folder / "profile.json"
    picture = up.folder / "me.png"
    picture.write_bytes(b"\x89PNG picture")
    file.write_text('{"name": "Alice", "bio": "hi", "avatar": "me.png"}')
    assert await publish_profile(up.server, file)
    said = up.server.repo.get_record(records.PROFILE, "self")
    assert said["displayName"] == "Alice" and said["avatar"]["mimeType"] == "image/png"
    assert up.server.repo.get_record(records.MESSAGES, "self")["allowIncoming"] == "none"
    assert not await publish_profile(up.server, file)  # it says so already

    picture.write_bytes(b"\x89PNG eXIf taken at home")
    with pytest.raises(ValueError, match="strip it"):
        await publish_profile(up.server, file)
    assert up.server.repo.get_record(records.PROFILE, "self") == said


@pytest.mark.parametrize(
    ("text", "marked"),
    [
        ("no link", []),
        ("see https://example.com.", ["https://example.com"]),
        (
            "(https://example.com/a_(b)) and http://b.example/?q=1!",
            ["https://example.com/a_(b)", "http://b.example/?q=1"],
        ),
        ("héllo 🦆 https://example.com/é", ["https://example.com/é"]),
        ("xhttps://example.com https://", []),
        (
            "[https://example.com] {https://b.example/a[1]}",
            ["https://example.com", "https://b.example/a[1]"],
        ),
    ],
)
def test_links_are_marked_by_their_bytes(text, marked):
    facets = records.links(text)
    assert [f["features"][0]["uri"] for f in facets] == marked
    for facet, uri in zip(facets, marked, strict=True):
        at = facet["index"]
        assert text.encode()[at["byteStart"] : at["byteEnd"]].decode() == uri


def test_a_restore_does_not_keep_the_ledger_of_the_repo_it_replaces(tmp_path):
    backup, state = tmp_path / "backup", tmp_path / "state"
    for folder in (backup, state):
        folder.mkdir()
        (folder / "identity.json").write_text("{}")
    (state / "devices.sqlite").write_bytes(b"another repo's")
    script = REPO_ROOT / "examples/hygiene/restore.py"
    told = [sys.executable, script, "--backup", backup, "--state", state, "--force"]
    subprocess.run(told, check=True, capture_output=True, timeout=60)
    assert not (state / "devices.sqlite").exists()
