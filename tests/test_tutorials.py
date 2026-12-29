"""The tutorials are the repo's: their guides quote the lab's files, and the
conductor plays the guides as scores. Both must hold without Docker."""

import importlib.util
import re
import sys
from itertools import pairwise
from pathlib import Path

import pytest

TUTORIALS = Path(__file__).resolve().parent.parent / "tutorials"
TOOLS = TUTORIALS / "tools"

# The source archive leaves tutorials/ out, so from an sdist there is nothing to check.
pytestmark = pytest.mark.skipif(
    not TUTORIALS.exists(), reason="tutorials/ is the repo's, not the sdist's"
)


def _tool(name: str):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# Every guide, and how many lab files it quotes in full. CI plays each one
# (the tutorial job in .github/workflows/test.yml has the same list). The
# opener quotes none and names the ones PEER does. The next five are the parts
# of Getting Started, in order: a part quotes the files it adds, and names the
# ones an earlier part already quoted.
STARTED = ("PEER.md", "FOLLOWER.md", "ROTATION.md", "PRIVATE.md", "ADMISSION.md")
GUIDES = {
    "SIGNED_NOTE.md": 0,
    "PEER.md": 7,
    "FOLLOWER.md": 1,
    "ROTATION.md": 2,
    "PRIVATE.md": 1,
    "ADMISSION.md": 0,
    "CONDUCTOR_AND_ORCHESTRA.md": 4,
    "HOOT.md": 8,
    "GEESE.md": 1,
}

# The most words a key concept's card may hold; aim for about 80
CARD_WORDS = 100

# The steps the headless play holds to an outcome: a command that must end as
# the guide says, a reboot that must come back, a committed record whose
# members must answer (or stay silent), a viewer's turn in the app that must
# end with the request it names. A chapter is one of these or more.
OUTCOMES = ("run", "restart", "commit", "you")


@pytest.mark.parametrize("guide", GUIDES)
def test_a_guide_quotes_the_lab_files_exactly(guide):
    """`### \\`name.py\\`` sections show lab/name.py in full. When the lab
    changes, `python tutorials/tools/md_embed.py --write <guide>` updates the
    page; this is what makes the prose and the code one thing."""
    md_embed = _tool("md_embed")
    drifted = md_embed.sync(TUTORIALS / guide, TUTORIALS / "lab", write=False)
    assert drifted == [], f"{guide} differs from lab/ in: {drifted} (run md_embed.py --write)"
    assert (
        len(md_embed.embedded_blocks((TUTORIALS / guide).read_text(encoding="utf-8")))
        >= GUIDES[guide]
    )


@pytest.mark.parametrize("guide", GUIDES)
def test_a_guide_is_a_playable_score(guide):
    """What every guide's score keeps, whatever it teaches: the words first, a
    question every handful of presses answered by the next step, pictures
    that exist and fit, code cues that point at real lines, and chapters that
    each do something on the machines the headless play holds to an outcome."""
    md_manifest = _tool("md_manifest")
    score = md_manifest.parse((TUTORIALS / guide).read_text(encoding="utf-8"))
    steps = score["steps"]
    kinds = [s["kind"] for s in steps]
    # a cast the lab has, each machine running a program the lab has
    lab = TUTORIALS / "lab"
    known = (
        re.search(r'^MACHINES="([^"]+)"', (lab / "lab.sh").read_text(encoding="utf-8"), re.M)
        .group(1)
        .split()
    )
    assert score["machines"] and set(score["machines"]) <= set(known)
    assert all((lab / program).is_file() for program in score["peers"].values())
    assert steps[0]["kind"] == "chapter" and steps[0]["number"] == 1
    # prose for the person at a terminal is not a caption on the screen
    captions = [s["text"] for s in steps if s["kind"] == "say"]
    assert not any("Ctrl-C" in c or "second terminal" in c or "<!--" in c for c in captions)
    assert not any("\n\n" in c for c in captions)
    # the words come first: a viewer who only pressed Start meets the handful
    # the first chapter needs before anything acts on the machines; every other
    # word is in the glossary, a hover away
    concepts = [s for s in steps if s["kind"] == "concept"]
    assert concepts[0]["title"].startswith("the words in this guide")
    assert 4 <= concepts[0]["body"].count("\n- **") + 1 <= 8
    # (a setup command is not shown: it only puts the machines where an
    # earlier guide left them)
    acts = next(i for i, s in enumerate(steps) if s["kind"] in OUTCOMES and not s.get("setup"))
    assert kinds.index("concept") < acts
    # chapters played by number, each with its card's words, a key concept,
    # and something the play checks
    assert [c["number"] for c in score["chapters"]] == list(range(1, len(score["chapters"]) + 1))
    assert all(c["blurb"] and c["concepts"] for c in score["chapters"])
    starts = [c["start"] for c in score["chapters"]] + [len(steps)]
    for a, b in pairwise(starts):
        assert any(s["kind"] in OUTCOMES and not s.get("setup") for s in steps[a:b]), steps[a][
            "title"
        ]
    # a card holds one idea: past this it wants splitting, or its detail wants docs/
    long = {c["title"]: n for c in concepts if (n := len(c["body"].split())) > CARD_WORDS}
    assert not long, long
    # the pictures under the key concepts are the guide's own images, exist, and fit
    named = [s["sketch"] for s in concepts if "sketch" in s]
    assert named and len(set(named)) == len(named)
    sketch_check = _tool("sketch_check")
    for path in score["images"]:
        assert score["images"][path]["alt"] and (TUTORIALS / path).is_file()
        assert sketch_check.overruns(str(TUTORIALS / path)) == []
    # a question every handful of presses, answered by what is shown next:
    # something on the machines or a key concept, never told by a caption
    asks = [i for i, s in enumerate(steps) if s["kind"] == "ask"]
    presses = [i for i, s in enumerate(steps) if md_manifest.visible(s)]
    gaps = [presses.index(b) - presses.index(a) for a, b in pairwise(asks)]
    assert asks and max(gaps, default=0) <= 14, gaps
    for i in asks:
        assert "?" in steps[i]["text"]
        following = next(
            s for s in steps[i + 1 :] if s["kind"] in (*OUTCOMES, "say", "concept", "ask")
        )
        assert following["kind"] in (*OUTCOMES, "concept"), steps[i]["text"]
    # every lab file is known, with the guide's line on what it is for, and a
    # code cue names a file the guide shows, at a line that is in it
    assert score["files"] and all(f["gloss"] and f["text"] for f in score["files"].values())
    for s in steps:
        if code := s.get("code"):
            assert code["file"] in score["files"]
            assert code["focus"] in score["files"][code["file"]]["text"]


def _started() -> dict[str, dict]:
    md_manifest = _tool("md_manifest")
    return {
        name.removesuffix(".md"): md_manifest.parse((TUTORIALS / name).read_text(encoding="utf-8"))
        for name in STARTED
    }


def test_getting_started_is_five_playable_scores():
    """Getting Started is five short guides, each a score of its own: every
    ./lab.sh line is a step for one of its cast, and the directives parse."""
    parts = _started()
    assert [(n, [c["title"] for c in p["chapters"]]) for n, p in parts.items()] == [
        ("PEER", ["An identity of its own", "A signed record", "Inside the repo"]),
        ("FOLLOWER", ["Checkpoint, then tail", "A delete, a reboot, and the wire"]),
        ("ROTATION", ["Two keys", "A new pen"]),
        ("PRIVATE", ["Public, and absent", "Bob pairs, and knocks"]),
        ("ADMISSION", ["Alice admits bob", "Through the tunnel", "Eviction, and the wire"]),
    ]
    for name, score in parts.items():
        cast = ["alice", "bob"] if name == "ROTATION" else ["alice", "bob", "eve"]
        assert score["machines"] == cast, name
        assert set(score["peers"].values()) == {"peer.py"}, name  # the plain peer
        assert all(c["commands"] for c in score["chapters"]), name
        # a short guide: a sitting, not an afternoon
        assert sum(c["presses"] for c in score["chapters"]) <= 65, name
        captions = " ".join(s["text"] for s in score["steps"] if s["kind"] == "say")
        assert "Your rkey will differ" not in captions
        # a caption can point at what it talks about
        assert any(s.get("point") for s in score["steps"] if s["kind"] == "say"), name
    every = [s for p in parts.values() for s in p["steps"]]
    assert sum(1 for s in every if s["kind"] == "run") > 45
    assert {s["machine"] for s in every if s["kind"] == "run"} == {"alice", "bob", "eve"}
    assert sum(1 for s in every if s["kind"] == "ask") >= 28
    assert sum(1 for s in every if s["kind"] == "concept" and "sketch" in s) >= 16
    # the channel's DID and alice's tunnel address, wherever a command needs them
    for name in ("PRIVATE", "ADMISSION"):
        assert {s["capture"] for s in parts[name]["steps"] if "capture" in s} == {"CH", "AT"}

    # a part quotes the files it adds, and still knows the ones it only runs
    assert {n: set(p["files"]) for n, p in parts.items()} == {
        "PEER": {
            "lexicons.py",
            "dids.py",
            "words.py",
            "peer.py",
            "verify.py",
            "blocks.py",
            "tail.py",
        },
        "FOLLOWER": {"follow.py", "peer.py", "blocks.py"},
        "ROTATION": {"rotate.py", "chain.py", "words.py", "peer.py", "verify.py"},
        "PRIVATE": {"pair.py", "peer.py", "follow.py"},
        "ADMISSION": {"peer.py", "follow.py", "pair.py"},
    }
    lab = TUTORIALS / "lab"
    for name, score in parts.items():
        for file, shown in score["files"].items():
            assert shown["text"] == (lab / file).read_text(encoding="utf-8").rstrip("\n"), (
                name,
                file,
            )
    shown = {
        n: {s["code"]["file"] for s in p["steps"] if s["kind"] == "run" and "code" in s}
        for n, p in parts.items()
    }
    assert {"peer.py", "verify.py", "blocks.py", "tail.py"} <= shown["PEER"]
    assert {"peer.py", "follow.py", "blocks.py"} <= shown["FOLLOWER"]
    assert {"peer.py", "rotate.py", "chain.py", "verify.py"} <= shown["ROTATION"]
    assert {"peer.py", "follow.py", "pair.py"} <= shown["PRIVATE"]
    assert {"peer.py", "follow.py"} <= shown["ADMISSION"]

    # part 1: the opening caption and the drawing in the prose are pictures too
    peer = parts["PEER"]["steps"]
    captioned = [s["sketch"] for s in peer if s["kind"] == "say" and "sketch" in s]
    assert "sketches/lan.svg" in captioned and "sketches/block-store.svg" in captioned
    # a key concept plays where the thing it explains happens
    first_commit = next(
        i for i, s in enumerate(peer) if s["kind"] == "run" and "/commit" in s["cmd"]
    )
    lexicon = next(
        s["id"] for s in peer if s["kind"] == "concept" and s["title"].startswith("a lexicon")
    )
    assert first_commit < lexicon < parts["PEER"]["chapters"][2]["start"]
    assert peer[first_commit]["code"] == {"file": "peer.py", "focus": "async def commit("}
    titles = [s["title"] for s in parts["ADMISSION"]["steps"] if s["kind"] == "concept"]
    assert any(t.startswith("authorization in FastATP is declarative") for t in titles)
    # nothing a section says last is lost: its closing paragraph is a caption
    said = [s["text"] for s in parts["FOLLOWER"]["steps"] if s["kind"] == "say"]
    assert any(c.startswith("That is a conversation") for c in said)
    # the wire is opened where a part looks at it
    for name in ("FOLLOWER", "ADMISSION"):
        assert any(
            s["kind"] == "layout" and s["action"] == "open" and "wire" in s["targets"]
            for s in parts[name]["steps"]
        )


def test_the_opener_is_short_and_opens_a_door_to_every_series():
    """SIGNED_NOTE is what plays with no guide named: one chapter, a couple of
    minutes, no private side, and a last caption that names a command for each
    thing a reader may have come for."""
    score = _tool("md_manifest").parse((TUTORIALS / "SIGNED_NOTE.md").read_text(encoding="utf-8"))
    assert score["machines"] == ["alice", "bob"]
    (chapter,) = score["chapters"]
    assert chapter["presses"] <= 13  # three minutes on the menu, at fifteen seconds a press
    ran = [s["display"] for s in score["steps"] if s["kind"] in ("run", "restart")]
    # alice is off when bob checks the saved copy, and on again at the end
    assert "--offline" in ran[ran.index("./lab.sh off alice") + 1]
    assert ran[-1] == "./lab.sh restart alice"
    doors = score["steps"][-1]
    assert doors["kind"] == "say"
    named = re.findall(r"`\./lab\.sh conductor (\w+)`", doors["text"])
    assert named == ["PEER", "HOOT", "CONDUCTOR_AND_ORCHESTRA", "GEESE", "PRIVATE"]
    assert all(f"{name}.md" in GUIDES for name in named)


def test_a_later_part_starts_from_where_the_one_before_left_the_machines():
    """A part plays on fresh machines on its own. `@demo setup` above a bash
    block is the few commands that put them where the part before ended: the
    show runs them at once, with no press of Next, and the headless play
    holds each to exit 0 like any other command."""
    md_manifest = _tool("md_manifest")
    page = """<!-- @demo machines alice bob -->
<!-- @demo start -->
<!-- @demo chapter 1 "One" -->
Where this starts.

<!-- @demo setup -->
```bash
cd lab
./lab.sh up
./lab.sh alice python verify.py
AT=$(./lab.sh alice true)
```

<!-- @demo code peer.py "x" -->
```bash
./lab.sh bob python verify.py
```
<!-- @demo end -->
"""
    score = md_manifest.parse(page)
    runs = [s for s in score["steps"] if s["kind"] == "run"]
    assert [bool(s.get("setup")) for s in runs] == [True, True, False]
    assert "code" not in runs[0] and runs[1]["capture"] == "AT"  # nothing is on show yet
    assert runs[2]["code"] == {"file": "peer.py", "focus": "x"}  # the cue waited for its block
    assert [md_manifest.visible(s) for s in runs] == [False, False, True]
    assert score["chapters"][0]["commands"] == 1  # the one the viewer sees
    assert score["chapters"][0]["presses"] == 3  # the chapter, the caption, that command
    for bad in (
        page.replace("./lab.sh alice python verify.py\n", "./lab.sh restart alice\n"),
        page.replace("./lab.sh alice python verify.py\n", "./lab.sh alice python follow.py\n"),
        page.replace(
            "cd lab\n./lab.sh up\n./lab.sh alice python verify.py\nAT=$(./lab.sh alice true)",
            "cd lab",
        ),
        "<!-- @demo machines alice -->\n<!-- @demo start -->\n<!-- @demo setup -->\n",
        # a setup command has to work: it cannot be one the guide means to fail
        page.replace("<!-- @demo setup -->", "<!-- @demo fails -->\n<!-- @demo setup -->"),
    ):
        with pytest.raises(SystemExit, match="setup"):
            md_manifest.parse(bad)

    parts = _started()
    setups = {
        name: [(s["machine"], s["cmd"].split()[0]) for s in p["steps"] if s.get("setup")]
        for name, p in parts.items()
    }
    assert setups == {
        "PEER": [],  # the first part starts from nothing
        "FOLLOWER": [("alice", "curl")],
        "ROTATION": [("alice", "curl")],
        "PRIVATE": [("alice", "curl")],
        "ADMISSION": [("bob", "python"), ("alice", "curl"), ("alice", "curl")],
    }
    for name, score in parts.items():
        steps = score["steps"]
        # set up inside the first chapter, so choosing any chapter plays it first
        assert all(
            s["id"] < (score["chapters"][1:] or [{"start": len(steps)}])[0]["start"]
            for s in steps
            if s.get("setup")
        ), name


def test_a_part_names_a_file_an_earlier_part_quotes():
    """A file section (a heading naming name.py) with its line on what the file
    is for and no code is a file an earlier guide quotes in full. The screen still shows
    it beside the machine that runs it, so the score takes its text from the
    lab."""
    md_manifest = _tool("md_manifest")
    page = (
        "### `verify.py`: anyone, later, offline\n\nWhat it is for.\n\n[Part 1](PEER.md) has it.\n"
    )
    shown = md_manifest.parse(page)["files"]["verify.py"]
    assert shown["gloss"] == "What it is for."
    assert shown["text"] == (TUTORIALS / "lab" / "verify.py").read_text(encoding="utf-8").rstrip(
        "\n"
    )
    with pytest.raises(SystemExit, match="no nothing\\.py"):
        md_manifest.parse(page.replace("verify.py", "nothing.py"))


def test_the_show_can_run_a_command_where_a_person_would_type():
    """`@demo run` directly above a bash block stands in for it: what the show
    runs where a person pastes something in. A fails cue and a code cue above
    it are its own, and the listing under the block is held to what it prints."""
    md_manifest = _tool("md_manifest")
    page = """<!-- @demo machines alice -->
<!-- @demo start -->
<!-- @demo fails -->
<!-- @demo code rotate.py "refused" -->
<!-- @demo run alice: echo words | python rotate.py alice.lan -->
```bash
./lab.sh alice python rotate.py alice.lan
```

```text
refused
```

```bash
./lab.sh alice true
```
<!-- @demo end -->
"""
    first, second = (s for s in md_manifest.parse(page)["steps"] if s["kind"] == "run")
    assert first["cmd"] == "echo words | python rotate.py alice.lan" and first["fails"]
    assert first["code"] == {"file": "rotate.py", "focus": "refused"}
    assert first["listings"] == [{"text": "refused", "from": [first["id"]]}]
    assert "fails" not in second and second["cmd"] == "true"  # the cues were used up
    # it is one command, so a cue cannot name a second
    with pytest.raises(SystemExit, match="one command"):
        md_manifest.parse(page.replace("<!-- @demo fails -->", "<!-- @demo fails 2 -->"))


def test_a_key_is_twenty_four_words(monkeypatch):
    """words.py is how the lab shows a rotation key to a person: 24 words from
    the BIP39 English list, the last carrying a checksum, and back again."""
    import hashlib

    lab = TUTORIALS / "lab"
    listed = (lab / "words.txt").read_bytes()
    # the list as BIP39 publishes it: 2048 words, byte for byte
    assert hashlib.sha256(listed).hexdigest() == (
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
    )
    monkeypatch.syspath_prepend(str(lab))
    monkeypatch.delitem(sys.modules, "words", raising=False)
    words = __import__("words")
    assert len(words.WORDS) == 2048
    # BIP39's own test vectors for 256 bits
    assert words.to_words(bytes(32)) == "abandon " * 23 + "art"
    assert words.to_words(b"\x7f" * 32).split()[-1] == "title"
    assert words.to_words(b"\xff" * 32) == "zoo " * 23 + "vote"
    key = bytes(range(32))
    spoken = words.to_words(key)
    assert words.from_words(spoken) == key
    assert words.from_words(spoken.upper().replace(" ", "\n")) == key  # however it is typed
    said = spoken.split()
    for wrong, why in (
        (said[:23], "24 words"),
        ([*said[:5], "fastatp", *said[6:]], "word 6"),
        ([said[1], said[0], *said[2:]], "do not add up"),
    ):
        with pytest.raises(ValueError, match=why):
            words.from_words(" ".join(wrong))
    with pytest.raises(ValueError, match="32 bytes"):
        words.to_words(b"short")
    # and the play compares a listing's words by shape, as it does a key
    play = _tool("play")
    listing = f"[alice.lan]   {words.to_words(bytes(32))}\n[alice.lan] serving"
    printed = [f"[alice.lan]   {spoken}", "[alice.lan] serving on http://alice.lan"]
    assert play.listing_problems(listing, printed) == []
    assert play.listing_problems(
        listing, ["[alice.lan]   " + key.hex(), printed[1]]
    )  # hex is not words


def test_every_guide_is_built_and_played():
    """A guide is wired in three places: its score is built into the
    conductor's image, CI plays it, and GUIDES here names it. One missing
    and a guide stops being checked without anything failing."""
    names = [g.removesuffix(".md") for g in GUIDES]
    dockerfile = (TUTORIALS / "lab" / "Dockerfile").read_text(encoding="utf-8")
    built = re.findall(r"^RUN python md_manifest\.py (\w+)\.md > \1\.json$", dockerfile, re.M)
    assert built == names
    workflow = (TUTORIALS.parent / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
    played = re.search(r"^\s+guide: \[([^\]]+)\]$", workflow, re.M)
    assert played and [g.strip() for g in played.group(1).split(",")] == names
    # and the series as the README lists it, in the same order
    # (Getting Started's own row is its front page, which is not a score; the opener is before it)
    table = re.findall(
        r"^\| [\d.]+ \| \[(\w+)\.md\]", (TUTORIALS / "README.md").read_text(encoding="utf-8"), re.M
    )
    assert table == [names[0], "GETTING_STARTED", *names[1:]]
    # with no guide named, the lab plays the first, whichever way it is started
    assert f'"") echo {names[0]} ;;' in (TUTORIALS / "lab" / "lab.sh").read_text(encoding="utf-8")
    assert f"${{SCORE:-{names[0]}}}" in (TUTORIALS / "lab" / "compose.yml").read_text(
        encoding="utf-8"
    )
    assert f'"SCORE", "{names[0]}"' in (TUTORIALS / "conductor" / "conductor.py").read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize("guide", GUIDES)
def test_a_cue_carries_its_whole_step(guide):
    """The conductor's repo alone is the show: every kind of step, signed as
    a cue, carries what the screen needs (the words, the targets, the code),
    not a step number into a guide the reader may not have."""
    sys.path.insert(0, str(TUTORIALS / "lab"))
    try:
        backstage = __import__("backstage")
    finally:
        sys.path.pop(0)
    md_manifest = _tool("md_manifest")
    score = md_manifest.parse((TUTORIALS / guide).read_text(encoding="utf-8"))
    seen = set()
    for step in score["steps"]:
        cue = backstage.Cue.for_step(
            step, show="show", to="did:key:z", command=step.get("cmd", ""), env={"CH": "x"}
        )
        kind = step["kind"]
        seen.add(cue.action)
        if kind in ("say", "ask"):
            assert cue.text == step["text"]
        elif kind == "you":  # the viewer's turn, and the request that ends it
            assert cue.text == step["text"] and cue.display == step["display"]
        elif kind == "concept":
            assert cue.title == step["title"] and cue.text == step["body"]
            assert cue.style in ("key", "important", "tip")
            assert cue.sketch == step.get("sketch", "")
        elif kind == "heading":
            assert cue.text == step["text"] and cue.level == step["level"]
        elif kind == "layout":
            assert cue.action == step["action"] and cue.targets
        elif kind == "wait":
            assert cue.wait_ms == int(step["seconds"] * 1000)
        elif kind == "chapter":
            assert cue.chapter == step["number"] and cue.title == step["title"]
        elif kind == "run":
            assert cue.env == {"CH": "x"} and cue.display == step["display"]
        elif kind == "commit":
            assert cue.targets == step["machines"] and cue.display == step["display"]
        if "code" in step:
            assert cue.file == step["code"]["file"] and cue.focus == step["code"]["focus"]
        if step.get("point"):
            assert cue.targets == step["point"]
    if guide == "CONDUCTOR_AND_ORCHESTRA.md":
        assert {"say", "concept", "heading", "run", "restart", "commit", "chapter", "ask"} <= seen
        return
    if guide == "HOOT.md":
        assert {"say", "concept", "heading", "run", "wait", "chapter", "ask"} <= seen
        return
    if guide == "GEESE.md":
        assert {"say", "concept", "heading", "run", "you", "open", "chapter", "ask"} <= seen
        return
    # the opener, and the five parts of Getting Started
    assert {"say", "concept", "heading", "run", "chapter", "ask"} <= seen
    also = {
        "SIGNED_NOTE.md": {"restart"},
        "PEER.md": {"stop", "collapse"},
        "FOLLOWER.md": {"stop", "restart", "wait", "open", "close"},
        "ROTATION.md": {"restart"},
        "PRIVATE.md": {"stop", "expand", "open"},
        "ADMISSION.md": {"stop", "wait", "open", "close"},
    }
    assert also[guide] <= seen


def test_the_words_a_concept_defines_are_the_shows_glossary():
    """A key concept that lists words, one `- **Word**: line` each, defines them for the
    whole show, and so does a glossary region the show never says: the page marks each
    word where a caption uses it and shows its line on hover."""
    for name, score in _started().items():
        words = {g["word"]: g["text"] for g in score["glossary"]}
        assert {"Peer", "DID document", "Commit"} <= set(words), name  # the first concept
        assert {"Tunnel", "Kernel", "Loopback"} <= set(words), name  # the glossary region
        # one name for each key, in every part: the pen signs, the rotation key replaces it
        assert {"Pen", "Rotation key", "Twin", "Chain"} <= set(words), name
        assert words["Pen"].startswith("FastATP's name for the signing key"), name
        assert not {"Drop", "Hub"} & set(words)  # a drop is a commit; a channel's host is a peer
        assert len(words) == len(score["glossary"]), name  # no word defined twice
        captions = " ".join(s["text"] for s in score["steps"] if s["kind"] == "say")
        assert "dotted word" not in captions  # the glossary is never said
        assert all(text and "\n" not in text for text in words.values())
        if name in ("PRIVATE", "ADMISSION"):  # the private side's words come with it
            assert {"Channel", "Gated repo", "Doorman", "Capability"} <= set(words), name


def test_the_score_says_how_each_command_is_meant_to_end():
    """A `fails` cue marks the commands of the next block that are meant to be
    refused; every other command is meant to exit 0. The headless play holds
    each command to it, so a refusal that stops refusing fails the run."""
    md_manifest = _tool("md_manifest")
    page = """<!-- @demo machines alice bob -->
<!-- @demo start -->
<!-- @demo fails 2 -->
```bash
./lab.sh alice true
./lab.sh bob false
```

```bash
./lab.sh bob true
```
<!-- @demo end -->
"""
    runs = [s for s in md_manifest.parse(page)["steps"] if s["kind"] == "run"]
    assert [bool(s.get("fails")) for s in runs] == [False, True, False]
    with pytest.raises(SystemExit, match="fails 3"):
        md_manifest.parse(page.replace("fails 2", "fails 3"))

    play = _tool("play")
    works, refused, left_running = {}, {"fails": True}, {"bg": True}
    assert play.verdict(works, 0) is None
    assert play.verdict(refused, 1) is None
    assert play.verdict(left_running, -15) is None  # the guide's own Ctrl-C
    assert "says this works" in play.verdict(works, 1)
    assert "says this fails" in play.verdict(refused, 0)
    assert "says this fails" in play.verdict(refused, -15)
    assert "took too long" in play.verdict(works, -15)
    # a refusal counts only if the command ran: a typo or a player that tripped is not one
    assert "never ran" in play.verdict(refused, 127)
    assert "could not run" in play.verdict(refused, 1, ["[player] could not run this: OSError()"])
    assert "could not run" in play.verdict(works, 1, ["[player] restarted while this ran"])

    meant = {
        name: [s["cmd"].split()[0] for s in score["steps"] if s.get("fails")]
        for name, score in _started().items()
    }
    assert meant == {
        "PEER": [],
        "FOLLOWER": [],
        # made-up words, a proof saved before the rotation, then spent words
        "ROTATION": ["sh", "python", "sed"],
        "PRIVATE": ["python"] * 3,  # followers refused
        "ADMISSION": ["ping", "python", "ping", "python"],  # and pings nobody answers
    }


def test_a_listing_is_held_to_what_the_commands_print():
    """The listing under a command block is an excerpt of what its commands
    print. The headless play compares the two: every line the guide shows
    must have been printed, in order; values that are new on every run are
    compared by shape; and nothing else is forgiven."""
    md_manifest = _tool("md_manifest")
    play = _tool("play")
    page = """<!-- @demo machines alice bob -->
<!-- @demo start -->
```bash
./lab.sh bob python follow.py did:web:alice.lan alice.lan
```

```bash
./lab.sh alice true
./lab.sh alice false
```

```text
the block's own
```

<!-- @demo prints bob -->
```text
what bob's follower went on to print
```
<!-- @demo end -->
"""
    runs = [s for s in md_manifest.parse(page)["steps"] if s["kind"] == "run"]
    follower, first, second = (s["id"] for s in runs)
    assert runs[2]["listings"] == [
        {"text": "the block's own", "from": [first, second]},
        {"text": "what bob's follower went on to print", "from": [follower]},
    ]
    with pytest.raises(SystemExit, match="has nothing running"):
        md_manifest.parse(page.replace("prints bob", "prints alice"))
    # a command that was stopped is not on anyone's screen any more
    stopped = page.replace(
        "```bash\n./lab.sh alice true", "<!-- @demo stop bob -->\n```bash\n./lab.sh alice true"
    )
    assert stopped != page
    with pytest.raises(SystemExit, match="has nothing running"):
        md_manifest.parse(stopped)

    printed = [
        "checkpoint: rev 3n2r4ij7vh5mg, 1 records, verified; stream at seq 3",
        "   com.example.tutorial.note/3n2r4ij7o44fx: Note(text='hello, LAN',"
        " created_at='2026-11-20T17:31:23.671643Z')",
        '{"cid":',
        '    "bafyreieoherpgtc7hnql6zstcfnrhznqccf45zk53aylattr3dvzph7fzq"}',
        "  latest handshake: 6 seconds ago",
        "  transfer: 964 B received, 316 B sent",
    ]
    agrees = """checkpoint: rev 3mz23h6bwy242, 1 records, verified; stream at seq 3
   com.example.tutorial.note/3mz23h6bv4dmd: Note(text='hello, LAN', ...)
{"cid": "bafyreifoptz..."}
  latest handshake: 7 seconds ago
  transfer: 212 B received, 92 B sent"""
    assert play.listing_problems(agrees, printed) == []
    # a count is not a value that changes from run to run: it is compared exactly
    assert play.listing_problems("checkpoint: rev 3mz23h6bwy242, 2 records", printed) == [
        "checkpoint: rev 3mz23h6bwy242, 2 records"
    ]
    # the guide's order is part of what it claims
    assert play.listing_problems("latest handshake: 7 seconds ago\ncheckpoint: rev", printed)
    # what a listing leaves out of a line, it marks with ...
    assert play.listing_problems("checkpoint: rev 3mz23h6bwy242, verified", printed)
    assert play.listing_problems("checkpoint: rev 3mz23h6bwy242, ..., verified", printed) == []

    # the counts are the guides' own: a listing added or removed changes one on
    # purpose, and one the parser stops seeing fails here and not silently in the play
    counted = {}
    for name, score in _started().items():
        listings = [x for s in score["steps"] for x in s.get("listings", [])]
        assert all(x["from"] for x in listings)
        counted[name] = len(listings)
    assert counted == {"PEER": 10, "FOLLOWER": 5, "ROTATION": 10, "PRIVATE": 4, "ADMISSION": 7}


def test_the_favicon_is_the_brand_goose():
    """The tab icon is a static file, so it carries its own copy of the goose: the same path."""
    brand = (TUTORIALS / "conductor" / "src" / "brand" / "brand.js").read_text(encoding="utf-8")
    goose = brand.split("export const goose =")[1].split("'")[1]
    assert f'd="{goose}"' in (TUTORIALS / "conductor" / "public" / "favicon.svg").read_text(
        encoding="utf-8"
    )


def test_an_orchestra_member_plays_only_its_own_parts_and_only_what_it_can_hear(monkeypatch):
    """orchestra.py reads a Play with its own model, table and rules: it
    writes a Tone for each part naming it, with the pitch its own table gives
    and the length the Tempo gives, at a path fixed by the Play and the part
    (so playing is idempotent), and skips what it refuses instead of obeying."""
    from fractions import Fraction
    from types import SimpleNamespace

    monkeypatch.syspath_prepend(str(TUTORIALS / "lab"))
    # orchestra.py imports this machine's peer.py, which needs WireGuard; stand in for it
    monkeypatch.setitem(sys.modules, "peer", SimpleNamespace())
    monkeypatch.delitem(sys.modules, "orchestra", raising=False)
    music = __import__("music")
    orchestra = __import__("orchestra")

    alice, bob = "did:web:alice.lan", "did:web:bob.lan"

    def part(member, note, octave=4, ticks=4):
        return {"member": member, "note": note, "octave": octave, "ticks": ticks}

    play = {
        "$type": music.Play.nsid,
        "parts": [
            part(alice, "do"),
            part(bob, "mi"),
            part(alice, "do", octave=12),  # about 67 kHz: alice's rule says no
            part(alice, "sol", octave=3, ticks=2),
            part(alice, "zap"),  # not in alice's table
        ],
    }
    path = f"{music.Play.nsid}/3abc"
    # an octave past hearing is turned down before any pitch is worked out,
    # however many digits it has
    huge = music.Play.from_json_dict(
        {"$type": music.Play.nsid, "parts": [part(alice, "do", octave=10**9)]}
    )
    assert orchestra.my_parts(path, huge, alice, tick_ms=250) == []
    play = music.Play.from_json_dict(play)
    tones = orchestra.my_parts(path, play, alice, tick_ms=250)
    assert [rkey for rkey, _ in tones] == ["3abc-0", "3abc-3"]
    do, low_sol = tones[0][1], tones[1][1]
    assert (do.text, do.pitch, do.pitch_exponent, do.duration_ms) == ("do", 261626, -3, 1000)
    assert do.play == f"at://{orchestra.CONDUCTOR}/{path}"
    assert music.hertz(do.pitch, do.pitch_exponent) == Fraction(261626, 1000)
    # an octave down halves 391995 mHz; alice rounds the half, and alice's Tone says what was played
    assert (low_sol.pitch, low_sol.duration_ms) == (195998, 500)
    # a faster tempo: the same Play, shorter notes
    assert [t.duration_ms for _, t in orchestra.my_parts(path, play, alice, tick_ms=120)] == [
        480,
        240,
    ]
    # a record that is not a Play never reaches a handler: the library checks
    # it against the lexicon first, and this one fails (ticks must be at least 1)
    broken = {"$type": music.Play.nsid, "parts": [part(alice, "do", ticks=0)]}
    from fastatp.exceptions import LexiconValidationError

    with pytest.raises(LexiconValidationError):
        music.Play.from_json_dict(broken)

    # Tone is Note with more: the exported lexicon keeps Note's fields and adds the rest
    tone = music.Tone.to_lexicon_json()["defs"]["main"]["record"]
    assert {"text", "created_at", "play", "pitch", "pitch_exponent", "duration_ms"} <= set(
        tone["properties"]
    )
    assert tone["properties"]["pitch"]["minimum"] == 1
    tempo = music.Tempo.to_lexicon_json()["defs"]["main"]["record"]
    assert tempo["properties"]["tick_ms"]["minimum"] == 1


def test_a_commit_cue_signs_a_record_for_its_members_and_waits_for_their_answers():
    """`@demo commit alice bob` above a ```json record is one step: the
    conductor signs that record into its own repo for those members, and
    each answers in its own repo. A fails cue names who is meant to stay
    silent. Getting it wrong stops the parse, not the show."""
    md_manifest = _tool("md_manifest")
    play = _tool("play")

    def score(
        cue: str, block: str = '```json\n{"$type": "com.example.tutorial.play"}\n```'
    ) -> dict:
        return md_manifest.parse(
            f"<!-- @demo machines alice bob eve -->\n<!-- @demo start -->\n\n{cue}\n{block}\n"
            "\n<!-- @demo end -->\n"
        )

    steps = score("<!-- @demo commit alice bob -->")["steps"]
    commit = next(s for s in steps if s["kind"] == "commit")
    assert commit["machines"] == ["alice", "bob"]
    assert commit["record"] == {"$type": "com.example.tutorial.play"}
    assert "silent" not in commit
    assert "commit" in md_manifest.VISIBLE  # one press of Next

    # for nobody in particular, at a fixed key: a setting every member reads
    setting = next(
        s for s in score("<!-- @demo commit at self -->")["steps"] if s["kind"] == "commit"
    )
    assert (setting["machines"], setting["rkey"]) == ([], "self")

    # words between the cue and its record are a caption before the commit, not after
    told = score("<!-- @demo commit alice -->\n\nAlice, play.\n")["steps"]
    assert [s["kind"] for s in told if s["kind"] in ("say", "commit")] == ["say", "commit"]

    quiet = score("<!-- @demo fails 2 -->\n<!-- @demo commit alice bob -->")["steps"]
    assert next(s for s in quiet if s["kind"] == "commit")["silent"] == ["bob"]

    for cue, block in [
        ("<!-- @demo commit mallory -->", None),  # not in the cast
        ("<!-- @demo commit alice at -->", None),  # at, and no key
        ("<!-- @demo commit at self alice -->", None),  # members come before at
        ("<!-- @demo commit alice at self -->", None),  # a setting names no members
        ("<!-- @demo commit alice -->", "```bash\n./lab.sh alice ls\n```"),  # no record
        ("<!-- @demo commit alice -->", "```json\n{not json}\n```"),
        ("<!-- @demo commit alice -->", '```json\n{"text": "no type"}\n```'),
        ("<!-- @demo fails 3 -->\n<!-- @demo commit alice bob -->", None),
    ]:
        with pytest.raises(SystemExit):
            score(cue, block) if block else score(cue)

    # the headless play holds the answers to the guide
    assert play.commit_verdict(commit, []) is None
    assert "no answer from bob" in play.commit_verdict(commit, ["bob"])
    quiet_step = {"silent": ["bob"]}
    assert play.commit_verdict(quiet_step, ["bob"]) is None
    assert "stays silent, and answered" in play.commit_verdict(quiet_step, [])
    # in a sequence, a record that does not name bob does not expect bob's silence
    assert play.commit_verdict(quiet_step, [], meant=[]) is None

    # an answer is any record that names the request's URI, wherever it keeps it
    sys.path.insert(0, str(TUTORIALS / "lab"))
    try:
        backstage = __import__("backstage")
    finally:
        sys.path.pop(0)
    uri = "at://did:web:conductor.stage/com.example.tutorial.play/3abc"
    assert backstage.mentions({"play": uri, "text": "do"}, uri)
    assert backstage.mentions({"parts": [{"source": {"uri": uri}}]}, uri)
    assert not backstage.mentions({"play": uri + "x", "text": uri[:-1]}, uri)


def test_the_conductor_and_the_orchestra_is_a_playable_score(monkeypatch):
    """Guide two's machines run orchestra.py, and what it asks of them is
    records, not commands: every Play it commits is one the members' own
    model accepts and names only the cast, the scale and the tune are
    sequences the conductor conducts one record at a time, and bob's part is
    the one meant to go unanswered while bob is offline."""
    md_manifest = _tool("md_manifest")
    score = md_manifest.parse(
        (TUTORIALS / "CONDUCTOR_AND_ORCHESTRA.md").read_text(encoding="utf-8")
    )
    steps = score["steps"]
    assert score["machines"] == ["alice", "bob", "eve"]
    assert score["peer"] == "orchestra.py"
    assert set(score["peers"].values()) == {"orchestra.py"}
    assert [c["title"] for c in score["chapters"]] == [
        "Backstage",
        "The orchestra",
        "Scales and chords",
        "The show is a repo",
    ]
    assert set(score["files"]) == {"trace.py", "music.py", "orchestra.py", "replay.py"}

    monkeypatch.syspath_prepend(str(TUTORIALS / "lab"))
    music = __import__("music")
    cast = {f"did:web:{m}.lan": m for m in score["machines"]}
    commits = [s for s in steps if s["kind"] == "commit"]
    for step in commits:
        records = step.get("records") or [step["record"]]
        for record in records:
            model = {music.Play.nsid: music.Play, music.Tempo.nsid: music.Tempo}[record["$type"]]
            model.model_validate(record)  # what a member's own model will make of it
            for part in record.get("parts", []):
                assert cast[part["member"]] in step["machines"]  # named, and cued for
    sequences = [s for s in commits if "records" in s]
    assert [len(s["records"]) for s in sequences] == [8, 30]  # the scale, then the tune
    settings = [s for s in commits if not s["machines"]]
    assert settings and all(s.get("rkey") == "self" for s in settings)  # tempo, in place
    assert [s["silent"] for s in commits if s.get("silent")] == [["bob"]]  # offline, on cue
    offline = next(i for i, s in enumerate(steps) if "pkill" in s.get("cmd", ""))
    back = next(i for i, s in enumerate(steps) if s["kind"] == "restart")
    silent = next(i for i, s in enumerate(steps) if s.get("silent"))
    assert offline < silent < back and steps[back]["machine"] == "bob"


def test_a_guide_names_its_cast_and_what_each_machine_runs():
    """`@demo machines` is the cast, the machines that boot and no others;
    `@demo peer` gives every machine a program, or one machine its own, and a
    machine's own wins. lab.sh boots only machines compose.yml defines."""
    md_manifest = _tool("md_manifest")

    def score(cues: str) -> dict:
        return md_manifest.parse(f"<!-- @demo machines alice bank cab-17 -->\n{cues}\n")

    assert score("")["peers"] == {"alice": "peer.py", "bank": "peer.py", "cab-17": "peer.py"}
    peers = score("<!-- @demo peer orchestra.py -->\n<!-- @demo peer bank bank.py -->")["peers"]
    assert peers == {"alice": "orchestra.py", "bank": "bank.py", "cab-17": "orchestra.py"}
    for bad in (
        "<!-- @demo peer eve eve.py -->",  # not in the cast
        "<!-- @demo peer bank -->",  # a machine, and no program
        "<!-- @demo peer bank bank.py extra -->",
        "<!-- @demo peer ../peer.py -->",  # a file name, not a path
    ):
        with pytest.raises(SystemExit):
            score(bad)

    # the machines lab.sh will boot are the ones compose.yml defines
    lab = TUTORIALS / "lab"
    listed = re.search(r'^MACHINES="([^"]+)"', (lab / "lab.sh").read_text(encoding="utf-8"), re.M)
    # a machine is a service with a name on the LAN; the tap and the conductor are not
    compose = (lab / "compose.yml").read_text(encoding="utf-8")
    services = re.findall(r"^    hostname: ([a-z0-9-]+)\.lan$", compose, re.M)
    assert listed and set(listed.group(1).split()) == set(services)


def test_hoot_is_a_playable_score():
    """Guide three's cast is its own: six machines, each running its own
    program. alice gives the say-so before asking; the two commands meant to
    fail are Jitney reading what it may not (Hoot's bid, then, having lost,
    the concierge's requests); and the last chapter ends on alice checking
    the whole chain."""
    md_manifest = _tool("md_manifest")
    score = md_manifest.parse((TUTORIALS / "HOOT.md").read_text(encoding="utf-8"))
    steps = score["steps"]
    assert score["machines"] == ["alice", "concierge", "bank", "hoot", "jitney", "cab-17"]
    assert score["peers"] == {
        "alice": "rider.py",
        "concierge": "concierge.py",
        "bank": "bank.py",
        "hoot": "company.py",
        "jitney": "company.py",
        "cab-17": "cab.py",
    }
    assert [c["title"] for c in score["chapters"]] == [
        "The cast",
        "The ask and the bids",
        "The ride",
        "The chain",
    ]
    assert set(score["files"]) == {
        "peek.py",
        "rider.py",
        "ride.py",
        "concierge.py",
        "company.py",
        "bank.py",
        "cab.py",
        "custody.py",
    }
    runs = [s for s in steps if s["kind"] == "run"]
    allow = next(i for i, s in enumerate(runs) if "/allow" in s["cmd"])
    ask = next(i for i, s in enumerate(runs) if "/commit" in s["cmd"])
    assert allow < ask  # the say-so first, then the ride
    refused = [s for s in runs if s.get("fails")]
    assert [(s["machine"], s["cmd"].split()[-1]) for s in refused] == [
        ("jitney", "hoot"),
        ("jitney", "concierge"),
    ]
    last = score["chapters"][-1]["start"]
    assert runs[-1]["cmd"] == "python custody.py" and steps.index(runs[-1]) > last


def test_a_guide_can_show_a_machine_s_app():
    """`@demo app geese /app/` names a machine's own web app for the page to
    show as the browser in front of you; the machine must be in the cast."""
    md_manifest = _tool("md_manifest")
    score = md_manifest.parse("<!-- @demo machines geese -->\n<!-- @demo app geese /app/ -->\n")
    assert score["app"] == {"machine": "geese", "path": "/app/"}
    assert md_manifest.parse("<!-- @demo machines geese -->\n")["app"] is None
    for bad in ("<!-- @demo app bob /app/ -->", "<!-- @demo app geese app/ -->"):
        with pytest.raises(SystemExit):
            md_manifest.parse(f"<!-- @demo machines geese -->\n{bad}\n")


def test_a_viewer_takes_a_turn_in_the_app():
    """`@demo you` makes the paragraph above it the viewer's turn: the show
    waits for the request it names, and `@demo do` lines are the hands the
    headless play uses in its place."""
    md_manifest = _tool("md_manifest")
    head = "<!-- @demo machines geese -->\n<!-- @demo app geese /app/ -->\n<!-- @demo start -->\n"
    page = head + (
        "Geese is one machine.\n\n"
        "Paste your account and press Log in.\n"
        "<!-- @demo you phone GET /xrpc/com.atproto.sync.getRepo 404 -->\n"
        "<!-- @demo do phone copy #account app #did -->\n"
        "<!-- @demo do phone click #devices button -->\n"
        "<!-- @demo do app reload -->\n"
    )
    steps = md_manifest.parse(page)["steps"]
    assert [s["kind"] for s in steps] == ["say", "you"]
    turn = steps[1]
    assert turn["text"] == "Paste your account and press Log in."
    assert turn["display"] == "GET /xrpc/com.atproto.sync.getRepo 404"
    assert turn["point"] == ["phone"]
    assert turn["until"] == {
        "method": "GET",
        "path": "/xrpc/com.atproto.sync.getRepo",
        "status": 404,
    }
    assert turn["do"] == [
        {"device": "phone", "action": "copy", "args": ["#account", "app", "#did"]},
        {"device": "phone", "action": "click", "args": ["#devices button"]},
        {"device": "app", "action": "reload", "args": []},
    ]
    with_status = md_manifest.parse(head + "Sign up.\n<!-- @demo you app POST /signup -->\n")
    assert with_status["steps"][0]["until"]["status"] is None  # any 2xx
    for bad in (
        "<!-- @demo you app POST /signup -->",  # no paragraph above: nothing to tell the viewer
        "Go.\n<!-- @demo you laptop POST /signup -->",  # no such device
        "Go.\n<!-- @demo you app PUT /signup -->",
        "Go.\n<!-- @demo you app POST signup -->",
        "Go.\n<!-- @demo you app POST /signup ok -->",
        "Go.\n\n<!-- @demo do app click #signup -->",  # a do with no turn
        "Go.\n<!-- @demo you app POST /signup -->\n<!-- @demo do app press #signup -->",
        "Go.\n<!-- @demo you app POST /signup -->\n<!-- @demo do app copy #a #b -->",
        "Go.\n<!-- @demo you app POST /signup -->\n<!-- @demo do app reload now -->",
    ):
        with pytest.raises(SystemExit):
            md_manifest.parse(head + bad + "\n")
    with pytest.raises(SystemExit):  # a turn needs an app to take it in
        md_manifest.parse(
            "<!-- @demo machines geese -->\n<!-- @demo start -->\n"
            "Go.\n<!-- @demo you app POST /signup -->\n"
        )


def test_the_lab_starts_from_the_rust_rust_toolchain_toml_pins():
    # The lab's wasm stage starts from a rust image and copies rust-toolchain.toml
    # in. If the two name different versions, rustup quietly downloads a second
    # toolchain on every cold build; Dependabot bumps them in separate pull
    # requests, so this is what keeps them together.
    import tomllib

    root = TUTORIALS.parent
    channel = tomllib.loads((root / "rust-toolchain.toml").read_text(encoding="utf-8"))[
        "toolchain"
    ]["channel"]
    dockerfile = (TUTORIALS / "lab" / "Dockerfile").read_text(encoding="utf-8")
    images = re.findall(r"^FROM\s+(?:--platform=\S+\s+)?rust:([0-9.]+)-", dockerfile, re.MULTILINE)
    assert images, "tutorials/lab/Dockerfile has no FROM rust: stage"
    assert images == [channel] * len(images), (
        f"tutorials/lab/Dockerfile starts from rust {images}, "
        f"but rust-toolchain.toml names {channel}"
    )


@pytest.mark.parametrize("guide", GUIDES)
def test_the_chapter_menu_opens_with_the_guide_s_title_and_what_it_shows(guide):
    """The first screen a viewer sees is the chapter menu: it is headed with the
    guide's own title, and one sentence on what the viewer is about to watch,
    not a file name."""
    md_manifest = _tool("md_manifest")
    text = (TUTORIALS / guide).read_text(encoding="utf-8")
    score = md_manifest.parse(text)
    first_line = text.lstrip().splitlines()[0]
    assert first_line.startswith("# ") and score["title"] == first_line[2:].strip(), guide
    assert score["about"].endswith((".", "?")) and len(score["about"].split()) <= 30, guide
