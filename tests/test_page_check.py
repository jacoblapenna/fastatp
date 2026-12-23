"""The page check's own talk with Chrome, without a Chrome.

`tutorials/tools/page_check.py` drives a headless Chrome over its debugging
websocket. These tests hand it a stand-in socket, so what it does when
Chrome is slow or silent is checked on every run, not only when a
CI runner happens to be slow.
"""

import asyncio
import importlib.util
import json
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[1] / "tutorials" / "tools" / "page_check.py"


def _page_check():
    spec = importlib.util.spec_from_file_location("page_check", TOOL)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Socket:
    """A debugging websocket that answers from a script, then goes quiet."""

    def __init__(self, *replies: dict) -> None:
        self.replies = list(replies)
        self.sent: list[dict] = []

    async def send(self, text: str) -> None:
        self.sent.append(json.loads(text))

    async def recv(self) -> str:
        if not self.replies:
            await asyncio.sleep(3600)  # Chrome has nothing more to say
        return json.dumps(self.replies.pop(0))


async def test_a_call_that_gets_no_answer_says_which_call_it_was() -> None:
    page = _page_check().Page(Socket())
    with pytest.raises(TimeoutError, match=r"Runtime\.evaluate had no answer in 0\.05s"):
        await page.call("Runtime.evaluate", seconds=0.05, expression="1")


async def test_what_the_page_throws_while_we_wait_is_kept() -> None:
    thrown = {
        "method": "Runtime.exceptionThrown",
        "params": {"exceptionDetails": {"exception": {"description": "TypeError: x\n at y"}}},
    }
    page = _page_check().Page(Socket(thrown, {"id": 1, "result": {"result": {"value": 2}}}))
    assert await page.js("1 + 1") == 2
    assert page.errors == ["TypeError: x"]
