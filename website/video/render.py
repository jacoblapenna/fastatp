"""Make the local CUD essay's video from the animated SVG.

    python website/video/render.py           writes crud-flipped.mp4 and crud-flipped.png
    python website/video/render.py --still 51 OUT.png     one frame, at that second
    python website/video/render.py --slides  writes slides/*.png, the frames in `SLIDES`

`crud_flipped.py` draws the SVG, which plays by itself. This opens it in a
headless Chrome, holds its animations still, and steps them one frame at a
time, so the video is the same picture, frame for frame, on any machine. The
frames go straight to `ffmpeg`, and the frame at `POSTER` seconds is kept as
the still the page shows before the video plays. A slide is one half of one
frame, the half the essay is talking about, at a second when nothing is in
flight.

Needs a Chrome or Chromium and `ffmpeg` on the path, and the `websockets`
package, which fastatp already depends on. Every render adds the whole video
to git history, so render when a frame has changed, not for the fun of it.
"""

import asyncio
import base64
import contextlib
import json
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import websockets

sys.path.insert(0, str(Path(__file__).parent))
import crud_flipped

HERE = Path(__file__).parent
FPS = 30
WIDTH, HEIGHT = 1280, 720
POSTER = crud_flipped.LENGTH - 2  # seconds: the closing frame, with both captions up
# name, second, and which half of the frame: the stills the essay stops on
SLIDES = [
    ("token", 11.5, "left"),
    ("sign", 31.0, "right"),
    ("cross", 39.0, "right"),
    ("tunnel", 46.0, "right"),
    ("host", 63.4, "right"),
    ("conversation", 72.4, "right"),
    ("workloads", 81.2, "right"),
]
HOLD = (
    "<style>html,body{margin:0;background:#0a0c0e}svg{display:block;width:100vw;height:100vh}"
    "g[class]{animation-play-state:paused!important;"
    "animation-delay:calc(var(--t,0)*-1s)!important}</style>"
)


class Tab:
    """One Chrome tab, driven over the DevTools protocol."""

    def __init__(self, socket: Any) -> None:  # websockets 12 and 15 name its class differently
        self.socket = socket
        self.sent = 0

    async def call(self, method: str, **params: object) -> dict:
        self.sent += 1
        await self.socket.send(json.dumps({"id": self.sent, "method": method, "params": params}))
        while True:
            answer = json.loads(await self.socket.recv())
            if answer.get("id") == self.sent:
                if "error" in answer:
                    raise RuntimeError(f"{method}: {answer['error']}")
                return answer["result"]

    async def frame(self, second: float, side: str | None = None) -> bytes:
        await self.call(
            "Runtime.evaluate",
            expression=f"document.documentElement.style.setProperty('--t', '{second:.4f}')",
        )
        half = {"y": 24, "width": WIDTH // 2, "height": HEIGHT - 60, "scale": 1}
        clip = {"clip": {"x": 0 if side == "left" else WIDTH // 2, **half}} if side else {}
        shot = await self.call("Page.captureScreenshot", format="png", **clip)
        return base64.b64decode(shot["data"])


def chrome() -> str | None:
    names = ("google-chrome", "chromium", "chromium-browser")
    return next((name for name in names if shutil.which(name)), None)


@contextlib.asynccontextmanager
async def tab(html: str, width: int, height: int) -> AsyncIterator[Tab]:
    """`html` open in a headless Chrome of its own, which closes afterwards."""
    program = chrome()
    if program is None:
        raise RuntimeError("needs a Chrome or Chromium on the path")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        page = Path(profile) / "frame.html"
        page.write_text(html, encoding="utf-8")
        browser = subprocess.Popen(
            [
                program,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--hide-scrollbars",
                "--remote-debugging-port=0",
                f"--user-data-dir={profile}",
                f"--window-size={width},{height}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            port_file = Path(profile) / "DevToolsActivePort"
            for _ in range(600):
                if port_file.exists() and port_file.read_text(encoding="utf-8").strip():
                    break
                await asyncio.sleep(0.1)
            else:
                raise SystemExit("Chrome did not start within a minute; nothing rendered")
            port = port_file.read_text(encoding="utf-8").split()[0]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=10) as response:
                target = next(t for t in json.load(response) if t["type"] == "page")
            async with websockets.connect(target["webSocketDebuggerUrl"], max_size=None) as socket:
                opened = Tab(socket)
                await opened.call(
                    "Emulation.setDeviceMetricsOverride",
                    width=width,
                    height=height,
                    deviceScaleFactor=1,
                    mobile=False,
                )
                await opened.call("Page.enable")
                await opened.call("Page.navigate", url=page.as_uri())
                await asyncio.sleep(1)
                yield opened
        finally:
            browser.terminate()
            browser.wait()


async def encode(frames: AsyncIterator[bytes], video: Path, codec: str, crf: int) -> None:
    """The `codec` pictures in `frames` as one MP4. The old video stays until
    the new one is whole."""
    draft = video.with_suffix(".part.mp4")
    encoder = subprocess.Popen(
        [
            "ffmpeg", "-y", "-loglevel", "error",
            "-f", "image2pipe", "-framerate", str(FPS), "-c:v", codec, "-i", "-",
            "-c:v", "libx264", "-preset", "slow", "-crf", str(crf),
            "-pix_fmt", "yuv420p", "-movflags", "+faststart",
            str(draft),
        ],
        stdin=subprocess.PIPE,
    )  # fmt: skip
    assert encoder.stdin is not None
    try:
        async for frame in frames:
            encoder.stdin.write(frame)
        encoder.stdin.close()
    except BaseException:  # a frame or the pipe failed, or the run was interrupted
        encoder.kill()
        encoder.wait()
        draft.unlink(missing_ok=True)
        raise
    if encoder.wait() != 0:
        draft.unlink(missing_ok=True)
        raise SystemExit("ffmpeg failed; the video and its still are as they were")
    draft.replace(video)
    print(video, f"{video.stat().st_size / 1e6:.1f} MB")


async def render(still: tuple[float, Path] | None, slides: bool = False) -> int:
    if chrome() is None or (still is None and not slides and not shutil.which("ffmpeg")):
        print("needs a Chrome or Chromium, and ffmpeg, on the path; nothing rendered")
        return 1
    html = f"<!doctype html><meta charset='utf-8'>{HOLD}{crud_flipped.build()}"
    async with tab(html, WIDTH, HEIGHT) as page:
        if still is not None:
            still[1].write_bytes(await page.frame(still[0]))
            print(still[1])
            return 0
        if slides:
            (HERE / "slides").mkdir(exist_ok=True)
            for name, second, side in SLIDES:
                out = HERE / "slides" / f"{name}.png"
                out.write_bytes(await page.frame(second, side))
                print(out)
            return 0
        poster = await page.frame(POSTER)
        count = int(crud_flipped.LENGTH * FPS)

        async def frames() -> AsyncIterator[bytes]:
            for n in range(count):
                yield await page.frame(n / FPS)
                if n % 150 == 0:
                    print(f"frame {n} of {count}", flush=True)

        await encode(frames(), HERE / "crud-flipped.mp4", "png", 24)
        (HERE / "crud-flipped.png").write_bytes(poster)
    return 0


def main(argv: list[str]) -> int:
    still = None
    if argv[:1] == ["--still"]:
        still = (float(argv[1]), Path(argv[2]))
    return asyncio.run(render(still, slides=argv[:1] == ["--slides"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
