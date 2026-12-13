"""Make the landing page's video from the animated SVG.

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
import json
import shutil
import subprocess
import sys
import tempfile
import urllib.request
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


async def render(still: tuple[float, Path] | None, slides: bool = False) -> int:
    chrome = next(
        (c for c in ("google-chrome", "chromium", "chromium-browser") if shutil.which(c)), None
    )
    if chrome is None or (still is None and not slides and not shutil.which("ffmpeg")):
        print("needs a Chrome or Chromium, and ffmpeg, on the path; nothing rendered")
        return 1
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        page = Path(profile) / "frame.html"
        page.write_text(f"<!doctype html><meta charset='utf-8'>{HOLD}{crud_flipped.build()}")
        browser = subprocess.Popen(
            [
                chrome,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--hide-scrollbars",
                "--remote-debugging-port=0",
                f"--user-data-dir={profile}",
                f"--window-size={WIDTH},{HEIGHT}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            port_file = Path(profile) / "DevToolsActivePort"
            for _ in range(600):
                if port_file.exists() and port_file.read_text().strip():
                    break
                await asyncio.sleep(0.1)
            else:
                print("Chrome did not start within a minute; nothing rendered")
                return 1
            port = port_file.read_text().split()[0]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=10) as response:
                target = next(t for t in json.load(response) if t["type"] == "page")
            async with websockets.connect(target["webSocketDebuggerUrl"], max_size=None) as socket:
                tab = Tab(socket)
                await tab.call(
                    "Emulation.setDeviceMetricsOverride",
                    width=WIDTH,
                    height=HEIGHT,
                    deviceScaleFactor=1,
                    mobile=False,
                )
                await tab.call("Page.enable")
                await tab.call("Page.navigate", url=page.as_uri())
                await asyncio.sleep(1)
                if still is not None:
                    still[1].write_bytes(await tab.frame(still[0]))
                    print(still[1])
                    return 0
                if slides:
                    (HERE / "slides").mkdir(exist_ok=True)
                    for name, second, side in SLIDES:
                        out = HERE / "slides" / f"{name}.png"
                        out.write_bytes(await tab.frame(second, side))
                        print(out)
                    return 0
                poster = await tab.frame(POSTER)
                video = HERE / "crud-flipped.mp4"
                draft = video.with_suffix(
                    ".part.mp4"
                )  # the old video stays until this one is whole
                encoder = subprocess.Popen(
                    [
                        "ffmpeg", "-y", "-loglevel", "error",
                        "-f", "image2pipe", "-framerate", str(FPS), "-c:v", "png", "-i", "-",
                        "-c:v", "libx264", "-preset", "slow", "-crf", "24",
                        "-pix_fmt", "yuv420p", "-movflags", "+faststart",
                        str(draft),
                    ],
                    stdin=subprocess.PIPE,
                )  # fmt: skip
                assert encoder.stdin is not None
                frames = int(crud_flipped.LENGTH * FPS)
                try:
                    for n in range(frames):
                        encoder.stdin.write(await tab.frame(n / FPS))
                        if n % 150 == 0:
                            print(f"frame {n} of {frames}", flush=True)
                    encoder.stdin.close()
                except BaseException:  # a frame or the pipe failed, or the run was interrupted
                    encoder.kill()
                    encoder.wait()
                    draft.unlink(missing_ok=True)
                    raise
                if encoder.wait() != 0:
                    draft.unlink(missing_ok=True)
                    print("ffmpeg failed; the video and its still are as they were")
                    return 1
                draft.replace(video)
                (HERE / "crud-flipped.png").write_bytes(poster)
                print(video, f"{video.stat().st_size / 1e6:.1f} MB")
                return 0
        finally:
            browser.terminate()
            browser.wait()


def main(argv: list[str]) -> int:
    still = None
    if argv[:1] == ["--still"]:
        still = (float(argv[1]), Path(argv[2]))
    return asyncio.run(render(still, slides=argv[:1] == ["--slides"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
