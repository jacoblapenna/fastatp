"""Render "What is FastATP?", the film the landing page opens on.

    python website/video/what_is_fastatp.py                    writes the three files below
    python website/video/what_is_fastatp.py --still 27 OUT.png one frame, at that second

`what_is_fastatp.js` draws the film, one frame for any second. This gives it
the goose and the name from `brand/`, steps it in a headless Chrome, and
writes `what-is-fastatp.mp4`, its still `what-is-fastatp.png`, and
`what-is-fastatp-play.png`, the same still with a play button for the README,
which cannot play a video. All three are committed, so render when the film
has changed, not for the fun of it.

Needs what `render.py` needs. The letters are Space Grotesk, kept beside this
file with its license, so the film is the same on any machine.
"""

import asyncio
import base64
import json
import re
import shutil
import sys
from collections.abc import AsyncIterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from render import FPS, HERE, Tab, chrome, encode, tab

BRAND = HERE.parent.parent / "brand"
MARK = HERE.parent.parent / "tutorials" / "conductor" / "src" / "brand" / "brand.js"
SIZE = 1080
POSTER = 7.3  # seconds: the first caption, with all three peers signed up
PLAY = """g=c;group(540,345,.8,1,()=>{dot(0,0,108,C.orange);
g.beginPath();g.moveTo(-34,-54);g.lineTo(58,0);g.lineTo(-34,54);g.closePath();g.fillStyle=C.ink;g.fill();});"""


def page() -> str:
    mark = MARK.read_text(encoding="utf-8")
    goose = re.search(r"goose =\s*'([^']+)'", mark)
    skein = re.search(r"skein = (\[\[.*?\]\]);", mark)
    assert goose and skein, f"{MARK} no longer holds the goose and the skein"
    word = json.loads((BRAND / "wordmark.json").read_text(encoding="utf-8"))
    brand = {
        "goose": goose[1],
        "skein": json.loads(skein[1]),
        "fast": word["fast"],
        "atp": word["atp"],
    }
    script = (HERE / "what_is_fastatp.js").read_text(encoding="utf-8")
    font = base64.b64encode((HERE / "SpaceGrotesk.woff2").read_bytes()).decode()
    return (
        "<!doctype html><meta charset='utf-8'><style>@font-face{font-family:'Space Grotesk';"
        f"font-weight:500 700;src:url(data:font/woff2;base64,{font})}}</style>"
        f"<canvas width='{SIZE}' height='{SIZE}'></canvas>"
        f"<script>const BRAND = {json.dumps(brand)};\n{script}\n"
        "const canvas = document.querySelector('canvas'), c = canvas.getContext('2d');"
        "const ready = document.fonts.load('700 70px \"Space Grotesk\"');</script>"
    )


async def picture(at: Tab, second: float, kind: str = "png", extra: str = "") -> bytes:
    answer = await at.call(
        "Runtime.evaluate",
        expression=f"ready.then(()=>{{draw(c,{second:.4f});{extra}"
        f"return canvas.toDataURL('image/{kind}',.97)}})",
        awaitPromise=True,
        returnByValue=True,
    )
    if "exceptionDetails" in answer:
        raise RuntimeError(f"second {second}: {answer['exceptionDetails']}")
    return base64.b64decode(answer["result"]["value"].split(",")[1])


async def render(still: tuple[float, Path] | None) -> int:
    if chrome() is None or (still is None and not shutil.which("ffmpeg")):
        print("needs a Chrome or Chromium, and ffmpeg, on the path; nothing rendered")
        return 1
    async with tab(page(), SIZE, SIZE) as film:
        if still is not None:
            still[1].write_bytes(await picture(film, still[0]))
            print(still[1])
            return 0
        length = await film.call("Runtime.evaluate", expression="LENGTH")

        async def frames() -> AsyncIterator[bytes]:
            for n in range(int(length["result"]["value"] * FPS)):
                yield await picture(film, n / FPS, "jpeg")

        await encode(frames(), HERE / "what-is-fastatp.mp4", "mjpeg", 22)
        (HERE / "what-is-fastatp.png").write_bytes(await picture(film, POSTER))
        (HERE / "what-is-fastatp-play.png").write_bytes(await picture(film, POSTER, extra=PLAY))
    return 0


def main(argv: list[str]) -> int:
    still = (float(argv[1]), Path(argv[2])) if argv[:1] == ["--still"] else None
    return asyncio.run(render(still))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
