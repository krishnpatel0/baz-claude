"""Pictures for a report, drawn from the real bytes a step produced: a terminal, a request and
response pair, and a captured screenshot scaled to the same width. All are 1600 px wide."""

from __future__ import annotations

import io
import json
import textwrap
from datetime import UTC, datetime
from functools import cache

from PIL import Image, ImageDraw, ImageFont

WIDTH = 1600
PAD = 16
MAX_LINES = 60
FONTS = ("C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/CascadiaMono.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/System/Library/Fonts/Menlo.ttc",
         "DejaVuSansMono.ttf")
PROMPT = "pentest@kali:~$ "
HIT_BG, HIT_FG = (70, 60, 0), (255, 214, 10)


@cache
def _font(size: int = 16) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for path in FONTS:
        try:
            return ImageFont.truetype(path, size)
        except OSError:
            continue
    return ImageFont.load_default(size=size)


def _cell(font) -> tuple[float, int]:
    ascent, descent = font.getmetrics()
    return font.getlength("M"), ascent + descent + 4


def _wrap(text: str, columns: int) -> list[str]:
    lines: list[str] = []
    for raw in (text or "").replace("\r\n", "\n").replace("\t", "    ").split("\n"):
        raw = "".join(c if c.isprintable() else "·" for c in raw)
        lines += textwrap.wrap(raw, columns, drop_whitespace=False, break_on_hyphens=False) or [""]
    return lines


def _window(lines: list[str], expect: str | None, limit: int = MAX_LINES) -> list[str]:
    """Keep `limit` lines around the line that proves the point and say what was left out."""
    if len(lines) <= limit:
        return lines
    focus = next((i for i, l in enumerate(lines) if expect and expect.lower() in l.lower()), 0)
    start = max(0, min(focus - limit // 3, len(lines) - limit))
    kept = lines[start:start + limit - 2]
    below = len(lines) - start - len(kept)
    return ([f"... {start} lines above not shown ..."] if start else []) + kept + (
        [f"... {below} lines below not shown ..."] if below > 0 else [])


def _footer(image: Image.Image, title: str) -> bytes:
    """A thin bar under the picture: what it shows and when it was taken."""
    bar = 28
    canvas = Image.new("RGB", (image.width, image.height + bar), (24, 26, 30))
    canvas.paste(image, (0, 0))
    stamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    ImageDraw.Draw(canvas).text((PAD, image.height + 6), f"{title[:110]}  -  captured {stamp}",
                                fill=(170, 176, 186), font=_font(13))
    out = io.BytesIO()
    canvas.save(out, "PNG", optimize=True)
    return out.getvalue()


def terminal(command: str, output: str, *, title: str, expect: str | None = None) -> bytes:
    font = _font(16)
    char_w, line_h = _cell(font)
    columns = int((WIDTH - 2 * PAD) // char_w)
    head = _wrap(PROMPT + command.strip(), columns)
    body = _window(_wrap(output.rstrip("\n"), columns), expect)
    image = Image.new("RGB", (WIDTH, PAD * 2 + (len(head) + len(body) + 1) * line_h), (12, 12, 12))
    draw = ImageDraw.Draw(image)
    y = PAD
    for i, line in enumerate(head):
        if i == 0:
            draw.text((PAD, y), PROMPT, fill=(22, 198, 12), font=font)
            draw.text((PAD + font.getlength(PROMPT), y), line[len(PROMPT):], fill=(240, 240, 240), font=font)
        else:
            draw.text((PAD, y), line, fill=(240, 240, 240), font=font)
        y += line_h
    for line in body:
        if expect and expect.lower() in line.lower():
            draw.rectangle((PAD - 4, y - 1, WIDTH - PAD + 4, y + line_h - 3), fill=HIT_BG)
            draw.text((PAD, y), line, fill=HIT_FG, font=font)
        else:
            draw.text((PAD, y), line, fill=(120, 120, 120) if line.startswith("... ") else (204, 204, 204), font=font)
        y += line_h
    draw.text((PAD, y), PROMPT, fill=(22, 198, 12), font=font)
    return _footer(image, title)


def _pretty(message: str) -> str:
    """The message with a JSON body indented, the way a proxy's Pretty tab shows it."""
    head, gap, body = message.rstrip().partition("\n\n")
    try:
        return head + gap + json.dumps(json.loads(body), indent=2, ensure_ascii=False)
    except ValueError:
        return message.rstrip()


def http_pair(request: str, response: str, *, title: str, expect: str | None = None) -> bytes:
    """Request on the left, response on the right."""
    font = _font(15)
    char_w, line_h = _cell(font)
    pane = (WIDTH - 2) // 2
    columns = int((pane - 2 * PAD) // char_w) - 4
    panes = (("Request", _window(_wrap(_pretty(request), columns), None)),
             ("Response", _window(_wrap(_pretty(response), columns), expect)))
    head = 36
    image = Image.new("RGB", (WIDTH, head + PAD * 2 + max(len(p[1]) for p in panes) * line_h), (255, 255, 255))
    draw = ImageDraw.Draw(image)
    for index, (name, lines) in enumerate(panes):
        x0 = index * (pane + 2)
        draw.rectangle((x0, 0, x0 + pane, head), fill=(240, 242, 245))
        draw.text((x0 + PAD, 9), name, fill=(20, 20, 20), font=_font(17))
        y, in_body = head + PAD, False
        for number, line in enumerate(lines, 1):
            draw.text((x0 + 4, y), f"{number:>3}", fill=(130, 130, 130), font=font)
            x = x0 + 4 + font.getlength("    ")
            if index == 1 and expect and expect.lower() in line.lower():
                draw.rectangle((x - 2, y - 1, x0 + pane - 4, y + line_h - 3), fill=(255, 241, 168))
            in_body = in_body or not line.strip()
            key, colon, value = line.partition(":")
            if not in_body and colon and number > 1 and " " not in key:
                draw.text((x, y), key + ":", fill=(163, 21, 21), font=font)
                draw.text((x + font.getlength(key + ":"), y), value, fill=(30, 30, 30), font=font)
            else:
                draw.text((x, y), line, fill=(30, 30, 30), font=font)
            y += line_h
    draw.line((pane + 1, 0, pane + 1, image.height), fill=(200, 200, 200), width=2)
    return _footer(image, title)


def screenshot(data: bytes, *, title: str) -> bytes:
    """A real screenshot, scaled to the common width. Raises when the bytes are not an image."""
    with Image.open(io.BytesIO(data)) as raw:
        image = raw.convert("RGB")
    if image.width != WIDTH:
        image = image.resize((WIDTH, max(1, round(image.height * WIDTH / image.width))), Image.Resampling.LANCZOS)
    return _footer(image, title)
