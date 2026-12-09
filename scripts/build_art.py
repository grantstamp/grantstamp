#!/usr/bin/env python3
"""Draw the site's security-print artwork: guilloche line work like that on banknotes and certificates.

1. The rosette around the Grantstamp seal on the home page, written into index.html between
   ``<!-- art:rosette -->`` markers. Three inks, each a single curve repeated by <use>, so the page stays small.
2. ``assets/guilloche-band.svg``: interlaced waves behind page headings.
3. ``assets/guilloche-edge.svg``: a thin repeating edge for documents (stamps, check results).

Run by scripts/build_site.py; can also be run on its own. Deterministic: the same output every time.
"""

from __future__ import annotations

import math
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "src" / "grantstamp" / "site"

# The seal, as on the favicon and the LinkedIn page: two rings and a G.
SEAL = ('<circle cx="0" cy="0" r="{r1}" fill="none" stroke="currentColor" stroke-width="{w1}"/>'
        '<circle cx="0" cy="0" r="{r2}" fill="none" stroke="currentColor" stroke-width="{w2}"/>'
        '<path d="{g}" fill="none" stroke="currentColor" stroke-width="{w1}" stroke-linecap="round" '
        'stroke-linejoin="round"/>')


def seal(scale: float) -> str:
    """The seal centred on 0,0, drawn from the 64-unit favicon geometry."""
    k = scale / 32
    g = (f"M{8.5 * k:.2f} {-8.5 * k:.2f}A{12 * k:.2f} {12 * k:.2f} 0 1 0 {12 * k:.2f} 0H{1 * k:.2f}")
    return SEAL.format(r1=f"{29 * k:.2f}", r2=f"{21 * k:.2f}", w1=f"{4 * k:.2f}", w2=f"{2 * k:.2f}", g=g)


def curve(radius: float, waves: list[tuple[float, int, float]], points: int = 540) -> str:
    """A closed curve r(t) = radius + sum(a * sin(n t + phase)), as SVG path data."""
    out = []
    for i in range(points):
        t = 2 * math.pi * i / points
        r = radius + sum(a * math.sin(n * t + ph) for a, n, ph in waves)
        out.append(f"{r * math.cos(t):.1f} {r * math.sin(t):.1f}")
    return "M" + "L".join(out) + "Z"


def layer(name: str, radius: float, waves: list[tuple[float, int, float]], copies: int, period: float,
          sweep: float = 0.5) -> str:
    """One ink: the curve, and copies of it turned a little each time. The copies cover only part of one
    lobe (``sweep``), so they twist into ribbons with the dark showing between them, as on a banknote."""
    step = period * sweep / copies
    uses = "".join(f'<use href="#{name}-c" transform="rotate({k * step:.3f})"/>' for k in range(1, copies))
    return (f'<g class="ink ink-{name}"><path id="{name}-c" d="{curve(radius, waves)}"/>{uses}</g>')


def disc(name: str, body: str) -> str:
    """One disc of the rosette: a drawing of its own on the shared centre. The page turns and beats the box
    around each drawing, which the browser moves as a finished picture, without redrawing the line work."""
    return (f'<div class="disc disc-{name}"><svg viewBox="-330 -330 660 660" focusable="false">{body}</svg></div>')


def rosette() -> str:
    """Five discs stacked on one centre: the lettering, the three inks and the seal."""
    micro = ("GRANTSTAMP / AI TOOLS ASK THE OWNER FIRST / OWNERS ANSWER FOR THEIR CLAIMS / "
             "EVERY ENTRY LOGGED AND WITNESSED / ")
    return (
        '<div class="rosette" aria-hidden="true">'
        + disc("text", '<defs><path id="micro-ring" d="M0 -306A306 306 0 1 1 0 306A306 306 0 1 1 0 -306"/></defs>'
               '<circle class="ring" r="292"/><circle class="ring" r="298"/>'
               '<text class="micro"><textPath href="#micro-ring" textLength="1915" lengthAdjust="spacing">'
               + micro * 2 + '</textPath></text>')
        + disc("outer", layer("outer", 250, [(20, 14, 0.0), (6, 42, 0.4)], 15, 360 / 14))
        + disc("middle", layer("middle", 176, [(30, 9, 0.0), (7, 27, 1.1)], 13, 360 / 9))
        + disc("inner", layer("inner", 112, [(12, 18, 0.0)], 10, 360 / 18) + '<circle class="ring" r="92"/>')
        + disc("seal", '<g class="seal-mark">' + seal(74) + '</g>')
        + '</div>'
    )


def band() -> str:
    """Interlaced waves for the background of page headings."""
    paths = []
    inks = [("#6c4fd0", 0.22), ("#19a98f", 0.20)]
    for j in range(32):
        ink, op = inks[j % 2]
        y0 = 36 + j * 6.5
        pts = []
        for i in range(0, 1201, 6):
            x = i
            y = y0 + 26 * math.sin(x / 95 + j * 0.42) + 9 * math.sin(x / 31 + j * 0.9)
            pts.append(f"{x} {y:.1f}")
        paths.append(f'<path d="M{"L".join(pts)}" stroke="{ink}" stroke-opacity="{op}"/>')
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 280" preserveAspectRatio="xMaxYMid slice" '
            'fill="none" stroke-width="1">' + "".join(paths) + "</svg>\n")


def edge() -> str:
    """A fine repeating edge: four waves a quarter-turn apart, braided like the border of a certificate."""
    strands = []
    for k, ink in enumerate(("#5a3ea6", "#19a98f", "#5a3ea6", "#19a98f")):
        pts = "L".join(f"{x / 4:g} {5 + 3.4 * math.sin((x / 64 + k / 4) * 2 * math.pi):.2f}" for x in range(0, 65))
        strands.append(f'<path d="M{pts}" stroke="{ink}"/>')
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 10" width="16" height="10" fill="none" '
            'stroke-width="0.7">' + "".join(strands) + "</svg>\n")


def rule() -> str:
    """The footer's engraved line: the three inks of the rosette, braided. It sits on black in both themes,
    so it carries the light inks. The tile repeats without a seam, so it can drift along the line."""
    strands = []
    for k, ink in enumerate(("#a77ef0", "#25a9b0", "#cf8a2e")):
        pts = "L".join(f"{x / 2:g} {12 + 6.2 * math.sin((x / 240 + k / 3) * 2 * math.pi) + 2.4 * math.sin((x / 80 + k / 6) * 2 * math.pi):.2f}"
                       for x in range(0, 241))
        strands.append(f'<path d="M{pts}" stroke="{ink}"/>')
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 24" width="120" height="24" fill="none" '
            'stroke-width="0.9" stroke-linecap="round">' + "".join(strands) + "</svg>\n")


def write_all(site: Path = SITE) -> None:
    (site / "assets" / "guilloche-rule.svg").write_text(rule())
    (site / "assets" / "guilloche-band.svg").write_text(band())
    (site / "assets" / "guilloche-edge.svg").write_text(edge())
    index = site / "index.html"
    if index.exists():
        text = index.read_text()
        new = re.sub(r"<!-- art:rosette -->.*?<!-- /art:rosette -->",
                     lambda _m: "<!-- art:rosette -->" + rosette() + "<!-- /art:rosette -->", text, flags=re.S)
        if new != text:
            index.write_text(new)


if __name__ == "__main__":
    write_all()
    print("artwork written")
