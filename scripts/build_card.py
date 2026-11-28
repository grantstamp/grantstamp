#!/usr/bin/env python3
"""Render the link-preview card (assets/og.png, 1200x630) and the home-screen icon (assets/touch-icon.png,
180x180) from the site's own rosette, font and seal. Run after build_site.py when the rosette or the wording
changes. Needs: pip install playwright pillow && playwright install chromium

    python scripts/build_card.py
"""
import re
import sys
import tempfile
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

SITE = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "src" / "grantstamp" / "site"
ASSETS = SITE / "assets"
rosette = re.search(r"<!-- art:rosette -->(.*?)<!-- /art:rosette -->", (SITE / "index.html").read_text(), re.S).group(1)
font = (ASSETS / "fonts" / "archivo-latin-wdth-normal.woff2").as_uri()
SEAL = ('<svg viewBox="0 0 64 64" aria-hidden="true"><circle cx="32" cy="32" r="29" fill="none" stroke="currentColor" stroke-width="4"/>'
        '<circle cx="32" cy="32" r="21" fill="none" stroke="currentColor" stroke-width="2"/>'
        '<path d="M40.5 23.5A12 12 0 1 0 44 32H33" fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>')

BASE = f"""
@font-face {{ font-family: Archivo; src: url("{font}") format("woff2"); font-stretch: 62% 125%; font-weight: 100 900; }}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; }}
.rosette {{ width: 100%; height: 100%; display: block; overflow: visible; color: #fff; }}
.rosette .ink {{ fill: none; stroke-width: 0.75; }}
.rosette .ink-outer {{ stroke: #9a80ff; stroke-opacity: 0.6; }}
.rosette .ink-middle {{ stroke: #22c3a6; stroke-opacity: 0.62; }}
.rosette .ink-inner {{ stroke: #f0bf5c; stroke-opacity: 0.72; }}
.rosette .ring {{ fill: none; stroke: rgba(255,255,255,.28); stroke-width: .8; }}
.rosette .micro {{ fill: rgba(236,231,255,.55); font: 600 7.2px Archivo; font-stretch: 112%; letter-spacing: .08em; }}
.rosette .seal-mark {{ color: #fff; filter: drop-shadow(0 0 18px rgba(164,140,255,.55)); }}
"""

OG = f"""<!doctype html><html><head><meta charset="utf-8"><style>{BASE}
body {{ width: 1200px; height: 630px; overflow: hidden; font-family: Archivo; color: #fff;
        background: radial-gradient(60% 80% at 78% 40%, rgba(108,79,208,.45), transparent 70%), #15102e; position: relative; }}
.art {{ position: absolute; width: 720px; height: 720px; right: -150px; top: -45px; }}
.text {{ position: absolute; left: 80px; top: 80px; bottom: 64px; width: 640px; display: flex; flex-direction: column; }}
.brand {{ display: flex; align-items: center; gap: 16px; font: 700 34px Archivo; font-stretch: 112%; }}
.brand svg {{ width: 54px; height: 54px; color: #fff; }}
h1 {{ font: 800 104px/0.94 Archivo; font-stretch: 125%; letter-spacing: -0.02em; margin: auto 0 28px; }}
p {{ font: 400 29px/1.38 Archivo; color: #d9d3f5; margin: 0 0 auto; max-width: 560px; }}
.rule {{ position: absolute; left: 0; right: 0; bottom: 0; height: 10px; background: linear-gradient(90deg, #a48cff 0 34%, #19a98f 34% 67%, #e9b44c 67%); }}
.url {{ font: 600 25px Archivo; font-stretch: 110%; color: #a48cff; margin-top: 30px; }}
</style></head><body>
<div class="art">{rosette}</div>
<div class="text"><div class="brand">{SEAL}<span>Grantstamp</span></div>
<h1>Agents ask first.</h1>
<p>An open ownership registry for AI agents to check before they touch a file.</p>
<div class="url">grantstamp.io</div></div><div class="rule"></div>
</body></html>"""

ICON = f"""<!doctype html><html><head><meta charset="utf-8"><style>{BASE}
body {{ width: 180px; height: 180px; overflow: hidden; background: #fff; display: grid; place-items: center; }}
svg {{ width: 132px; height: 132px; color: #5a3ea6; }}
</style></head><body>{SEAL}</body></html>"""


def shoot(page, html, size, out):
    page.set_viewport_size({"width": size[0], "height": size[1]})
    src = WORK / (out.stem + ".html")   # a file page, so it may load the font file
    src.write_text(html)
    page.goto(src.as_uri())
    page.evaluate("document.fonts.ready")
    page.wait_for_timeout(300)
    page.screenshot(path=str(out), clip={"x": 0, "y": 0, "width": size[0], "height": size[1]})
    im = Image.open(out).convert("RGB")
    if size[0] > 600:  # the card: 256 dithered colours keep it small without banding the glow
        im = im.quantize(colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.FLOYDSTEINBERG)
    im.save(out, optimize=True)
    print(out, im.size, out.stat().st_size, "bytes")


WORK = Path(tempfile.mkdtemp(prefix="grantstamp-card-"))
with sync_playwright() as p:
    b = p.chromium.launch()
    page = b.new_page(device_scale_factor=1)
    shoot(page, OG, (1200, 630), ASSETS / "og.png")
    shoot(page, ICON, (180, 180), ASSETS / "touch-icon.png")
    b.close()
