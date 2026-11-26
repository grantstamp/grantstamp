"""The in-browser checker must compute exactly the same features as Python."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from grantstamp.fingerprint import strings
from grantstamp.fingerprint.filetypes import detect
from grantstamp.fingerprint.sampling import DOMAIN_STRING, h64
from grantstamp.markers import find_markers, marker

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "src" / "grantstamp" / "site" / "assets" / "grantstamp-check.js"

NODE_SCRIPT = """
import { readFileSync } from "node:fs";
const mod = await import(process.argv[2]);
const out = [];
for (const f of process.argv.slice(3)) {
  const bytes = new Uint8Array(readFileSync(f));
  const kind = mod.detect(bytes, f);
  const feats = mod.extractStrings(bytes, { isCode: kind === "code", isText: kind === "code" || kind === "text" });
  const { specific, symbols } = mod.splitFeatures(feats);
  const hs = (await Promise.all(specific.map(mod.stringHash))).sort();
  const hy = (await Promise.all(symbols.map(mod.stringHash))).sort();
  out.push({ file: f, kind, hashes: hs, symbols: hy, markers: mod.findMarkers(bytes) });
}
console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_matches_python(tmp_path, builds):
    sid = "stamp_0k3x9m2q7v4r8t6w"
    files = [builds["release"], builds["stripped"], ROOT / "examples" / "toygame" / "src" / "game.c"]
    extra = tmp_path / "notes.txt"
    extra.write_text('Dialogue: "Welcome aboard, courier" and \\n escapes\nPlain line of readable text here\n')
    utf = tmp_path / "wide.bin"
    utf.write_bytes(b"\x00\x01" + ("Wide string resource " + marker(sid)).encode("utf-16-le") + os.urandom(64))
    files += [extra, utf]
    script = tmp_path / "parity.mjs"
    script.write_text(NODE_SCRIPT)
    res = subprocess.run(["node", str(script), JS.as_uri(), *map(str, files)], capture_output=True, text=True,
                         check=True)
    js = {r["file"]: r for r in json.loads(res.stdout)}
    for f in files:
        data = Path(f).read_bytes()
        kind = detect(data[:65536], str(f))
        feats = strings.extract(data, is_code=kind == "code", is_text=kind in ("code", "text"))
        specific, symbols = strings.split(feats)
        py_hashes = sorted(f"{h64(DOMAIN_STRING, s.encode('ascii')):016x}" for s in specific)
        py_symbols = sorted(f"{h64(DOMAIN_STRING, s.encode('ascii')):016x}" for s in symbols)
        r = js[str(f)]
        assert r["kind"] == kind, f
        assert r["hashes"] == py_hashes, f
        assert r["symbols"] == py_symbols, f
        assert r["markers"] == find_markers(data), f
    assert js[str(utf)]["markers"] == [sid]
