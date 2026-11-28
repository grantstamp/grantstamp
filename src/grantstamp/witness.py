# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""A witness: it remembers the newest checkpoint it has cosigned for each log, and cosigns a new one
only after a proof that the new one extends the old. A log that shows different histories to
different people cannot get both cosigned by the same witness.

Two ways to run one:

- ``grantstamp witness serve``: the C2SP add-checkpoint endpoint (c2sp.org/tlog-witness). The log
  sends checkpoints and gets cosignatures back.
- ``grantstamp witness cosign``: one pass for a scheduled job, such as GitHub Actions. It fetches the
  newest checkpoint and the tiles it needs, checks consistency itself, cosigns, and hands the
  cosignature to the registry.

Keys use the Go and C2SP private key text: PRIVATE+KEY+<name>+<key id>+<base64(type || seed)>.
"""

from __future__ import annotations

import base64
import json
import os
import threading
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from . import note, tlog
from .mirror import Source, _write_atomic


# ---------------------------------------------------------------- keys
def new_key(name: str) -> tuple[str, str]:
    """A new cosigning key. Returns (private key text, verifier key)."""
    signer = note.Signer(name, note.SIG_COSIGNATURE, Ed25519PrivateKey.generate())
    return private_text(signer), signer.verifier.vkey


def private_text(signer: note.Signer) -> str:
    seed = signer.key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return (f"PRIVATE+KEY+{signer.name}+{signer.verifier.key_id.hex()}+"
            + base64.b64encode(bytes([signer.sig_type]) + seed).decode())


def load_signer(text: str) -> note.Signer:
    parts = text.strip().split("+", 4)
    if len(parts) != 5 or parts[:2] != ["PRIVATE", "KEY"]:
        raise ValueError("a private key reads PRIVATE+KEY+<name>+<key id>+<key>")
    raw = base64.b64decode(parts[4], validate=True)
    if len(raw) != 33 or raw[0] not in (note.SIG_ED25519, note.SIG_COSIGNATURE):
        raise ValueError("not an Ed25519 note or cosignature key")
    signer = note.Signer(parts[2], raw[0], Ed25519PrivateKey.from_private_bytes(raw[1:]))
    if signer.verifier.key_id.hex() != parts[3].lower():
        raise ValueError("the key id does not match the key")
    return signer


# ---------------------------------------------------------------- state
class State:
    """origin -> newest cosigned (size, root), kept in a JSON file. Updated under a lock, written atomically."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.lock = threading.Lock()

    def read(self) -> dict[str, dict[str, Any]]:
        return json.loads(self.path.read_text()) if self.path.is_file() else {}

    def get(self, origin: str) -> tuple[int, bytes]:
        s = self.read().get(origin)
        return (int(s["size"]), base64.b64decode(s["root"])) if s else (0, tlog.EMPTY_ROOT)

    def put(self, origin: str, size: int, root: bytes) -> None:
        doc = self.read()
        doc[origin] = {"size": size, "root": base64.b64encode(root).decode()}   # changes only when the log grows
        _write_atomic(self.path, json.dumps(doc, sort_keys=True, indent=1).encode())


# ---------------------------------------------------------------- add-checkpoint (c2sp.org/tlog-witness)
def add_checkpoint(body: str, logs: list[note.Verifier], state: State, signer: note.Signer,
                   now: int | None = None) -> tuple[int, str, str]:
    """Handle one add-checkpoint request. Returns (HTTP status, content type, body)."""
    plain = "text/plain; charset=utf-8"
    try:
        head, _, rest = body.partition("\n")
        if not head.startswith("old "):
            return 400, plain, "the first line must be: old <size>\n"
        old_text = head[4:]
        if not old_text.isdigit() or (len(old_text) > 1 and old_text[0] == "0"):
            return 400, plain, "bad old size\n"
        old = int(old_text)
        proof: list[bytes] = []
        while True:
            line, _, rest = rest.partition("\n")
            if line == "":
                break
            if len(proof) >= 63:
                return 400, plain, "too many proof lines\n"
            proof.append(base64.b64decode(line, validate=True))
        checkpoint_note = rest
        text, _sigs = note.split_note(checkpoint_note)
        cp = note.Checkpoint.parse(text)
    except ValueError as exc:
        return 400, plain, f"cannot read the request: {exc}\n"
    keys = [v for v in logs if v.name == cp.origin]
    if not keys:
        return 404, plain, "unknown log\n"
    try:
        note.verify_note(checkpoint_note, keys)
    except ValueError:
        return 403, plain, "the checkpoint is not signed by the log\n"
    if old > cp.size:
        return 400, plain, "old size is larger than the checkpoint\n"
    with state.lock:
        have_size, have_root = state.get(cp.origin)
        if old != have_size:
            return 409, "text/x.tlog.size", f"{have_size}\n"
        if cp.size == 0 and cp.root != tlog.EMPTY_ROOT:
            return 422, plain, "an empty tree has the empty root\n"
        if old == 0 and proof:
            return 422, plain, "no proof is needed from an empty tree\n"
        if old == cp.size and have_root != cp.root:
            return 422, plain, "same size, different root\n"
        if not tlog.verify_consistency(old, cp.size, have_root, cp.root, proof):
            return 422, plain, "the consistency proof does not verify\n"
        state.put(cp.origin, cp.size, cp.root)
    return 200, plain, note.cosign(cp, signer, now)


def serve(host: str, port: int, logs: list[note.Verifier], state: State, signer: note.Signer) -> None:
    """Run a witness over HTTP until stopped."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            if self.path.rstrip("/").split("/")[-1] != "add-checkpoint":
                self.send_error(404)
                return
            n = int(self.headers.get("content-length") or 0)
            if n > 64 * 1024:
                self.send_error(413)
                return
            status, ctype, text = add_checkpoint(self.rfile.read(n).decode("utf-8", "replace"), logs, state, signer)
            data = text.encode()
            self.send_response(status)
            self.send_header("content-type", ctype)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, fmt, *args):  # one line per request on stderr
            print(f"{self.address_string()} {fmt % args}", flush=True)

    ThreadingHTTPServer((host, port), Handler).serve_forever()


# ---------------------------------------------------------------- one pass, for a scheduled job
def cosign_once(registry: str, logs: list[note.Verifier], state: State, signer: note.Signer, *,
                submit: bool = True, http: httpx.Client | None = None) -> dict[str, Any]:
    """Fetch the registry's newest checkpoint, check it extends the last one cosigned, cosign it, and
    (with submit) hand the cosignature to the registry. Raises ValueError on anything suspicious."""
    base = registry.rstrip("/")
    h = http or httpx.Client(timeout=60, follow_redirects=True)
    r = h.get(base + "/v1/log/checkpoint/latest")
    r.raise_for_status()
    signed = r.text
    text, _ = note.verify_note(signed, logs)
    cp = note.Checkpoint.parse(text)
    with state.lock:
        old, old_root = state.get(cp.origin)
        if cp.size < old:
            raise ValueError(f"the log shows {cp.size} entries, fewer than the {old} cosigned before")
        src = Source(base + "/log", http=h)
        tiles = tlog.TileTree(cp.size, src.get).tree()
        if tiles.root() != cp.root:
            raise ValueError("the log's tiles do not add up to its signed root")
        proof = tiles.consistency_proof(old)
        if not tlog.verify_consistency(old, cp.size, old_root, cp.root, proof):
            raise ValueError("the log rewrote history since the last cosignature: NOT cosigning")
        state.put(cp.origin, cp.size, cp.root)
    line = note.cosign(cp, signer)
    out: dict[str, Any] = {"origin": cp.origin, "size": cp.size, "from": old, "submitted": False}
    if submit:
        s = h.post(base + "/v1/log/cosign", content=(signed + line).encode())
        s.raise_for_status()
        out["submitted"] = s.json().get("stored", 0) > 0
    out["cosignature"] = line
    return out


def env_key() -> str | None:
    return os.environ.get("GRANTSTAMP_WITNESS_KEY")
