# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Anchors: a log's cosigned checkpoints, timestamped in Bitcoin with OpenTimestamps.

A scheduled job calls ``run`` every few minutes. At most once an hour, when the log has grown since the
last anchor, it saves the newest cosigned checkpoint as ``<size>.checkpoint`` and timestamps that file
with ``ots stamp``. On the same hourly pass it upgrades the timestamps that are still pending, which
completes them once Bitcoin has confirmed them, usually within a few hours.

``index.json`` lists the anchors, oldest first::

    {"log": "<origin>", "checked": <unix time>,
     "anchors": [{"size": 8, "root": "<base64>", "file": "8.checkpoint", "saved": <unix time>,
                  "witnessed": <unix time>, "bitcoin": <block height or null>}]}

``witnessed`` is the time by which the witness quorum had cosigned the checkpoint. It bounds, from
above, when every entry in the checkpoint existed. ``bitcoin`` is the first block that commits to the
file, once the timestamp is complete. The anchor files keep cosigned checkpoints for good: the registry
itself keeps only its newest cosigned sizes.

``check`` is what ``grantstamp audit --anchors`` runs: every anchor must carry the log's signature and
its witness quorum, and the current log must still contain the anchored tree.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

import httpx

from . import note, tlog

INDEX = "index.json"
EVERY = 3600          # seconds between two anchoring passes
SLACK = 300           # a pass up to this much early still counts, since the job runs every 5 minutes
HEIGHT = re.compile(r"BitcoinBlockHeaderAttestation\((\d+)\)")


class AnchorError(ValueError):
    pass


def quorum_time(times: dict[str, int], policy: note.Policy) -> int | None:
    """The time by which enough witnesses had cosigned, under the policy's quorum: the earliest
    cosignature time at which the witnesses that had cosigned by then satisfy the quorum."""
    if policy.quorum == "none":
        return None
    for t in sorted(set(times.values())):
        if policy.satisfied({n for n, tt in times.items() if tt <= t}):
            return t
    return None


def load_index(folder: Path) -> dict[str, Any]:
    f = folder / INDEX
    if not f.is_file():
        return {"log": None, "checked": 0, "anchors": []}
    data = json.loads(f.read_text())
    if not isinstance(data, dict) or not isinstance(data.get("anchors"), list):
        raise AnchorError(f"{f} is not an anchor index")
    return data


def save_index(folder: Path, index: dict[str, Any]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    tmp = folder / (INDEX + ".tmp")
    tmp.write_text(json.dumps(index, indent=1, sort_keys=True) + "\n")
    tmp.replace(folder / INDEX)


def bitcoin_height(info: str) -> int | None:
    """The lowest Bitcoin block named in the output of `ots info`, or None while it is pending."""
    heights = [int(h) for h in HEIGHT.findall(info)]
    return min(heights) if heights else None


def _ots(ots: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([ots, *args], capture_output=True, text=True, timeout=300)


def due(index: dict[str, Any], now: int, every: int = EVERY) -> bool:
    return now - int(index.get("checked") or 0) >= every - SLACK


def run(registry: str, folder: str | Path, policy: note.Policy, *, every: int = EVERY, ots: str = "ots",
        http: httpx.Client | None = None, now: int | None = None, force: bool = False) -> dict[str, Any]:
    """One pass of the hourly job. Returns what it did. Raises AnchorError when the registry's
    checkpoint fails its checks: nothing is anchored then."""
    folder = Path(folder)
    index = load_index(folder)
    t = int(time.time()) if now is None else now
    if not force and not due(index, t, every):
        return {"due": False}
    h = http or httpx.Client(timeout=60, follow_redirects=True)
    r = h.get(registry.rstrip("/") + "/log/checkpoint")
    r.raise_for_status()
    text = r.text
    try:
        verified = note.verify_checkpoint(text, policy, now=t)
    except ValueError as exc:
        raise AnchorError(f"the registry's checkpoint failed its checks: {exc}") from exc
    cp = verified.checkpoint
    if index.get("log") not in (None, cp.origin):
        raise AnchorError(f"this folder anchors {index['log']}, not {cp.origin}")
    index["log"] = cp.origin
    done: dict[str, Any] = {"due": True, "anchored": None, "completed": [], "not_stamped": []}
    last = index["anchors"][-1] if index["anchors"] else None
    root = base64.b64encode(cp.root).decode()
    if last is not None and cp.size < int(last["size"]):
        raise AnchorError(f"the registry shows {cp.size} entries, fewer than the {last['size']} anchored before")
    if last is not None and cp.size == int(last["size"]) and root != last.get("root"):
        raise AnchorError(f"FORK: the checkpoint at {cp.size} entries has a different root from the one anchored before")
    if last is not None and cp.size > int(last["size"]):
        # a larger log must extend the one anchored before: checked against the registry's own tiles
        from .mirror import Source

        try:
            tree = tlog.TileTree(cp.size, Source(registry.rstrip("/") + "/log", http=h).get, cp.root).tree()
            proof = tree.consistency_proof(int(last["size"]))
            consistent = tlog.verify_consistency(int(last["size"]), cp.size, base64.b64decode(last["root"]),
                                                 cp.root, proof)
        except (OSError, ValueError, httpx.HTTPError) as exc:
            raise AnchorError(f"cannot check that the log extends the last anchor: {exc}") from exc
        if not consistent:
            raise AnchorError(f"FORK: the log at {cp.size} entries does not extend the one anchored at {last['size']}")
    if last is None or cp.size > int(last["size"]):
        name = f"{cp.size}.checkpoint"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text)    # kept even if the timestamp fails below: the next pass stamps it
        index["anchors"].append({"size": cp.size, "root": root, "file": name, "saved": t,
                                 "witnessed": quorum_time(verified.cosigned, policy), "bitcoin": None})
        done["anchored"] = cp.size
    for a in index["anchors"]:
        if a.get("bitcoin") is not None:
            continue
        proof = folder / (a["file"] + ".ots")
        if not proof.is_file():
            stamped = _ots(ots, "stamp", str(folder / a["file"]))
            if stamped.returncode != 0 or not proof.is_file():
                done["not_stamped"].append(a["size"])
                continue
        _ots(ots, "upgrade", str(proof))          # fails harmlessly while the calendars wait for Bitcoin
        for bak in folder.glob("*.bak"):
            bak.unlink()
        height = bitcoin_height(_ots(ots, "info", str(proof)).stdout)
        if height is not None:
            a["bitcoin"] = height
            done["completed"].append(a["size"])
    index["checked"] = t
    save_index(folder, index)
    return done


def covering(index: dict[str, Any], seq: int) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """For log entry ``seq``: the earliest anchor that contains it, and the latest one that does not."""
    before = after = None
    for a in sorted(index.get("anchors", []), key=lambda x: int(x["size"])):
        if int(a["size"]) >= seq:
            after = a
            break
        before = a
    return after, before


def check(fetch: Callable[[str], bytes], policy: note.Policy, tree: tlog.Tree) -> dict[str, Any]:
    """Check every anchor against the current log. ``fetch(path)`` reads a file of the anchor folder.
    ``tree`` is the current log's tree, already tied to a verified checkpoint."""
    try:
        index = json.loads(fetch(INDEX))
    except (OSError, ValueError, httpx.HTTPError) as exc:
        raise AnchorError(f"cannot read the anchor index: {exc}") from exc
    report: dict[str, Any] = {"anchors": 0, "bitcoin": 0, "pending": 0, "problems": [], "first": None, "last": None}
    for a in index.get("anchors", []):
        size, name = int(a.get("size", 0)), str(a.get("file", ""))
        try:
            text = fetch(name).decode("utf-8")
            verified = note.verify_checkpoint(text, policy)
        except (OSError, ValueError, httpx.HTTPError) as exc:
            report["problems"].append(f"anchor at size {size}: {exc}")
            continue
        cp = verified.checkpoint
        if cp.size != size or base64.b64encode(cp.root).decode() != a.get("root"):
            report["problems"].append(f"anchor at size {size}: the index does not match the anchored checkpoint")
            continue
        if size > tree.size:
            report["problems"].append(f"anchor at size {size}: the log now has only {tree.size} entries")
            continue
        if tlog.Tree(size, tree.subtree).root() != cp.root:
            report["problems"].append(f"anchor at size {size}: the current log no longer contains the anchored tree")
            continue
        report["anchors"] += 1
        report["bitcoin" if a.get("bitcoin") is not None else "pending"] += 1
        report["first"] = report["first"] or a.get("saved")
        report["last"] = a.get("saved")
    return report
