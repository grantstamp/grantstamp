# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Build a layered identity bundle for a file, a directory or an archive.

The bundle is what owners register and what agents send when they check. It
holds only digests: SHA-256 per file, plus sampled 64-bit feature hashes per
similarity layer. The content itself never leaves the machine.

Layers per file:
  sha256   exact identity (any change breaks it; zero false positives)
  chunks   content-defined chunks (survives patches, edits, embedding)
  strings  printable strings / code literals (survives recompiling, porting, decompiling)
  symbols  identifier-like strings (API and symbol names; weaker evidence, stricter thresholds)
  winnow   normalised code k-grams (survives reformatting and renaming in source)
  prose    letters and digits of plain text (survives reflowing, lowercasing and excerpting; 0.7.5)
  dhash    perceptual image hash (survives re-encoding and resizing)
  recipes  features from fingerprint procedures the owner defined (see grantstamp.recipes)
  markers  embedded Grantstamp marker ids (owner-inserted, cheap, strippable)
  manifest a signed grantstamp.json sidecar, if present
"""

from __future__ import annotations

import fnmatch
import hashlib
import io
import mmap
import os
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .. import __version__, brand
from .. import publisher as publisher_mod
from .. import recipes as recipes_mod
from .. import manifest as manifest_mod
from ..markers import find_markers
from . import cdc, prose, strings, winnow
from .filetypes import detect, reads_as_text
from .image import HAVE_PIL, IMAGE_EXTENSIONS, dhash_path
from .background import filter_layer
from .sampling import subsample

FORMAT = "grantstamp.bundle/1"
REF_CAP = 262_144     # features kept per layer per file when registering
QUERY_CAP = 65_536    # features sent per layer per file when checking
WINNOW_MAX_BYTES = 8 * 1024 * 1024
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", ".idea", ".vs"}
ALL_LAYERS = frozenset({"chunks", "strings", "winnow", "prose", "dhash", "markers"})


@dataclass
class Options:
    cap: int = QUERY_CAP
    layers: frozenset[str] = ALL_LAYERS
    max_files: int = 20_000
    max_similarity_bytes: int = 512 * 1024 * 1024
    archives: bool = True
    max_archive_members: int = 10_000
    max_member_bytes: int = 256 * 1024 * 1024
    progress: Callable[[str], None] | None = None
    exclude: tuple[str, ...] = ()
    workers: int = 0  # 0 = auto (parallel for big folders), 1 = no parallelism
    signatures: bool = False  # attach the publisher's signature blob of signed executables (for registering)
    recipe_budget: float = 5.0  # seconds spent on owners' procedures in one fingerprint, at most
    recipe_spent: float = field(default=0.0)
    recipes: tuple[dict[str, Any], ...] = ()  # owner-defined procedures to run on files they apply to
    boilerplate: bool = True  # leave out files that many projects carry word for word (BOILERPLATE)
    excluded: int = field(default=0)
    skipped: int = field(default=0)
    truncated: int = field(default=0)


def _layer(hashes: list[int], cap: int) -> dict[str, Any] | None:
    if not hashes:
        return None
    s, kept, n = subsample(hashes, cap)
    return {"s": s, "n": n, "h": [f"{h:016x}" for h in kept]}


def _features(entry: dict[str, Any], data, size: int, kind: str, name: str, opts: Options) -> None:
    """Fill similarity layers from a bytes-like object (bytes or mmap)."""
    n = min(size, opts.max_similarity_bytes)
    if n < size:
        entry["truncated"] = True
        opts.truncated += 1
    view = data if n == size else memoryview(data)[:n]
    is_code = kind == "code"
    is_text = kind in ("code", "text")
    if "strings" in opts.layers and kind not in ("image", "zip", "tar"):   # an archive read as a file has none, as
        # in the browser checker, which opens no archive (ninth review)
        specific, symbols = strings.split(strings.extract(view, is_code=is_code, is_text=is_text))
        lay = _layer(filter_layer("strings", strings.hashes(specific)), opts.cap)
        if lay:
            entry["strings"] = lay
        lay = _layer(filter_layer("symbols", strings.hashes(symbols)), opts.cap)
        if lay:
            entry["symbols"] = lay
    if "chunks" in opts.layers:
        lay = _layer(filter_layer("chunks", cdc.chunk_hashes(data, n)), opts.cap)
        if lay:
            entry["chunks"] = lay
    if "winnow" in opts.layers and is_text and n <= WINNOW_MAX_BYTES:
        text = bytes(view).decode("latin-1")
        lay = _layer(winnow.fingerprints(text), opts.cap)
        if lay:
            entry["winnow"] = lay
    if "prose" in opts.layers and n <= prose.MAX_BYTES and reads_as_text(kind, bytes(view[:65536]), name):
        # the words of plain text, lowercased, whatever their spacing or line breaks (0.7.5). Winnow stays too, so that
        # stamps and clients from before 0.7.5 still match through it
        lay = _layer(filter_layer("prose", prose.fingerprints(bytes(view), name)), opts.cap)
        if lay:
            entry["prose"] = lay
    if "markers" in opts.layers:
        found = find_markers(view)
        if found:
            entry["markers"] = found
    if kind == "pe" and n == size:
        try:
            who = publisher_mod.read_pe(data)
        except Exception:  # noqa: BLE001  (never let an odd file stop a fingerprint)
            who = None
        if who:
            # the key, by the SHA-256 of its public key, is what the registry compares (0.7.2). The names are shown
            entry["signed_by"] = {k: who[k] for k in ("publisher", "issuer", "key", "expired")}
            if opts.signatures:
                import base64

                entry["signature"] = base64.b64encode(publisher_mod.pe_signature(data) or b"").decode()
    for doc in opts.recipes:
        if opts.recipe_spent >= opts.recipe_budget:
            entry["recipes_skipped"] = True
            break
        if n <= recipes_mod.MAX_INPUT and recipes_mod.applies(doc, kind, name):
            import time as _time

            t0 = _time.monotonic()
            rid = recipes_mod.digest(doc)
            lay = _layer(recipes_mod.hashes(doc, bytes(view), rid), opts.cap)
            opts.recipe_spent += _time.monotonic() - t0
            if lay:
                entry.setdefault("recipes", {})[rid] = lay
    if isinstance(view, memoryview):
        view.release()


def entry_from_bytes(data: bytes, rel: str, opts: Options | None = None) -> dict[str, Any]:
    opts = opts or Options()
    kind = detect(data[:65536], rel)
    entry: dict[str, Any] = {"path": rel, "size": len(data), "kind": kind,
                             "sha256": hashlib.sha256(data).hexdigest()}
    if len(data) == 0:
        return entry
    _features(entry, data, len(data), kind, rel, opts)
    if "dhash" in opts.layers and kind == "image" and HAVE_PIL:
        try:
            from PIL import Image  # type: ignore

            with Image.open(io.BytesIO(data)) as im:
                im = im.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
                px = list(im.getdata())
            bits = 0
            for y in range(8):
                row = px[y * 9:(y + 1) * 9]
                for x in range(8):
                    bits = (bits << 1) | (1 if row[x] < row[x + 1] else 0)
            entry["dhash"] = f"{bits:016x}"
        except Exception:  # noqa: BLE001
            pass
    if Path(rel).name == brand.MANIFEST_FILENAME:
        doc = manifest_mod.parse(data)
        if doc:
            entry["manifest"] = doc
    return entry


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def entry_from_file(path: Path, rel: str, opts: Options) -> list[dict[str, Any]]:
    """Fingerprint one file on disk. Archives also yield one entry per member."""
    size = path.stat().st_size
    with open(path, "rb") as fh:
        head = fh.read(65536)
    kind = detect(head, path.name)
    entry: dict[str, Any] = {"path": rel, "size": size, "kind": kind, "sha256": _sha256_file(path)}
    out = [entry]
    if size == 0:
        return out
    members = _archive_members(path, rel, kind, opts) if kind in ("zip", "tar") and opts.archives else None
    if members is not None:
        # the container gets exact identity and markers; members get every layer
        out.extend(members)
        with open(path, "rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                found = find_markers(mm) if "markers" in opts.layers else []
            finally:
                mm.close()
        if found:
            entry["markers"] = found
        return out
    with open(path, "rb") as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            _features(entry, mm, size, kind, rel, opts)
        finally:
            try:
                mm.close()
            except BufferError:
                pass
    if "dhash" in opts.layers and (kind == "image" or path.suffix.lower() in IMAGE_EXTENSIONS):
        d = dhash_path(path)
        if d:
            entry["dhash"] = d
    if path.name == brand.MANIFEST_FILENAME and size < 1_000_000:
        doc = manifest_mod.parse(path.read_bytes())
        if doc:
            entry["manifest"] = doc
    return out


def _archive_members(path: Path, rel: str, kind: str, opts: Options) -> list[dict[str, Any]] | None:
    """The members of an archive, as entries, or None if it does not open as one, or if no member with any bytes in
    it can be read: then it is fingerprinted as the file it is, so that a text that starts with an archive's magic
    bytes, or ends with an empty archive's directory, or follows the header of an empty member, is read with it
    (eighth and ninth reviews). It then gets the prose layer if its start reads as text, which some 450 NULs of a
    tar header allow only before a text of some 45 KB or more. A member that fails to read, being corrupt, is
    skipped and counted, and the rest are read. A member left out on purpose, too large, past the count or
    boilerplate, counts as read."""
    out: list[dict[str, Any]] = []
    held = 0   # members with bytes in them, read or left out on purpose
    if kind == "zip":
        try:
            zf = zipfile.ZipFile(path)
            infos = [i for i in zf.infolist() if not i.is_dir()]
        except Exception:  # noqa: BLE001  (whatever the zip reader trips on, the file is read as it is)
            return None
        with zf:
            for at, info in enumerate(infos):
                if at >= opts.max_archive_members or info.file_size > opts.max_member_bytes:
                    opts.skipped += 1
                    held += info.file_size > 0
                    continue
                if opts.boilerplate and is_boilerplate(info.filename):
                    opts.excluded += 1
                    held += info.file_size > 0
                    continue
                try:
                    data = zf.read(info)
                except Exception:  # noqa: BLE001  (a corrupt member: zlib.error, a bad CRC, an odd name)
                    opts.skipped += 1
                    continue
                if data:
                    held += 1
                out.append(entry_from_bytes(data, f"{rel}!/{info.filename}", opts))
    else:
        try:
            tf = tarfile.open(path)
        except Exception:  # noqa: BLE001
            return None
        with tf:
            count, members = 0, iter(tf)
            while True:
                try:
                    member = next(members)
                except StopIteration:
                    break
                except Exception:  # noqa: BLE001  (the archive breaks off: what was read stays)
                    break
                if not member.isfile():
                    continue
                if count >= opts.max_archive_members or member.size > opts.max_member_bytes:
                    opts.skipped += 1
                    held += member.size > 0
                    continue
                if opts.boilerplate and is_boilerplate(member.name):
                    opts.excluded += 1
                    held += member.size > 0
                    continue
                try:
                    fh = tf.extractfile(member)
                    data = fh.read() if fh is not None else None
                except Exception:  # noqa: BLE001  (a member cut short)
                    opts.skipped += 1
                    continue
                if data is None:
                    continue
                if data:
                    held += 1
                out.append(entry_from_bytes(data, f"{rel}!/{member.name}", opts))
                count += 1
    return out if held else None


# Files that many projects carry word for word: licence texts, ignore lists, codes of conduct, empty package
# markers. An exact copy of one says nothing about who owns the project, so a fingerprint of a folder leaves them
# out, when registering and when checking alike, unless asked not to. A file fingerprinted on its own is kept.
BOILERPLATE = (
    "license", "license.*", "license-*", "licence", "licence.*", "licence-*", "copying", "copying.*", "unlicense",
    ".gitignore", ".gitattributes", ".gitkeep", ".keep", ".npmignore", ".dockerignore", ".editorconfig",
    "code_of_conduct.*", "code-of-conduct.*", "py.typed",
)


def is_boilerplate(rel: str) -> bool:
    name = rel.lower().rsplit("/", 1)[-1].rsplit("!/", 1)[-1]
    return any(fnmatch.fnmatch(name, pat) for pat in BOILERPLATE)


# Third-party runtime files that ship inside many builds. Registering them would
# claim other people's work and make unrelated products "match". Skipped by
# `grantstamp register` unless --no-default-excludes is given.
DEFAULT_EXCLUDES = (
    "vcruntime*.dll", "msvcp*.dll", "msvcr*.dll", "ucrtbase*.dll", "api-ms-win-*.dll", "concrt*.dll",
    "d3dcompiler_*.dll", "dxcompiler.dll", "dxil.dll", "xinput*.dll", "vulkan-1.dll", "openal*.dll",
    "steam_api*.dll", "steam_api*.so", "libsteam_api*", "eossdk-*.dll", "discord_game_sdk*", "galaxy*.dll",
    "sdl2*.dll", "libsdl2*", "libcef*", "chrome_elf.dll", "icudtl.dat", "unityplayer.dll", "unitycrashhandler*",
    "mono-2.0-*.dll", "monobleedingedge/*", "nvngx_*.dll", "amd_fidelityfx*.dll", "bink2*.dll", "oo2core_*.dll",
    "libgcc_s*", "libstdc++*", "libwinpthread*", "qt5*.dll", "qt6*.dll", "libcrypto*", "libssl*", "zlib1.dll",
    "vcomp*.dll", "vccorlib*.dll", "vcamp*.dll", "mfc1*.dll", "msvcp_*.dll", "d3dx9_*.dll", "d3dx10_*.dll",
    "d3dx11_*.dll", "xaudio2_*.dll", "x3daudio*.dll", "fmod*.dll", "libfmod*", "physx*.dll", "nvphysx*",
    "phonon*.dll", "sdl3*.dll", "libsdl3*", "sdl2_*.dll", "glew32*.dll", "freetype*.dll", "libfreetype*",
    "libpng*.dll", "libjpeg*.dll", "libogg*.dll", "libvorbis*.dll", "ogg.dll", "vorbis*.dll", "bass*.dll",
    "lua5*.dll", "lua51.dll", "libcurl*.dll", "libiconv*", "libintl*", "steamclient*", "tier0*.dll",
    "gameoverlayrenderer*", "nvtt*.dll", "embree*.dll", "tbb*.dll", "oodle*.dll", "granny2*.dll",
)


def _excluded(rel: str, patterns: tuple[str, ...]) -> bool:
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(low, pat) or fnmatch.fnmatch(low, "*/" + pat)
               for pat in patterns)


def fingerprint(path: str | Path, opts: Options | None = None) -> dict[str, Any]:
    """Fingerprint a file or directory into a bundle dict."""
    opts = opts or Options()
    root = Path(path).expanduser()
    if not root.exists():
        raise FileNotFoundError(str(root))
    files: list[dict[str, Any]] = []
    if root.is_file():
        files.extend(entry_from_file(root, root.name, opts))
        kind = "file"
    else:
        kind = "directory"
        todo: list[tuple[Path, str]] = []
        total = 0
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                p = Path(dirpath) / fname
                if p.is_symlink() or not p.is_file():
                    continue
                if len(todo) >= opts.max_files:
                    opts.skipped += 1
                    continue
                rel = p.relative_to(root).as_posix()
                if (opts.exclude and _excluded(rel, opts.exclude)) or (opts.boilerplate and is_boilerplate(rel)):
                    opts.excluded += 1
                    continue
                todo.append((p, rel))
                total += p.stat().st_size
        workers = opts.workers or (min(8, os.cpu_count() or 1) if (len(todo) > 16 and total > 64 << 20) else 1)
        if workers > 1:
            files.extend(_parallel(todo, opts, workers))
        else:
            for p, rel in todo:
                if opts.progress:
                    opts.progress(rel)
                files.extend(entry_from_file(p, rel, opts))
    files.sort(key=lambda e: e["path"])
    used = {rid for e in files for rid in e.get("recipes", {})}
    return {
        **({"recipes": {recipes_mod.digest(d): d for d in opts.recipes if recipes_mod.digest(d) in used}} if used else {}),
        "format": FORMAT,
        "generator": f"grantstamp-py/{__version__}",
        # this copy of grantstamp reads the signature of every Windows executable it reads in full (0.7.2): such a
        # file it did not mark as truncated and reported no signer for carries none
        "signers": "read",
        "root": root.name,
        "kind": kind,
        "files": files,
        "stats": {
            "files": len(files),
            "bytes": sum(e["size"] for e in files if "!/" not in e["path"]),
            "skipped": opts.skipped,
            "truncated": opts.truncated,
            "excluded": opts.excluded,
        },
    }


def _work(args: tuple[str, str, dict[str, Any]]) -> tuple[list[dict[str, Any]], int, int]:
    path, rel, cfg = args
    o = Options(**cfg)
    entries = entry_from_file(Path(path), rel, o)
    return entries, o.skipped, o.truncated


def _parallel(todo: list[tuple[Path, str]], opts: Options, workers: int) -> list[dict[str, Any]]:
    from concurrent.futures import ProcessPoolExecutor

    cfg = {"cap": opts.cap, "layers": opts.layers, "max_similarity_bytes": opts.max_similarity_bytes,
           "archives": opts.archives, "max_archive_members": opts.max_archive_members,
           "max_member_bytes": opts.max_member_bytes, "recipes": opts.recipes, "signatures": opts.signatures}
    out: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for (p, rel), (entries, skipped, truncated) in zip(
                todo, pool.map(_work, [(str(p), rel, cfg) for p, rel in todo], chunksize=4)):
            if opts.progress:
                opts.progress(rel)
            out.extend(entries)
            opts.skipped += skipped
            opts.truncated += truncated
    return out


def summarize(bundle: dict[str, Any]) -> dict[str, Any]:
    layers = {"chunks": 0, "strings": 0, "symbols": 0, "winnow": 0, "prose": 0, "dhash": 0, "markers": 0,
              "recipes": 0}
    for e in bundle["files"]:
        layers["recipes"] += sum(len(lay["h"]) for lay in e.get("recipes", {}).values())
        for k in ("chunks", "strings", "symbols", "winnow", "prose"):
            if k in e:
                layers[k] += len(e[k]["h"])
        if "dhash" in e:
            layers["dhash"] += 1
        layers["markers"] += len(e.get("markers", []))
    return {"files": len(bundle["files"]), "bytes": bundle["stats"]["bytes"], "features": layers}


def strip_for_query(bundle: dict[str, Any]) -> dict[str, Any]:
    """A copy without manifests' bulky fields; manifests are sent as hints instead."""
    out = dict(bundle)
    out["files"] = []
    for e in bundle["files"]:
        e2 = {k: v for k, v in e.items() if k != "manifest"}
        if "manifest" in e:
            e2["manifest_hint"] = {"stamp": e["manifest"].get("stamp"), "owner": e["manifest"].get("owner")}
        out["files"].append(e2)
    return out
