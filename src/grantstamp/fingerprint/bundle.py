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
import re
import tarfile
import zipfile
from dataclasses import dataclass, field
from functools import lru_cache
from glob import escape
from pathlib import Path
from typing import Any, Callable

from .. import __version__, brand
from .. import hints as hints_mod
from .. import publisher as publisher_mod
from .. import recipes as recipes_mod
from .. import manifest as manifest_mod
from ..markers import find_markers
from . import cdc, prose, strings, winnow
from .filetypes import CODE_EXTENSIONS, detect, reads_as_text
from .image import HAVE_PIL, IMAGE_EXTENSIONS, dhash_path
from .background import filter_layer
from .sampling import subsample

FORMAT = "grantstamp.bundle/1"
REF_CAP = 262_144     # features kept per layer per file when registering
QUERY_CAP = 65_536    # features sent per layer per file when checking
WINNOW_MAX_BYTES = 8 * 1024 * 1024
ANSWERS_SUFFIX = ".grantstamp-answers.json"   # an owner's answers about a project (report.py), and never part of one
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", ".idea", ".vs"}
# What tools make from a project's files, and make again when it is gone. A registration passes over it and says so,
# and a check reads it as before (0.7.9)
MADE = {".godot", ".gradle", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox", ".dart_tool"}
FETCHED = {"node_modules"}   # which every fingerprint of a folder passes over. A registration says so too
UNITY_MADE = {"Library", "Temp", "Logs", "Obj", "obj", "UserSettings"}   # beside Assets and ProjectSettings
UNREAL_MADE = {"Intermediate", "DerivedDataCache", "Saved"}              # beside a .uproject file
ALL_LAYERS = frozenset({"chunks", "strings", "winnow", "prose", "dhash", "markers"})


@dataclass
class Notes:
    """What the folders of a project say of whose they are, by their paths."""

    # for each folder its licences: the name of the file, whom it names, what tells its text, and whom the texts that
    # follow the project's own name
    licences: dict[str, list[tuple[str, list[str], str, list[str]]]] = field(default_factory=dict)
    makers: dict[str, tuple[str, str]] = field(default_factory=dict)   # who made the add-on, and the file that says so

    def add(self, folder: str, name: str, head: bytes) -> None:
        """Keep whom a licence names, and what tells its text from another's, or who made an add-on (hints.py)."""
        if hints_mod.addon_size(name, folder):
            if maker := hints_mod.maker_of(name, head):
                self.makers.setdefault(folder, (maker, name))
            return
        names, every = hints_mod.names_in_licence(head, top=not folder), hints_mod.names_in_licence(head)
        text = hints_mod.licence_text(head) if hints_mod.is_licence(name, folder) else ""
        if names or text or not folder:   # at the top, one that says neither can still be the project's own
            self.licences.setdefault(folder, []).append((name, names, text, [n for n in every if n not in names]))

    def of_archive(self, path: str, inner: "Notes") -> None:
        """Take over what the folders in an archive say."""
        for mine, theirs in ((self.licences, inner.licences), (self.makers, inner.makers)):
            for d, said in theirs.items():
                mine[f"{path}!" + (f"/{d}" if d else "")] = said   # type: ignore[index]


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
    passed: str = ""  # the path of a file in the project that is no part of it, such as the owner's answers
    workers: int = 0  # 0 = auto (parallel for big folders), 1 = no parallelism
    signatures: bool = False  # attach the publisher's signature blob of signed executables (for registering)
    recipe_budget: float = 5.0  # seconds spent on owners' procedures in one fingerprint, at most
    recipe_spent: float = field(default=0.0)
    recipes: tuple[dict[str, Any], ...] = ()  # owner-defined procedures to run on files they apply to
    boilerplate: bool = True  # leave out files that many projects carry word for word (BOILERPLATE)
    known: tuple[str, ...] = ()  # names of well-known parts to leave out, as exclude does, and to list in known_paths
    known_stay: bool = False  # leave none of them out. With hints, their files say that they are such parts
    hints: bool = False  # note under "local" what each file says about whose it is, for the owner's report (0.7.9)
    known_paths: list[str] = field(default_factory=list)
    made: list[str] = field(default_factory=list)  # with hints: folders of what tools make, which were passed over
    used: set[str] = field(default_factory=set)  # the patterns of exclude that left something out
    idle: list[str] = field(default_factory=list)  # and those that left out nothing
    notes: Notes = field(default_factory=Notes)   # with hints: what each folder says
    excluded: int = field(default=0)
    typed: int = field(default=0)   # how many of those by exclude
    typed_out: set[str] = field(default_factory=set)   # with hints: which ones, by their paths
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
        elif publisher_mod.first_signature(data):
            entry["signature_not_counted"] = True   # a check says so, as the file is not one without a signature
    if opts.hints:   # for the owner alone: registration_bundle() and private_bundle() send no "local"
        local: dict[str, Any] = hints_mod.read(data, kind)
        if kind == "pe" and "signed_by" not in entry:
            if who := publisher_mod.signer_name(publisher_mod.first_signature(data)):
                local["old_signer"] = hints_mod.tidy(who)
        if local:
            entry.setdefault("local", {}).update(local)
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
    if opts.hints and opts.known and _excluded(rel, opts.known):   # in a folder it would be left out by its name
        entry["local"] = {"part": True}
    if size == 0:
        return out
    notes = Notes()
    members = _archive_members(path, rel, kind, opts, notes) if kind in ("zip", "tar") and opts.archives else None
    if members is not None:
        # the container gets exact identity and markers; members get every layer
        out.extend(members)
        if notes != Notes():
            entry.setdefault("local", {})["notes"] = notes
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


def _archive_members(path: Path, rel: str, kind: str, opts: Options, notes: Notes) -> list[dict[str, Any]] | None:
    """The members of an archive, as entries, or None if it does not open as one, or if no member with any bytes in
    it can be read: then it is fingerprinted as the file it is, so that a text that starts with an archive's magic
    bytes, or ends with an empty archive's directory, or follows the header of an empty member, is read with it
    (eighth and ninth reviews). It then gets the prose layer if its start reads as text, which some 450 NULs of a
    tar header allow only before a text of some 45 KB or more. A member that fails to read, being corrupt, is
    skipped and counted, and the rest are read. A member left out on purpose, too large, past the count or
    boilerplate, counts as read."""
    out: list[dict[str, Any]] = []
    held = 0   # members with bytes in them, read or left out on purpose

    def unwanted(name: str) -> bool:
        """Whether a member is left out: by a name that a person typed, or as a text that many projects carry."""
        return _typed_out(f"{rel}!/{name}", opts) or opts.boilerplate and is_boilerplate(name)

    def note(name: str, head: Callable[[int], bytes]) -> None:
        """With hints: what a member says of the folder that it lies in."""
        folder, _, base = name.rpartition("/")
        if opts.hints and (size := hints_mod.note_size(base, folder)):
            try:
                notes.add(folder, base, head(size))
            except Exception:  # noqa: BLE001  (a corrupt member says nothing)
                return

    def add(name: str, data: bytes) -> None:
        e = entry_from_bytes(data, f"{rel}!/{name}", opts)
        if opts.hints and opts.known and _excluded(name, opts.known):   # on disk it would be left out by its name
            e.setdefault("local", {})["part"] = True
        out.append(e)
    if kind == "zip":
        try:
            zf = zipfile.ZipFile(path)
            infos = [i for i in zf.infolist() if not i.is_dir()]
        except Exception:  # noqa: BLE001  (whatever the zip reader trips on, the file is read as it is)
            return None
        with zf:
            for at, info in enumerate(infos):
                if "/" not in info.filename:   # as some tools for Windows write them
                    info.filename = info.filename.replace("\\", "/")
                if at >= opts.max_archive_members or info.file_size > opts.max_member_bytes:
                    opts.skipped += 1
                    held += info.file_size > 0
                    continue
                note(info.filename, lambda n: zf.open(info).read(n))
                if unwanted(info.filename):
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
                add(info.filename, data)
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
                note(member.name, lambda n: tf.extractfile(member).read(n))   # type: ignore[union-attr]
                if unwanted(member.name):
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
                add(member.name, data)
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


# besides the kinds that are fingerprinted as code
_MORE_CODE = frozenset(".mts .cts .vue .svelte .astro .css .scss .sass .less .ex .exs .erl .hs .ml .clj .jl .fs .vb "
                       ".pas .groovy .gradle .tmpl .tpl .ejs .erb .twig .bat .cmd .psm1 .bash .fish .lisp .el .cr "
                       ".sol".split())


def is_boilerplate(rel: str) -> bool:
    """Whether a file is one of those, by its name. Code called "license.py" is a project's own (0.7.9)."""
    name = rel.rsplit("/", 1)[-1]
    ending = Path(name).suffix.lower()
    return (_excluded(name, BOILERPLATE) and ending not in CODE_EXTENSIONS and ending not in _MORE_CODE
            or hints_mod.in_licences(rel))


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
    # codecs, and what a program is linked with. Several games of the lab ship them, and they name nobody (0.7.9)
    "libflac*.dll", "libopus*.dll", "libmad*.dll", "libmikmod*.dll", "libmpg123*.dll", "libxmp*.dll", "libvpx*.dll",
    *(f"{name}.{kind}" for name in (
        "sdl2", "sdl2main", "sdl3", "openal32", "steam_api", "steam_api64", "libcurl", "ogg", "vorbis", "vorbisfile",
        "vorbisenc", "libogg", "libvorbis", "libvorbisfile", "libflac", "libopus", "libopusfile", "libmad",
        "libmikmod", "libmpg123", "libxmp", "libvpx") for kind in ("lib", "a", "dll.a")),
    # what Unity writes into each project. In 15 of 16 projects, some were as in another one, byte for byte (0.7.9)
    "projectsettings/*.asset", "projectsettings/*.json",
)


@lru_cache(maxsize=64)
def _matcher(patterns: tuple[str, ...]) -> Callable[[str], Any]:
    """All of these patterns as one, for a path or the end of one after any slash. Tried one by one, those for
    well-known parts took 2.8 seconds for 20,000 files (0.7.9)."""
    return re.compile(r"(?s:.*/)?(?:" + "|".join(map(fnmatch.translate, patterns)) + ")").match


def _excluded(rel: str, patterns: tuple[str, ...]) -> bool:
    return bool(patterns) and _matcher(patterns)(rel.lower()) is not None


@lru_cache(maxsize=64)
def _patterns(typed: tuple[str, ...]) -> tuple[str, ...]:
    """What a person typed to leave files out, in small letters as paths are compared. The name of a folder leaves out
    all that is in it, and one that starts with a slash is a path from the project's own folder. Up to 0.7.8, a pattern
    with a capital letter or for a folder alone left out nothing."""
    bare = [p.lower().replace("\\", "/").removeprefix("./").rstrip("/") for p in typed]
    return tuple(x for p in bare if p for x in (p, p + "/*"))


def _typed_out(rel: str, opts: Options) -> bool:
    """Whether a file is left out by what a person typed, in an archive too (0.7.9). Notes which pattern did it."""
    if not opts.exclude or not _excluded("/" + rel, _patterns(opts.exclude)):
        return False
    opts.used.update(p for p in opts.exclude if _excluded("/" + rel, _patterns((p,))))
    opts.typed += 1
    if opts.hints:
        opts.typed_out.add(rel)
    return True


def _without_made(files: list[dict[str, Any]], opts: Options) -> list[dict[str, Any]]:
    """These files, in the order of their paths, without what a tool made from one that a person left out. A source map
    holds the source, so whoever leaves out "fancy.js" does not claim "fancy.js.map" either. Nor the file that Unity
    keeps for a folder, where the folder is left out (0.7.10)."""
    out, gone = [], set(opts.typed_out)
    folders = {d for d in {"/".join(p[:k]) for p in (x.split("/") for x in gone) for k in range(1, len(p))}
               if _excluded("/" + d, _patterns(opts.exclude))}
    for e in files:
        main = hints_mod.made_from(e["path"])
        if main in gone or main in folders and e["path"][-5:].lower() == ".meta":
            gone.add(e["path"])
        else:
            out.append(e)
    opts.typed += len(files) - len(out)
    opts.excluded += len(files) - len(out)
    return out


def place_in(typed: str, root: Path) -> str:
    """The path in the project of something there that a person typed, as a shell completes it, or ""."""
    plain = typed.replace("\\", "/")
    # from here, or in it. "~old/x" is a path as any other where nobody is called "old" (0.7.10)
    for at in (Path(os.path.expanduser(typed)), root / plain.lstrip("/")) if "/" in plain else (Path(typed),):
        try:
            inner = at.resolve().relative_to(root.resolve()).as_posix() if at.exists() else "."
        except (OSError, ValueError, RuntimeError):   # it lies elsewhere
            continue
        if inner != ".":
            return inner
    return ""


def _in_project(typed: tuple[str, ...], root: Path) -> tuple[str, ...]:
    """What a person typed to leave out. Where it has a slash and is the path of something in the project, it means that
    alone. A name by itself means all that is called so (0.7.9)."""
    out = []
    for p in typed:
        inner = place_in(p, root)
        out += [p] * (not inner or not {"/", "\\"} & set(p)) + ["/" + escape(inner)] * bool(inner)
    return tuple(dict.fromkeys(out))


def unquoted(typed: str) -> str:
    """What a person typed, without the quotes that a terminal puts around a name with a space in it."""
    typed = typed.strip()
    return typed[1:-1] if len(typed) > 2 and typed[0] == typed[-1] and typed[0] in "\"'" else typed


def called(typed: str, paths: list[str], root: Path) -> list[int]:
    """The places, among these paths of a project, of what a person typed, as --exclude reads it (0.7.9). A name can
    hold what a pattern does, as "[slug].tsx": then it means the files that are called so."""
    typed = unquoted(typed)
    for some in ((escape(typed),) if "[" in typed else (), _in_project((typed,), root)):
        patterns = _patterns(some)
        if hits := [i for i, p in enumerate(paths) if _excluded("/" + p, patterns)]:
            return hits
    return []


def _made(folders: list[str], files: list[str]) -> set[str]:
    """The folders beside these that hold only what tools make from a project, or what a package manager fetches."""
    made = MADE | FETCHED
    if "Assets" in folders and "ProjectSettings" in folders:
        return made | UNITY_MADE
    return made | UNREAL_MADE if any(f.endswith(".uproject") for f in files) else made


def fingerprint(path: str | Path, opts: Options | None = None) -> dict[str, Any]:
    """Fingerprint a file or directory into a bundle dict."""
    opts = opts or Options()
    root = Path(os.path.expanduser(path))
    if not root.exists():
        raise FileNotFoundError(str(root))
    files: list[dict[str, Any]] = []
    typed, opts.exclude = opts.exclude, _in_project(opts.exclude, root)
    if root.is_file():
        files.extend(entry_from_file(root, root.name, opts))
        kind = "file"
    else:
        kind = "directory"
        todo: list[tuple[Path, str]] = []
        total = 0
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            made = _made(dirnames, filenames) if opts.hints and opts.boilerplate else FETCHED if opts.hints else set()
            opts.made += [(Path(dirpath) / d).relative_to(root).as_posix() for d in sorted(made.intersection(dirnames))]
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and d not in made)
            for fname in sorted(filenames):
                p = Path(dirpath) / fname
                if p.is_symlink() or not p.is_file() or opts.hints and fname.endswith(ANSWERS_SUFFIX):
                    continue
                if opts.passed and p.relative_to(root).as_posix() == opts.passed:
                    continue
                if len(todo) >= opts.max_files:
                    opts.skipped += 1
                    continue
                rel = p.relative_to(root).as_posix()
                folder = rel.rpartition("/")[0]
                if opts.hints and (size := hints_mod.note_size(fname, folder)):
                    with open(p, "rb") as fh:
                        opts.notes.add(folder, fname, fh.read(size))
                if _typed_out(rel, opts) or opts.boilerplate and is_boilerplate(rel):
                    opts.excluded += 1
                    continue
                if opts.known and not opts.known_stay and _excluded(rel, opts.known):
                    opts.known_paths.append(rel)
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
    if opts.typed_out:
        files = _without_made(files, opts)
    if opts.hints:
        for e in files:
            if inner := e.get("local", {}).pop("notes", None):
                opts.notes.of_archive(e["path"], inner)
        whose(files, opts.notes)
    opts.idle = [p for p in typed if opts.used.isdisjoint(_in_project((p,), root))]
    used = {rid for e in files for rid in e.get("recipes", {})}
    return {
        **({"recipes": {recipes_mod.digest(d): d for d in opts.recipes if recipes_mod.digest(d) in used}} if used else {}),
        "format": FORMAT,
        "generator": f"grantstamp-py/{__version__}",
        # this copy of grantstamp reads every signature of each Windows executable it reads in full (0.7.2), also one
        # that stands inside another (0.7.9). So such a file carries none when it is not marked as truncated, no
        # signer is reported and none is said not to count. Copies from before said "read", and read the outer one alone
        "signers": "all",
        "root": root.name,
        "kind": kind,
        "files": files,
        "stats": {
            "files": len(files),
            "bytes": sum(e["size"] for e in files if "!/" not in e["path"]),
            "skipped": opts.skipped,
            "truncated": opts.truncated,
            "excluded": opts.excluded,
            "typed": opts.typed,
        },
    }


def _work(args: tuple[str, str, dict[str, Any]]) -> tuple[list[dict[str, Any]], int, int, int, int, set[str], set[str]]:
    path, rel, cfg = args
    o = Options(**cfg)
    entries = entry_from_file(Path(path), rel, o)
    return entries, o.skipped, o.truncated, o.excluded, o.typed, o.used, o.typed_out


def whose(files: list[dict[str, Any]], notes: Notes) -> None:
    """Note with each file what others say of it: the file that it says holds its notice, and what lies nearest to it,
    in its folder or above it, down to 64 folders deep. That is a licence that names somebody, or the file of an add-on
    that says who made it. A licence that names nobody counts when its text is not that of one above it, as in a library
    that somebody copied. Then it is noted with no names. A project's packages often hold the project's own licence. At
    the top, only the project's own counts (hints.own_licences). Whom the others there name is noted beside it."""
    holds: dict[str, list[dict[str, Any]]] = {}
    for e in files:
        if (e.get("local") or {}).get("names"):
            holds.setdefault(e["path"].rpartition("/")[2].lower(), []).append(e)
    for e in files:
        if see := (e.get("local") or {}).pop("see", None):
            if there := holds.get(see[0].lower()):   # the nearest one
                e["local"] |= {"names": max(there, key=lambda x: len(os.path.commonprefix(
                    [x["path"], e["path"]])))["local"]["names"], "line": see[1]}

    def above(folder: str) -> list[str]:
        parts = folder.split("/")[:64] if folder else []
        return ["/".join(parts[:k]) for k in range(len(parts), -1, -1)]
    licences, found = notes.licences, {}
    for d, some in licences.items():
        also: list[str] = []
        if not d or d.endswith("!"):
            own = hints_mod.own_licences(name for name, *_ in some)
            also = [n for name, named, _, more in some for n in (*(named if name not in own else ()), *more)]
            some = [x for x in some if x[0] in own]
        names = list(dict.fromkeys(n for _, named, *_ in some for n in named))
        upper = {t for up in above(d)[1:] for _, _, t, _ in licences.get(up, ())}
        if names or also and not d or d and some and not {t for _, _, t, _ in some if t} <= upper:
            said_in = next((name for name, named, *_ in some if named or not names), "")
            also = list(dict.fromkeys(n for n in also if n not in names))
            found[d] = {"of": d, "names": names, "in": said_in, **({"also": also} if also else {})}
    near: dict[str, dict[str, Any]] = {}   # by folder
    for e in files if found or notes.makers else ():
        folder = e["path"].rpartition("/")[0]
        if folder not in near:
            of = next((found[d] for d in above(folder) if d in found), None)
            near[folder] = {"licence": of} if of is not None else {}
            made = next((d for d in above(folder) if d in notes.makers), None)
            if made is not None and (of is None or len(made) > len(of["of"]) or not of["names"]):
                maker, name = notes.makers[made]
                near[folder] = {"maker": {"of": made, "names": [maker], "in": name}}
        if near[folder]:
            e.setdefault("local", {}).update(near[folder])


def _parallel(todo: list[tuple[Path, str]], opts: Options, workers: int) -> list[dict[str, Any]]:
    from concurrent.futures import ProcessPoolExecutor

    cfg = {"cap": opts.cap, "layers": opts.layers, "max_similarity_bytes": opts.max_similarity_bytes,
           "archives": opts.archives, "max_archive_members": opts.max_archive_members,
           "max_member_bytes": opts.max_member_bytes, "recipes": opts.recipes, "signatures": opts.signatures,
           "hints": opts.hints, "known": opts.known, "exclude": opts.exclude, "boilerplate": opts.boilerplate}
    out: list[dict[str, Any]] = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for (p, rel), (entries, skipped, truncated, excluded, typed, used, typed_out) in zip(
                todo, pool.map(_work, [(str(p), rel, cfg) for p, rel in todo], chunksize=4)):
            if opts.progress:
                opts.progress(rel)
            out.extend(entries)
            opts.skipped += skipped
            opts.truncated += truncated
            opts.excluded += excluded
            opts.typed += typed
            opts.used |= used
            opts.typed_out |= typed_out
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
