# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Signed notes, checkpoints, witness cosignatures and witness policies.

Formats, so that standard transparency-log tools can read Grantstamp's log:

- c2sp.org/signed-note       text plus signature lines; Ed25519 keys have signature type 0x01
- c2sp.org/tlog-checkpoint   origin, tree size and root hash, signed by the log
- c2sp.org/tlog-cosignature  "cosignature/v1" by witnesses; Ed25519 cosignatures have type 0x04
- c2sp.org/tlog-policy       which logs and witnesses to trust, and how many witnesses are enough

The note format puts U+2014 (an em dash) at the start of each signature line. It is part of the
wire format, so it appears here as an escape and never in prose.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import time
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .util import shown

SIG_ED25519 = 0x01
SIG_COSIGNATURE = 0x04
DASH = "\u2014"
MAX_SIGNATURES = 64
MAX_NOTE = 1 << 20   # characters: far more than a checkpoint with as many signatures takes (0.7.8)
_NAME_RE = re.compile(r"^[^\s+\x00-\x1f]{1,255}$")


def _raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_id(name: str, sig_type: int, public_raw: bytes) -> bytes:
    return hashlib.sha256(name.encode() + b"\n" + bytes([sig_type]) + public_raw).digest()[:4]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(text: str) -> bytes:
    """Standard base64, padded and in its one canonical spelling (signed-note requires that)."""
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("bad base64") from exc
    if base64.b64encode(raw).decode() != text:
        raise ValueError("base64 not in canonical form")
    return raw


def _decimal(text: str) -> int:
    """An ASCII decimal with no leading zeros (other digit characters are refused)."""
    if not text or not text.isascii() or not text.isdigit() or (len(text) > 1 and text[0] == "0"):
        raise ValueError(f"not a decimal: {shown(text)}")
    return int(text)


@dataclass(frozen=True)
class Verifier:
    """A public key that can check signatures on notes: a log key (0x01) or a witness key (0x04)."""
    name: str
    sig_type: int
    public: Ed25519PublicKey

    @property
    def key_id(self) -> bytes:
        return key_id(self.name, self.sig_type, _raw(self.public))

    @property
    def vkey(self) -> str:
        return f"{self.name}+{self.key_id.hex()}+{_b64(bytes([self.sig_type]) + _raw(self.public))}"

    @classmethod
    def from_vkey(cls, vkey: str) -> "Verifier":
        try:
            name, kid_hex, material = vkey.strip().split("+", 2)   # base64 may itself contain '+'
        except ValueError as exc:
            raise ValueError("a verifier key has three parts separated by '+'") from exc
        if not _NAME_RE.match(name):
            raise ValueError("bad key name")
        raw = _unb64(material)
        if len(raw) != 33 or raw[0] not in (SIG_ED25519, SIG_COSIGNATURE):
            raise ValueError("only Ed25519 note keys (0x01) and cosignature keys (0x04) are supported")
        v = cls(name, raw[0], Ed25519PublicKey.from_public_bytes(raw[1:]))
        if v.key_id.hex() != kid_hex.lower() or len(kid_hex) != 8:
            raise ValueError("key id does not match the key")
        return v


@dataclass(frozen=True)
class Signer:
    name: str
    sig_type: int
    key: Ed25519PrivateKey

    def __post_init__(self) -> None:
        if not _NAME_RE.match(self.name):
            raise ValueError("bad key name")

    @property
    def verifier(self) -> Verifier:
        return Verifier(self.name, self.sig_type, self.key.public_key())


# ---------------------------------------------------------------- notes
def split_note(note: str) -> tuple[str, list[tuple[str, bytes]]]:
    """Return the note text (ending in a newline) and its (key name, signature bytes) lines."""
    if len(note) > MAX_NOTE:
        raise ValueError(f"a signed note has at most {MAX_NOTE:,} characters")
    if any(ord(c) < 0x20 and c != "\n" for c in note):
        raise ValueError("notes must not contain control characters")
    if not note.endswith("\n"):
        raise ValueError("a signed note ends with a newline")
    cut = note.rfind("\n\n")
    if cut < 0:
        raise ValueError("no blank line between the text and the signatures")
    text, sig_block = note[:cut + 1], note[cut + 2:]
    sigs = []
    for line in sig_block.split("\n")[:-1]:   # newline is the only line separator
        if not line.startswith(DASH + " "):
            raise ValueError("malformed signature line")
        parts = line[2:].split(" ")
        if len(parts) != 2 or not _NAME_RE.match(parts[0]):
            raise ValueError("malformed signature line")
        raw = _unb64(parts[1])
        if len(raw) < 5:
            raise ValueError("signature too short")
        sigs.append((parts[0], raw))
    if not sigs or len(sigs) > MAX_SIGNATURES:
        raise ValueError("a note needs between 1 and 64 signatures")
    return text, sigs


def signature_line(name: str, raw: bytes) -> str:
    return f"{DASH} {name} {_b64(raw)}\n"


def sign_note(text: str, signer: Signer) -> str:
    """A note with one signature (type 0x01)."""
    if not text.endswith("\n") or "\n\n" in "\n" + text:
        raise ValueError("note text must end with a newline and have no empty lines")
    if signer.sig_type != SIG_ED25519:
        raise ValueError("notes are signed with Ed25519 note keys")
    sig = signer.key.sign(text.encode())
    return text + "\n" + signature_line(signer.name, signer.verifier.key_id + sig)


def verify_note(note: str, verifiers: list[Verifier]) -> tuple[str, set[str]]:
    """Check an Ed25519 (0x01) note. Returns the text and the names whose signatures verified.

    Unknown keys are ignored. A known key whose signature fails makes the whole note invalid, as
    c2sp.org/signed-note recommends. At least one known key must have signed.
    """
    text, sigs = split_note(note)
    known = {(v.name, v.key_id): v for v in verifiers if v.sig_type == SIG_ED25519}
    ok: set[str] = set()
    for name, raw in sigs:
        v = known.get((name, raw[:4]))
        if v is None:
            continue
        try:
            v.public.verify(raw[4:], text.encode())
        except InvalidSignature as exc:
            raise ValueError(f"signature from {name} does not verify") from exc
        ok.add(name)
    if not ok:
        raise ValueError("no signature from a known key")
    return text, ok


# ---------------------------------------------------------------- checkpoints
@dataclass(frozen=True)
class Checkpoint:
    origin: str
    size: int
    root: bytes
    extensions: tuple[str, ...] = ()

    @property
    def text(self) -> str:
        return "".join(line + "\n" for line in (self.origin, str(self.size), _b64(self.root), *self.extensions))

    @classmethod
    def parse(cls, text: str) -> "Checkpoint":
        lines = text.split("\n")
        if len(lines) < 4 or lines[-1] != "" or any(not ln for ln in lines[:-1]):
            raise ValueError("a checkpoint is at least three non-empty lines, each ending in a newline")
        origin, size, root = lines[0], lines[1], lines[2]
        if not _NAME_RE.match(origin):
            raise ValueError("bad checkpoint origin")
        n = _decimal(size)
        raw = _unb64(root)
        if len(raw) != 32:
            raise ValueError("bad root hash")
        return cls(origin, n, raw, tuple(lines[3:-1]))


def cosignature_message(cp: Checkpoint, timestamp: int) -> bytes:
    """What an Ed25519 cosignature signs: the checkpoint, extension lines included, after two header lines."""
    return f"cosignature/v1\ntime {timestamp}\n{cp.text}".encode()


def cosign(cp: Checkpoint, signer: Signer, timestamp: int | None = None) -> str:
    """A witness's cosignature line for this checkpoint (c2sp.org/tlog-cosignature, Ed25519)."""
    if signer.sig_type != SIG_COSIGNATURE:
        raise ValueError("cosignatures use a cosignature key (type 0x04)")
    ts = int(time.time()) if timestamp is None else int(timestamp)
    sig = signer.key.sign(cosignature_message(cp, ts))
    return signature_line(signer.name, signer.verifier.key_id + ts.to_bytes(8, "big") + sig)


def collect_cosignatures(note: str, cp: Checkpoint, witnesses: list[Verifier]) -> dict[str, tuple[int, str]]:
    """Witness vkey -> (time, signature line) of its newest valid cosignature on this checkpoint.

    Signature lines from unknown keys are ignored. A known witness's line that fails to verify
    makes the whole note invalid.
    """
    _text, sigs = split_note(note)
    known = {(v.name, v.key_id): v for v in witnesses if v.sig_type == SIG_COSIGNATURE}
    out: dict[str, tuple[int, str]] = {}
    for name, raw in sigs:
        v = known.get((name, raw[:4]))
        if v is None:
            continue
        if len(raw) != 4 + 8 + 64:
            raise ValueError(f"cosignature from {name} has the wrong length")
        ts = int.from_bytes(raw[4:12], "big")
        try:
            v.public.verify(raw[12:], cosignature_message(cp, ts))
        except InvalidSignature as exc:
            raise ValueError(f"cosignature from {name} does not verify") from exc
        if ts >= out.get(v.vkey, (-1, ""))[0]:
            out[v.vkey] = (ts, signature_line(name, raw))
    return out


def verify_cosignatures(note: str, cp: Checkpoint, witnesses: list[Verifier]) -> dict[str, int]:
    """Witness vkey -> cosignature time, for every known witness whose cosignature verifies."""
    return {k: ts for k, (ts, _line) in collect_cosignatures(note, cp, witnesses).items()}


# ---------------------------------------------------------------- policies (c2sp.org/tlog-policy)
@dataclass
class Policy:
    logs: list[Verifier] = field(default_factory=list)
    log_urls: dict[str, str] = field(default_factory=dict)
    witnesses: dict[str, Verifier] = field(default_factory=dict)
    witness_urls: dict[str, str] = field(default_factory=dict)
    groups: dict[str, tuple[int, list[str]]] = field(default_factory=dict)
    quorum: str = "none"

    @classmethod
    def parse(cls, text: str) -> "Policy":
        p = cls()
        names: set[str] = set()
        members_used: set[str] = set()
        raw_keys: set[bytes] = set()
        quorum_seen = False
        for n, raw_line in enumerate(text.split("\n"), 1):
            line = raw_line.strip(" \t")
            if not line or line.startswith("#"):   # comments are whole lines
                continue
            if any(ord(c) < 0x20 and c != "\t" for c in line):
                raise ValueError(f"line {n}: control character")
            word, *args = [w for w in line.replace("\t", " ").split(" ") if w]   # space and tab only

            def unique_key(v: "Verifier") -> "Verifier":
                raw = _raw(v.public)
                if raw in raw_keys:
                    raise ValueError(f"line {n}: the same public key appears twice")
                raw_keys.add(raw)
                return v
            if word == "log" and len(args) in (1, 2):
                v = unique_key(Verifier.from_vkey(args[0]))
                if v.sig_type != SIG_ED25519:
                    raise ValueError(f"line {n}: a log key is an Ed25519 note key")
                p.logs.append(v)
                if len(args) == 2:
                    p.log_urls[v.name] = args[1]
            elif word == "witness" and len(args) in (2, 3):
                name, v = args[0], Verifier.from_vkey(args[1])
                if name in names or name == "none" or v.sig_type != SIG_COSIGNATURE:
                    raise ValueError(f"line {n}: bad or duplicate witness {name}")
                unique_key(v)
                names.add(name)
                p.witnesses[name] = v
                if len(args) == 3:
                    p.witness_urls[name] = args[2]
            elif word == "group" and len(args) >= 3:
                name, k, members = args[0], args[1], args[2:]
                if name in names or name == "none" or any(m not in names for m in members):
                    raise ValueError(f"line {n}: bad group {name}")
                if len(set(members)) != len(members) or members_used & set(members):
                    raise ValueError(f"line {n}: a name may be a group member only once in a policy")
                members_used.update(members)
                need = len(members) if k == "all" else 1 if k == "any" else \
                    int(k) if (k.isascii() and k.isdigit()) else -1
                if not 1 <= need <= len(members):
                    raise ValueError(f"line {n}: bad threshold for group {name}")
                names.add(name)
                p.groups[name] = (need, members)
            elif word == "quorum" and len(args) == 1 and not quorum_seen:
                if args[0] != "none" and args[0] not in names:
                    raise ValueError(f"line {n}: unknown quorum {args[0]}")
                p.quorum, quorum_seen = args[0], True
            else:
                raise ValueError(f"line {n}: cannot read {word!r}")
        if not quorum_seen:
            raise ValueError("a policy needs a quorum line")
        return p

    def text(self) -> str:
        out = [f"log {v.vkey}" + (f" {self.log_urls[v.name]}" if v.name in self.log_urls else "") for v in self.logs]
        out += [f"witness {n} {v.vkey}" + (f" {self.witness_urls[n]}" if n in self.witness_urls else "")
                for n, v in self.witnesses.items()]
        out += [f"group {n} {k} {' '.join(m)}" for n, (k, m) in self.groups.items()]
        out.append(f"quorum {self.quorum}")
        return "\n".join(out) + "\n"

    def satisfied(self, cosigned: set[str], name: str | None = None) -> bool:
        name = self.quorum if name is None else name
        if name == "none":
            return True
        if name in self.witnesses:
            return name in cosigned
        need, members = self.groups[name]
        return sum(self.satisfied(cosigned, m) for m in members) >= need


@dataclass(frozen=True)
class VerifiedCheckpoint:
    checkpoint: Checkpoint
    cosigned: dict[str, int]          # witness name -> latest cosignature time
    fresh_at: int | None              # newest time at which the quorum held, None when the quorum is "none"


def verify_checkpoint(note: str, policy: Policy, *, now: int | None = None,
                      max_age: int | None = None) -> VerifiedCheckpoint:
    """Check a checkpoint against a policy: a log signature, and enough fresh witness cosignatures.

    With max_age, only cosignatures made in the last max_age seconds count towards the quorum, which
    bounds how stale a view an untrusted mirror can show.
    """
    text, _sigs = split_note(note)
    cp = Checkpoint.parse(text)
    keys = [v for v in policy.logs if v.name == cp.origin]   # only the key named by the origin may sign it
    if not keys:
        raise ValueError("the checkpoint origin is not one of the policy's logs")
    verify_note(note, keys)
    if max_age is not None and policy.quorum == "none":
        raise ValueError("a freshness limit needs witnesses: this policy has none")
    times = verify_cosignatures(note, cp, list(policy.witnesses.values()))
    now = int(time.time()) if now is None else now
    # a cosignature dated in the future is ignored, so one bad witness cannot spoil the checkpoint for everyone
    by_name = {n: times[v.vkey] for n, v in policy.witnesses.items() if v.vkey in times and times[v.vkey] <= now + 300}
    usable = {n for n, t in by_name.items() if max_age is None or t >= now - max_age}
    if not policy.satisfied(usable):
        raise ValueError("not enough witnesses have cosigned this checkpoint recently"
                         if max_age is not None else "not enough witnesses have cosigned this checkpoint")
    fresh_at = None
    if policy.quorum != "none":  # the quorum holds from the oldest time among its newest cosignatures
        for t in sorted(set(by_name.values()), reverse=True):
            if policy.satisfied({n for n, tt in by_name.items() if tt >= t}):
                fresh_at = t
                break
    return VerifiedCheckpoint(cp, by_name, fresh_at)
