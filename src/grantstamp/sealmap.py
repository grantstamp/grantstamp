# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""The sealed check map (0.7): what a host copies tells nothing to anyone who does not hold the content.

Every entry of the map is filed under a token, the first 16 bytes of the partly oblivious function's output for
one feature (grantstamp.maptokens), and sealed with keys from the rest of that output. So only someone who holds
the feature, and asked the token service for it, opens the entry. The entry names, by their handles, the files
that have the feature, and gives for each a share of the file's record key: enough shares rebuild the key, and
the key opens the file's record. A file's exact hash gives the whole key. The file's record holds the key of its
stamp's record, which holds what an answer needs: owner, status, policy and the rest.

Each item also holds the salt of its file's leaf for that feature in the upload's commitment (grantstamp.commit),
masked with a key from the file's record key, which changes with every build. The file's record says which
commitment entry its upload has, the file's place in that upload, and the key of the file's opening data for the
week. That data, sealed, is what opens the file's leaves under the commitment: what an order proof needs.

This module holds what the registry that builds a map and the client that reads one must agree on. The design
is docs/design/0.7-sealed-map.md.

Format "sealed2" (0.7.2, docs/design/0.7.2-origin.md): a file's record says whether an arbiter confirmed that the
file comes from its stamp's owner, and whether it counts only for copies signed with one key, and which. A stamp's
record lists the code-signing keys its owner proved that no other owner proved. Names of publishers are gone: they prove nothing. A "sealed1" map still reads, with no keys and no
confirmed files, so it shows no origin. A client from before 0.7.2 refuses a "sealed2" map.

Format "sealed3" (0.7.5): the map holds the prose layer too (grantstamp.fingerprint.prose), so a file's record
gives its rate and count after those of the other layers, and the notice its shares. Everything else is as in
"sealed2". A "sealed2" map still reads, with no prose. A client from before 0.7.5 refuses a "sealed3" map.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .oprf import ORDER, OUTPUT_BYTES
from .util import loads

FORMAT = "sealed3"                   # what a registry builds
FORMATS = ("sealed1", "sealed2", "sealed3")   # what a client reads: an older registry's map, or a past one in a proof
KEYED = ("sealed2", "sealed3")       # formats whose records name keys and confirmed files (0.7.2)
TOKEN_BYTES = 16
HANDLE_BYTES = 4
STAMP_ITEM = 1 << 31                 # the top bit of a handle marks an item that names a stamp, by its marker
VALUE_BYTES = 32
SALT_BYTES = 16                      # a leaf's salt in an upload's commitment (grantstamp.commit)
ITEM_BYTES = HANDLE_BYTES + VALUE_BYTES + SALT_BYTES
MAX_ITEMS = 1024                     # files behind one entry at most: one leaf must fit a tile bundle
NONCE_BYTES = 12
TAG_BYTES = 16
SEALED_EXTRA = NONCE_BYTES + TAG_BYTES
FILE_RECORD_BYTES = 160
LOG_ID_BYTES = 16
FILE_SEALED_BYTES = FILE_RECORD_BYTES + SEALED_EXTRA
STAMP_RECORD_MIN = 256
# the similarity layers each format holds, in the order a file's record gives them
LAYERS = {"sealed1": ("chunks", "strings", "winnow", "symbols"), "sealed2": ("chunks", "strings", "winnow", "symbols"),
          "sealed3": ("chunks", "strings", "winnow", "symbols", "prose")}
SIM_LAYERS = LAYERS[FORMAT]          # what a registry builds
FILE_DOC, STAMP_DOC, OPEN_DOC = "files.bin", "stamps.bin", "openings.json"
OPEN_DIR = "open"                    # map/open/<epoch>/<name>: opening data, the same in every generation of a week
HEAD_MIN, PAGE_MIN = 512, 1024       # the shortest a head and a page are padded to
OPEN_FILE_MAX = 1 << 20              # the longest a head or a page can be, sealed: a page of 2,048 hashes is 64 KiB
_NAME = re.compile(r"[0-9a-f]{32}")


class SealedError(ValueError):
    """Something sealed that does not open with the keys given, or opens to something malformed."""


# ---------------------------------------------------------------- keys and sealing
def _keys(ikm: bytes, salt: bytes, info: str) -> bytes:
    """64 bytes: an AES-256-GCM key, then a key for the nonces."""
    return HKDF(algorithm=hashes.SHA256(), length=64, salt=salt, info=info.encode()).derive(ikm)


def entry_keys(output: bytes, generation: int) -> bytes:
    """The keys of the entry filed under this output's token: from the part of the output after the token, which
    no one learns without asking the token service for the feature itself."""
    if len(output) != OUTPUT_BYTES:
        raise ValueError("not an output of the function")
    return _keys(output[TOKEN_BYTES:], b"grantstamp map entry", f"generation {generation}")


def file_keys(record_key: int, generation: int) -> bytes:
    if not 0 <= record_key < ORDER:
        raise ValueError("a record key is a number below the group's order")
    return _keys(record_key.to_bytes(VALUE_BYTES, "little"), b"grantstamp map record", f"file {generation}")


def stamp_keys(stamp_key: bytes, generation: int) -> bytes:
    if len(stamp_key) != VALUE_BYTES:
        raise ValueError("a stamp key is 32 bytes")
    return _keys(stamp_key, b"grantstamp map record", f"stamp {generation}")


def context(key_id: str, generation: int, what: str, name: str) -> bytes:
    """The associated data: the format, the token key, the generation and the place. So nothing sealed can be
    moved to another place, generation or key and still open."""
    return f"grantstamp map 1 {key_id} {generation} {what} {name}".encode()


def seal(keys: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """Nonce, then ciphertext and tag. The nonce comes from what is sealed, so the same plaintext always seals the
    same way, and a map built again gives the same bytes, while two different plaintexts never share a nonce."""
    nonce = _nonce(keys, aad, plaintext)
    return nonce + AESGCM(keys[:32]).encrypt(nonce, plaintext, aad)


def _nonce(keys: bytes, aad: bytes, plaintext: bytes) -> bytes:
    return hmac.new(keys[32:], len(aad).to_bytes(4, "big") + aad + plaintext, hashlib.sha256).digest()[:NONCE_BYTES]


def unseal(keys: bytes, aad: bytes, sealed: bytes) -> bytes:
    """Open a sealed value. The nonce must also be the one these keys give for what opened. AES-GCM alone lets
    one ciphertext open under two keys to two plaintexts. The nonce, made with the second half of the keys, ties
    the value to the keys that sealed it, so a map cannot show two readers two different records."""
    if len(sealed) < SEALED_EXTRA:
        raise SealedError("too short to be sealed")
    try:
        plaintext = AESGCM(keys[:32]).decrypt(sealed[:NONCE_BYTES], sealed[NONCE_BYTES:], aad)
    except InvalidTag:
        raise SealedError("does not open with these keys") from None
    if not hmac.compare_digest(_nonce(keys, aad, plaintext), sealed[:NONCE_BYTES]):
        raise SealedError("was not sealed with these keys")
    return plaintext


# ---------------------------------------------------------------- shares
def evaluate(coefficients: Sequence[int], x: int) -> int:
    """A polynomial over the integers mod the group's order at x. coefficients[0] is its value at 0."""
    y = 0
    for c in reversed(coefficients):
        y = (y * x + c) % ORDER
    return y


def recover(points: Sequence[tuple[int, int]]) -> int:
    """The value at 0 of the polynomial through these points, by Lagrange. With as many points as the polynomial's
    degree plus one, or more, that is its secret. With fewer it is a number that opens nothing."""
    xs = [x % ORDER for x, _ in points]
    if not xs or 0 in xs or len(set(xs)) != len(xs):
        raise ValueError("points need distinct x, none of them 0")
    secret = 0
    for i, (_x, y) in enumerate(points):
        num, den = 1, 1
        for j, xj in enumerate(xs):
            if j != i:
                num = num * xj % ORDER
                den = den * (xj - xs[i]) % ORDER
        secret = (secret + y * num * pow(den, -1, ORDER)) % ORDER
    return secret


def at(points: Sequence[tuple[int, int]], x: int) -> int:
    """The value at x of the polynomial through these points: a share beyond the first t must give its own y."""
    total = 0
    for i, (xi, yi) in enumerate(points):
        num, den = 1, 1
        for j, (xj, _y) in enumerate(points):
            if j != i:
                num = num * (x - xj) % ORDER
                den = den * (xi - xj) % ORDER
        total = (total + yi * num * pow(den, -1, ORDER)) % ORDER
    return total


def x_of(token: bytes) -> int:
    """Where a token's share lies: the token read as a number."""
    return int.from_bytes(token, "big")


def value_bytes(n: int) -> bytes:
    return (n % ORDER).to_bytes(VALUE_BYTES, "little")


def value_int(b: bytes) -> int:
    return int.from_bytes(b, "little")


def layers_of(fmt: str) -> tuple[str, ...]:
    """The similarity layers a map of this format holds."""
    if fmt not in LAYERS:
        raise SealedError("a map of a format this grantstamp does not read")
    return LAYERS[fmt]


def held_shares(shares: dict[str, int], fmt: str) -> dict[str, int]:
    """Shares for the layers a map of this format holds, from shares for every layer this grantstamp grades: what
    the notice of such a map must give."""
    return {layer: v for layer, v in shares.items() if layer in layers_of(fmt)}


def thresholds(table: dict[str, dict[str, tuple[int, float]]], fmt: str | None = None) -> dict[str, int]:
    """For each layer of the format (FORMAT unless given), the fewest hits that any band of it needs: as many
    shares open a file's record. A map of an older format holds fewer layers, and its notice gives shares for
    those only."""
    return {layer: min(hits for hits, _c in table[layer].values()) for layer in layers_of(fmt or FORMAT)}


# ---------------------------------------------------------------- what is sealed
def padded_items(n: int) -> int:
    return 1 << (n - 1).bit_length() if n > 1 else 1


def encode_entry(items: Sequence[tuple[int, bytes] | tuple[int, bytes, bytes]]) -> bytes:
    """A count, then the items (handle, value, masked salt), padded with zeros to a power of two. An item that
    names a stamp by its marker holds no salt: zeros. An entry without items is a feature the registry holds but
    ignores, because too many owners or files hold it: it is as long as an entry with one item."""
    if not 0 <= len(items) <= MAX_ITEMS:
        raise ValueError(f"an entry holds 0 to {MAX_ITEMS} items")
    out = bytearray(len(items).to_bytes(2, "big"))
    for item in items:
        handle, value = item[0], item[1]
        salt = item[2] if len(item) > 2 else bytes(SALT_BYTES)
        if len(value) != VALUE_BYTES or len(salt) != SALT_BYTES or not 0 <= handle < 2 ** 32:
            raise ValueError("an item is a handle, 32 bytes and a salt of 16")
        out += handle.to_bytes(HANDLE_BYTES, "big") + value + salt
    out += bytes(ITEM_BYTES * (padded_items(len(items)) - len(items)))
    return bytes(out)


def decode_entry(plaintext: bytes) -> list[tuple[int, bytes, bytes]]:
    """The items of an entry: (handle, value, masked salt)."""
    if len(plaintext) < 2:
        raise SealedError("an entry without a count")
    n = int.from_bytes(plaintext[:2], "big")
    if not 0 <= n <= MAX_ITEMS or len(plaintext) != 2 + ITEM_BYTES * padded_items(n):
        raise SealedError("an entry of the wrong length")
    items = []
    for i in range(n):
        at = 2 + i * ITEM_BYTES
        items.append((int.from_bytes(plaintext[at:at + HANDLE_BYTES], "big"),
                      plaintext[at + HANDLE_BYTES:at + HANDLE_BYTES + VALUE_BYTES],
                      plaintext[at + HANDLE_BYTES + VALUE_BYTES:at + ITEM_BYTES]))
    return items


def salt_mask(record_key: int, layer: str, token: bytes) -> bytes:
    """What a leaf's salt is masked with in an entry: from the file's record key, so only someone who opened the
    file's record unmasks it, and a salt seen in one build says nothing in the next."""
    return hmac.new(value_bytes(record_key), b"salt\0" + layer.encode() + b"\0" + token,
                    hashlib.sha256).digest()[:SALT_BYTES]


def mask(salt: bytes, record_key: int, layer: str, token: bytes) -> bytes:
    """Masks a salt, and unmasks a masked one."""
    if len(salt) != SALT_BYTES:
        raise ValueError(f"a salt is {SALT_BYTES} bytes")
    return bytes(a ^ b for a, b in zip(salt, salt_mask(record_key, layer, token)))


CONFIRMED, SIGNED_ONLY, DISPUTED = 1, 2, 4   # the flags of a sealed2 or sealed3 file record


def encode_file_record(stamp_handle: int, stamp_key: bytes, layers: dict[str, tuple[int, int]],
                       confirmed: bool, upload: dict[str, Any] | None = None, signed_only: bytes | None = None,
                       disputed: bytes | None = None) -> bytes:
    """The stamp's handle and key, each layer's sampling rate and feature count, a flags byte, and 32 bytes. In the
    flags byte (sealed2 and sealed3), 1: an arbiter confirmed that the file comes from its stamp's owner, 2: the file counts
    only for copies signed with one key, whose SHA-256 the 32 bytes hold (signed_only), and 4: another owner, who
    holds a key alone, registered these very bytes as signed-only with it, so copies it did not sign are in
    dispute, and the 32 bytes hold that key (disputed). Never both 2 and 4. Otherwise the 32 bytes are zeros.
    Then where its leaves can be opened: the log its upload is in (16 bytes), the entry that holds the upload's
    commitment (8 bytes), the file's place in that upload (4 bytes) and the key of its opening data for this week
    (32 bytes), or zeros."""
    out = bytearray(stamp_handle.to_bytes(HANDLE_BYTES, "big") + stamp_key)
    for layer in SIM_LAYERS:   # those of the format a registry builds (FORMAT)
        s, k = layers.get(layer, (0, 0))
        if not 0 <= s < 64 or not 0 <= k < 2 ** 32:
            raise ValueError(f"bad {layer} rate or count")
        out += bytes([s]) + k.to_bytes(4, "big")
    for k in (signed_only, disputed):
        if k is not None and (len(k) != VALUE_BYTES or not any(k)):
            raise ValueError("a key is 32 bytes, not all zero")
    if signed_only and disputed:
        raise ValueError("a file record holds one key: signed-only or disputed, not both")
    out += bytes([(CONFIRMED if confirmed else 0) | (SIGNED_ONLY if signed_only else 0) | (DISPUTED if disputed else 0)])
    out += signed_only or disputed or bytes(VALUE_BYTES)
    if upload is None:
        out += bytes(LOG_ID_BYTES + 8 + 4 + VALUE_BYTES)
    else:
        log, entry, place, key = upload["log"], upload["entry"], upload["place"], upload["key"]
        if len(log) != LOG_ID_BYTES or not any(log) or not 0 < entry < 2 ** 63 or not 0 <= place < 2 ** 32 \
                or len(key) != VALUE_BYTES:
            raise ValueError("an upload is a log id, an entry above 0, a place and a 32-byte key")
        out += log + entry.to_bytes(8, "big") + place.to_bytes(4, "big") + key
    if len(stamp_key) != VALUE_BYTES or len(out) > FILE_RECORD_BYTES:
        raise ValueError("a file record is a stamp handle, a 32-byte key, rates and counts, a publisher and an upload")
    return bytes(out.ljust(FILE_RECORD_BYTES, b"\0"))


def decode_file_record(plaintext: bytes, fmt: str = FORMAT) -> dict[str, Any]:
    """A file's record, as the map's format writes it. "confirmed": an arbiter confirmed the file's origin."""
    if fmt not in FORMATS:
        raise SealedError("a record of a format this grantstamp does not read")
    if len(plaintext) != FILE_RECORD_BYTES:
        raise SealedError("a file record of the wrong length")
    at = HANDLE_BYTES + VALUE_BYTES
    held = layers_of(fmt)
    layers = {}
    for i, layer in enumerate(held):
        p = at + 5 * i
        if plaintext[p] > 63:
            raise SealedError(f"a file record with a {layer} rate above 63")
        layers[layer] = (plaintext[p], int.from_bytes(plaintext[p + 1:p + 5], "big"))
        if layers[layer][1] >= 2 ** 31:   # matching counts in four bytes with a sign (0.7.8)
            raise SealedError(f"a file record with a {layer} count that no file has")
    flags = at + 5 * len(held)
    signed, digest = plaintext[flags], plaintext[flags + 1:flags + 1 + VALUE_BYTES]
    if fmt == "sealed1" and (signed not in (0, 1) or bool(signed) != any(digest)):
        raise SealedError("a file record whose publisher does not read one way")
    keyed = signed & (SIGNED_ONLY | DISPUTED) if fmt in KEYED else 0
    if fmt in KEYED and (signed & ~(CONFIRMED | SIGNED_ONLY | DISPUTED) or keyed == SIGNED_ONLY | DISPUTED
                         or bool(keyed) != any(digest)):
        raise SealedError("a file record whose flags do not read one way")
    u = flags + 1 + VALUE_BYTES
    log, entry = plaintext[u:u + LOG_ID_BYTES], int.from_bytes(plaintext[u + LOG_ID_BYTES:u + LOG_ID_BYTES + 8], "big")
    place = int.from_bytes(plaintext[u + LOG_ID_BYTES + 8:u + LOG_ID_BYTES + 12], "big")
    key = plaintext[u + LOG_ID_BYTES + 12:u + LOG_ID_BYTES + 12 + VALUE_BYTES]
    end = u + LOG_ID_BYTES + 12 + VALUE_BYTES
    if any(plaintext[end:]) or entry >= 2 ** 63 or (entry == 0) != (not any(log)) \
            or (entry == 0 and (place or any(key))):
        raise SealedError("a file record whose upload does not read one way")
    # a sealed1 map named the publisher that signed a file, by a digest of its name. Names prove nothing, so it
    # is read and not used (0.7.2)
    keys = fmt in KEYED
    return {"stamp": int.from_bytes(plaintext[:HANDLE_BYTES], "big"), "stamp_key": plaintext[HANDLE_BYTES:at],
            "layers": layers, "confirmed": keys and bool(signed & CONFIRMED),
            "signed_only": digest.hex() if keys and signed & SIGNED_ONLY else None,
            "disputed": digest.hex() if keys and signed & DISPUTED else None,
            "upload": {"log": log, "entry": entry, "place": place, "key": key} if entry else None}


def encode_stamp_record(doc: dict[str, Any]) -> bytes:
    """Canonical JSON, padded with spaces to a power of two, at least STAMP_RECORD_MIN bytes."""
    data = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return data.ljust(max(STAMP_RECORD_MIN, 1 << (len(data) - 1).bit_length()), b" ")


STAMP_FIELDS = {"name": str, "owner": str, "status": str, "exclusive": bool, "created": int, "policy": dict,
                "listed": bool, "case": (str, type(None)), "owner_verified": bool, "owner_identity": str}
FORMAT_FIELDS = {"sealed1": {"publishers": list, "signed_by_owner": bool},
                 "sealed2": {"codesign_keys": list, "seq": int},
                 "sealed3": {"codesign_keys": list, "seq": int}}
PROOF_LEVELS = ("publisher", "operator")
MAX_PUBLISHERS = 256
MAX_KEYS = 256
_DIGEST = re.compile(r"[0-9a-f]{64}")


def decode_stamp_record(plaintext: bytes, fmt: str = FORMAT) -> dict[str, Any]:
    """A stamp's record, as the map's format writes it. "codesign_keys": the keys that show origin for the stamp's
    owner, none in a sealed1 map. "seq": the log entry that registered the stamp, 0 in a sealed1 map."""
    if fmt not in FORMATS:
        raise SealedError("a record of a format this grantstamp does not read")
    try:
        doc = loads(plaintext)
    except ValueError:
        raise SealedError("a stamp record that is not JSON") from None
    if not isinstance(doc, dict):
        raise SealedError("a stamp record that is not an object")
    for field, kind in {**STAMP_FIELDS, **FORMAT_FIELDS[fmt]}.items():
        if not isinstance(doc.get(field), kind) or (kind is int and isinstance(doc.get(field), bool)):
            raise SealedError(f"a stamp record whose {field} is missing or of the wrong kind")
    for field in ("title", "version"):
        if not isinstance(doc.get(field), (str, type(None))):
            raise SealedError(f"a stamp record whose {field} is of the wrong kind")
    if fmt == "sealed1":
        # the owner's proven names, as (level, digest of the name). Names prove nothing: read, and not used (0.7.2)
        pubs = doc.pop("publishers")
        doc.pop("signed_by_owner")
        if len(pubs) > MAX_PUBLISHERS or not all(
                isinstance(p, list) and len(p) == 2 and p[0] in PROOF_LEVELS and isinstance(p[1], str)
                and _DIGEST.fullmatch(p[1]) for p in pubs):
            raise SealedError("a stamp record whose publishers are not (level, digest) pairs")
        doc["codesign_keys"] = []
        doc["seq"] = 0                  # not known: ties fall back to the stamp's name, as before
    if not 0 <= doc["seq"] < 2 ** 63:
        raise SealedError("a stamp record whose seq is not a log entry")
    if not 0 <= doc["created"] < 2 ** 63:
        raise SealedError("a stamp record whose created is not a time")
    keys = doc["codesign_keys"]
    if len(keys) > MAX_KEYS or not all(isinstance(k, str) and _DIGEST.fullmatch(k) for k in keys) \
            or keys != sorted(set(keys)):
        raise SealedError("a stamp record whose keys are not SHA-256 digests, each once and in order")
    return doc


def encode_stamps(sealed: Sequence[bytes]) -> bytes:
    return b"".join(len(s).to_bytes(4, "big") + s for s in sealed)


def decode_stamps(data: bytes) -> list[bytes]:
    out, i = [], 0
    while i < len(data):
        if i + 4 > len(data):
            raise SealedError("stamp records cut short")
        n = int.from_bytes(data[i:i + 4], "big")
        if n < SEALED_EXTRA or i + 4 + n > len(data):
            raise SealedError("stamp records cut short")
        out.append(data[i + 4:i + 4 + n])
        i += 4 + n
    return out


def decode_files(data: bytes) -> list[bytes]:
    if len(data) % FILE_SEALED_BYTES:
        raise SealedError("file records of the wrong length")
    return [data[i:i + FILE_SEALED_BYTES] for i in range(0, len(data), FILE_SEALED_BYTES)]


def marker_value(stamp_id: str) -> bytes:
    """What the map files a listed stamp under, in the exact layer. It is not a SHA-256 of anything, so no file
    can have it as its hash. Only someone who knows the stamp's id asks for it, such as a file that carries the
    id as a marker, or a signed manifest that names it."""
    return hashlib.sha512(b"grantstamp marker " + stamp_id.encode()).digest()[:VALUE_BYTES]


def log_id(origin: str) -> bytes:
    """A log, as a file record names it: the first 16 bytes of SHA-256 of its origin line."""
    return hashlib.sha256(origin.encode()).digest()[:LOG_ID_BYTES]


# ---------------------------------------------------------------- opening data (0.7, revised 6 December 2026)
def opening_key(seed: bytes, epoch: int, place: int) -> bytes:
    """The key of one file's opening data for one week: from its upload's seed, which only the registry holds.
    So the names a host sees change every week, and cannot be followed from one week to the next."""
    return hmac.new(seed, f"grantstamp opening {epoch} {place}".encode(), hashlib.sha256).digest()


def opening_name(key: bytes, epoch: int, what: str) -> str:
    """The file name of a head ("head") or a page ("page <layer> <number>"), in hex."""
    return hmac.new(key, f"name {epoch} {what}".encode(), hashlib.sha256).digest()[:16].hex()


def _opening_keys(key: bytes, epoch: int) -> bytes:
    if len(key) != VALUE_BYTES:
        raise ValueError("an opening key is 32 bytes")
    return _keys(key, b"grantstamp map opening", f"epoch {epoch}")


def _padded(data: bytes, least: int, fill: bytes) -> bytes:
    return data.ljust(max(least, 1 << (len(data) - 1).bit_length()), fill)


def seal_opening(key: bytes, epoch: int, what: str, plaintext: bytes) -> tuple[str, bytes]:
    """A head or a page, padded to a power of two and sealed: its name, and what a host serves under it."""
    head = what == "head"
    data = _padded(plaintext, HEAD_MIN if head else PAGE_MIN, b" " if head else b"\0")
    return opening_name(key, epoch, what), seal(_opening_keys(key, epoch),
                                               f"grantstamp opening 1 {epoch} {what}".encode(), data)


def open_opening(key: bytes, epoch: int, what: str, sealed: bytes) -> bytes:
    """What seal_opening sealed, padding included. A head is JSON, and a page is leaf hashes followed by zeros."""
    return unseal(_opening_keys(key, epoch), f"grantstamp opening 1 {epoch} {what}".encode(), sealed)


def opening_row(data: bytes) -> tuple[str, int]:
    """What the index lists for one opening file: its SHA-256 in hex, and its length."""
    return hashlib.sha256(data).hexdigest(), len(data)


def opening_index(rows: dict[str, tuple[str, int]]) -> bytes:
    """The index a notice covers: each opening file's name, digest and length, in order of their names."""
    return json.dumps([[name, *rows[name]] for name in sorted(rows)], separators=(",", ":")).encode()


def read_opening_index(data: bytes) -> dict[str, tuple[str, int]]:
    """An index: {name: (sha256 in hex, length)}. Names are 32 hex digits, in order."""
    try:
        rows = json.loads(data)
    except ValueError:
        raise SealedError("an index of opening files that is not JSON") from None
    out: dict[str, tuple[str, int]] = {}
    if not isinstance(rows, list):
        raise SealedError("an index of opening files that is not a list")
    for row in rows:
        if not (isinstance(row, list) and len(row) == 3 and isinstance(row[0], str) and _NAME.fullmatch(row[0])
                and isinstance(row[1], str) and _DIGEST.fullmatch(row[1]) and isinstance(row[2], int)
                and not isinstance(row[2], bool) and SEALED_EXTRA < row[2] <= OPEN_FILE_MAX):
            raise SealedError("an index row that is not a name, a digest and a length")
        if out and row[0] <= next(reversed(out)):
            raise SealedError("an index of opening files out of order")
        out[row[0]] = (row[1], row[2])
    return out


# ---------------------------------------------------------------- roots over records (0.7)
def records_root(sealed: Sequence[bytes]) -> bytes:
    """The RFC 6962 root over sealed records in handle order, which a notice holds, so that one record can be
    shown with a path, without the whole file."""
    from . import commit   # the lean root, without keeping the inner nodes
    from . import tlog
    return commit._root([tlog.leaf_hash(x) for x in sealed])


def record_path(sealed: Sequence[bytes], handle: int) -> list[bytes]:
    """The path of one record to records_root."""
    from . import tlog
    return tlog.MemoryTree(tlog.leaf_hash(x) for x in sealed).at().inclusion_proof(handle)


def check_record(sealed: bytes, handle: int, count: int, path: Sequence[bytes], root: bytes) -> bool:
    """Whether a sealed record sits at its handle under a records root of count records."""
    from . import tlog
    return 0 <= handle < count and tlog.verify_inclusion(handle, count, tlog.leaf_hash(sealed), list(path), root)


# ---------------------------------------------------------------- first-map evidence (0.7)
def first_map_name(output: bytes, generation: int, commit_entry: int) -> str:
    """Where one file's first-map evidence is filed in a generation's document: from the output of its hash's
    token, so that only someone who holds the file finds it, and from the upload's commitment entry."""
    if len(output) != OUTPUT_BYTES:
        raise ValueError("not an output of the function")
    return hmac.new(output[TOKEN_BYTES:], f"first map {generation} {commit_entry}".encode(),
                    hashlib.sha256).digest()[:16].hex()


def _first_map_keys(output: bytes, generation: int) -> bytes:
    if len(output) != OUTPUT_BYTES:
        raise ValueError("not an output of the function")
    return _keys(output[TOKEN_BYTES:], b"grantstamp first map", f"generation {generation}")


def seal_first_map(output: bytes, generation: int, commit_entry: int, plaintext: bytes) -> tuple[str, bytes]:
    name = first_map_name(output, generation, commit_entry)
    return name, seal(_first_map_keys(output, generation), f"grantstamp first map 1 {generation} {name}".encode(),
                      plaintext)


def open_first_map(output: bytes, generation: int, name: str, sealed: bytes) -> bytes:
    return unseal(_first_map_keys(output, generation), f"grantstamp first map 1 {generation} {name}".encode(), sealed)
