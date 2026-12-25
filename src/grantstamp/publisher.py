# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Grantstamp Authors
"""Publisher signatures: who signed a Windows executable, and proof that an owner holds a signing key.

A signed EXE or DLL carries an Authenticode signature: a CMS SignedData blob with the publisher's
code-signing certificate, issued by a certificate authority that vetted the organisation. Two
different facts can be drawn from such certificates, and they must not be confused:

- ``read_pe`` / ``verify_blob``: *this file was published by X*. Anyone who holds the file holds the
  signature, so this says nothing about whoever presents it.
- ``verify_challenge``: *whoever sent this controls X's signing key*, because they signed a fresh
  challenge with it. This is proof of possession.

Keys are compared by the SHA-256 of their public key, never by the names in certificates: two companies can
share a name, and a name says nothing about who holds a key (0.7.2). Names are shown, never compared.

What is checked: the signature over the signed attributes, the digest of the signed content, for a PE
file that the signed digest equals the file's Authenticode hash, the certificate chain up to a root in
the trust list, and that the signing certificate is meant for code signing. The table that holds the
signature has to be the end of the file and hold the signature alone, with little in it that no signature
covers (0.7.9). That is stricter than what Windows checks by default (MS13-098). What is not checked:
signed timestamps (a file's chain is judged at a time when its certificate was valid). Revocation is
checked against the issuer's certificate revocation list when ``check_revocation`` is asked for; that
needs the network, so the offline reading of a file during fingerprinting does not do it.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import logging
import re
import struct
from typing import Any

_log = logging.getLogger("grantstamp")
SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
NESTED_SIGNATURE = "1.3.6.1.4.1.311.2.4.1"
CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
TIME_STAMPING = "1.3.6.1.5.5.7.3.8"
MAX_BLOB = 256 * 1024
MAX_NESTED = 4   # signatures read inside one signature, so that an odd file costs little
TIMESTAMP = "1.3.6.1.4.1.311.3.3.1"
# Bytes in a file's signature that are neither what its publisher signed nor a certificate that leads to a trusted
# root: its timestamp above all, and old certificates. In 727 signed programs and libraries of 40 publishers, from
# public packages, they were at most 4,258 where one signature stands in the file, and 13,412 where more do. Those may
# have twice as many. Some installers carry a certificate of 9 KB that only makes room for a download's tag, such as
# those of browsers, and have 10,013
MAX_SPARE = 16 * 1024
MAX_CERTIFICATES = 32   # different ones that are looked at in one signature. Real ones hold 7 at most
_roots: dict[bytes, list[Any]] | None = None


class SignatureInvalid(ValueError):
    pass


# ---------------------------------------------------------------- PE files
def _pe_layout(data: bytes) -> tuple[int, int, int, int] | None:
    """(checksum offset, security directory entry offset, signature table offset, table size)."""
    if len(data) < 0x40 or bytes(data[:2]) != b"MZ":
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 24 + 112 + 40 > len(data) or bytes(data[pe:pe + 4]) != b"PE\0\0":
        return None
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        return None
    entry = opt + (96 if magic == 0x10B else 112) + 4 * 8
    off, size = struct.unpack_from("<II", data, entry)
    return opt + 64, entry, off, size


def pe_signature(data: bytes) -> bytes | None:
    """The Authenticode signature blob embedded in a PE file, if it has one and its table holds nothing else: the table
    is the last part of the file, one signature with zeros up to the next multiple of 8. All 748 signed programs and
    libraries that were looked at are made so."""
    lay = _pe_layout(data)
    if not lay or not lay[2] or lay[2] + 8 > len(data):
        return None
    _, entry, off, size = lay
    length, rev, kind = struct.unpack_from("<IHH", data, off)
    if kind != 2 or rev != 0x200 or not 10 <= length <= size or length - 8 > MAX_BLOB or off < entry + 8 or off % 8 \
            or off + size != len(data) or size - length >= 8:
        return None
    blob = bytes(data[off + 8: off + length])
    n = blob[1] & 0x7F if blob[1] & 0x80 else 0   # the signature's own length, as its first bytes give it
    end = 2 + n + (int.from_bytes(blob[2:2 + n], "big") if n else blob[1])
    rest = blob[end:] + bytes(data[off + length:])
    return blob[:end] if blob[0] == 0x30 and end <= len(blob) and len(rest) < 16 and not any(rest) else None


def first_signature(data: bytes) -> bytes:
    """What stands first where a PE file has its signature, whatever else its table holds, or b"" where the file has
    none. It says nothing of who published the file. It is for whom it names, and for whether it has one."""
    lay = _pe_layout(data)
    if not lay or not lay[2] or not lay[3] or lay[2] + 8 > len(data):
        return b""
    off, size = lay[2:]
    length = struct.unpack_from("<I", data, off)[0]
    return bytes(data[off + 8: off + min(length, size, MAX_BLOB + 8)]) or b"\0"


def pe_digest(data: bytes, algorithm: str = "sha256") -> str | None:
    """The Authenticode hash: the file without its checksum, signature pointer and signature table."""
    lay = _pe_layout(data)
    if not lay:
        return None
    data = memoryview(data)
    checksum, entry, off, size = lay
    end = off if off and size and off + size <= len(data) else len(data)
    h = hashlib.new(algorithm)
    h.update(data[:checksum])
    h.update(data[checksum + 4: entry])
    h.update(data[entry + 8: end])
    if off and size:
        h.update(data[off + size:])
    elif len(data) % 8:
        h.update(b"\0" * (8 - len(data) % 8))
    return h.hexdigest()


# ---------------------------------------------------------------- trust list
def trusted_roots(pem_path: str | None = None) -> dict[bytes, list[Any]]:
    """Root certificates by subject. Default: the roots Microsoft trusts (the ``mscerts`` package)."""
    global _roots
    if pem_path is None:
        from .util import env

        pem_path = env("CODESIGN_ROOTS") or None  # a private trust list, for testing or a private registry
    if pem_path is None and _roots is not None:
        return _roots
    import warnings

    from cryptography import x509

    if pem_path is None:
        import mscerts

        source = mscerts.where()
    else:
        source = pem_path
    out: dict[bytes, list[Any]] = {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        raw = open(source, "rb").read()
        found = x509.load_pem_x509_certificates(raw) if b"-----BEGIN" in raw else [x509.load_der_x509_certificate(raw)]
        for cert in found:
            out.setdefault(cert.subject.public_bytes(), []).append(cert)
    if pem_path is None:
        _roots = out
    return out


def _name(cert: Any, oid: Any) -> str:
    got = cert.subject.get_attributes_for_oid(oid)
    return str(got[0].value) if got else ""


def _chain(leaf: Any, pool: list[Any], roots: dict[bytes, list[Any]], at: dt.datetime,
           known: dict[tuple[int, int], bool] | None = None) -> list[Any]:
    """Walk from the signing certificate to a trusted root. Returns the path, leaf first and root last. ``known`` keeps
    who issued whom, for a caller that walks from several certificates of one pool."""
    from cryptography import x509

    def valid(cert: Any) -> bool:
        return cert.not_valid_before_utc <= at <= cert.not_valid_after_utc

    known = {} if known is None else known

    def issued(child: Any, parent: Any) -> bool:
        both = id(child), id(parent)
        if both not in known:
            try:
                child.verify_directly_issued_by(parent)
                known[both] = True
            except Exception:  # noqa: BLE001  (wrong name, bad signature, unsupported algorithm)
                known[both] = False
        return known[both]

    cur, seen, path = leaf, 0, [leaf]
    while seen < 8:
        for root in roots.get(cur.issuer.public_bytes(), []):
            if issued(cur, root):
                return path + [root]
        nxt = None
        for cand in pool:
            if cand.subject == cur.issuer and cand is not cur and issued(cur, cand) and valid(cand):
                try:
                    if cand.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                        nxt = cand
                        break
                except x509.ExtensionNotFound:
                    continue
        if nxt is None:
            raise SignatureInvalid("the certificate chain does not lead to a trusted root")
        cur, seen = nxt, seen + 1
        path.append(nxt)
    raise SignatureInvalid("the certificate chain is too long")


# ---------------------------------------------------------------- revocation
_crl_cache: dict[str, tuple[float, Any]] = {}
MAX_CRL = 40 * 1024 * 1024
CRL_TTL, CRL_FAIL_TTL = 6 * 3600, 900  # a list is reused for 6 hours; a failed download is not retried for 15 minutes


def _fetch_crl(url: str) -> bytes | None:
    import httpx

    try:
        with httpx.Client(timeout=20, follow_redirects=True, max_redirects=2) as client:
            with client.stream("GET", url) as r:
                if r.status_code != 200:
                    return None
                chunks, size = [], 0
                for part in r.iter_bytes():
                    size += len(part)
                    if size > MAX_CRL:
                        return None
                    chunks.append(part)
                return b"".join(chunks)
    except httpx.HTTPError:
        return None


def revocation(cert: Any, issuer: Any) -> str:
    """"good", "revoked" or "unknown" (no list published, unreachable, or not signed by the issuer).

    Reads the issuer's certificate revocation list from the address in the certificate. The list must be
    signed by the issuer and still current, so a forged or stale list cannot clear a revoked certificate.
    """
    import time

    from cryptography import x509

    try:
        points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return "unknown"
    urls = [n.value for p in points for n in (p.full_name or [])
            if isinstance(n, x509.UniformResourceIdentifier) and n.value.lower().startswith(("http://", "https://"))]
    for url in urls[:3]:
        hit = _crl_cache.get(url)
        if hit and time.time() - hit[0] < (CRL_TTL if hit[1] is not None else CRL_FAIL_TTL):
            crl = hit[1]
            if crl is None:  # failed recently: do not ask again for every file
                continue
        else:
            crl = None
            raw = _fetch_crl(url)
            if raw:
                try:
                    crl = x509.load_pem_x509_crl(raw) if raw.lstrip().startswith(b"-----BEGIN") else x509.load_der_x509_crl(raw)
                except ValueError:
                    crl = None
            if crl is not None and (crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key())):
                crl = None
            _crl_cache[url] = (time.time(), crl)
            if crl is None:
                _log.warning("revocation list unavailable or invalid: %s", url)
                continue
        nxt = crl.next_update_utc
        if nxt is not None and nxt < dt.datetime.now(dt.timezone.utc):
            continue
        return "revoked" if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None else "good"
    return "unknown"


# ---------------------------------------------------------------- CMS
def verify_blob(blob: bytes, *, roots: dict[bytes, list[Any]] | None = None, now: dt.datetime | None = None,
                strict_time: bool = False, check_revocation: bool = False) -> dict[str, Any]:
    """Verify a CMS SignedData blob made with a code-signing certificate.

    Returns who signed and what was signed: ``publisher`` (the organisation), ``common_name``,
    ``issuer`` (the trusted root's organisation), ``serial``, ``key`` (SHA-256 of the signer's public
    key), ``expired``, ``content_type``, ``content`` (the signed bytes) and, for an Authenticode
    signature, ``pe_digest`` and ``pe_digest_algorithm``. Raises SignatureInvalid otherwise.

    ``strict_time`` demands a certificate that is valid now (for a fresh challenge). Without it the
    chain is judged at a moment when the signing certificate was valid, as for a file signed long ago.
    """
    from asn1crypto import algos, cms, core
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.x509.oid import ExtensionOID, NameOID

    class DigestInfo(core.Sequence):
        _fields = [("digest_algorithm", algos.DigestAlgorithm), ("digest", core.OctetString)]

    class SpcIndirectData(core.Sequence):
        _fields = [("data", core.Any), ("message_digest", DigestInfo)]

    if len(blob) > MAX_BLOB:
        raise SignatureInvalid("the signature is too large")
    try:
        info = cms.ContentInfo.load(blob)
        if info["content_type"].native != "signed_data":
            raise SignatureInvalid("not a CMS SignedData structure")
        sd = info["content"]
        signer = sd["signer_infos"][0]
        pool = [x509.load_der_x509_certificate(c.chosen.dump()) for c in sd["certificates"] if c.name == "certificate"]
        sid = signer["sid"]
        if sid.name != "issuer_and_serial_number":
            raise SignatureInvalid("unsupported signer identifier")
        serial = sid.chosen["serial_number"].native
        issuer_der = sid.chosen["issuer"].dump()
        trust = roots if roots is not None else trusted_roots()
        leaf = next((c for c in [*pool, *trust.get(issuer_der, [])]     # a self-signed signer may be left out
                     if c.serial_number == serial and c.issuer.public_bytes() == issuer_der), None)
        if leaf is None:
            raise SignatureInvalid("the signer's certificate is not in the signature")

        digest_name = signer["digest_algorithm"]["algorithm"].native
        if digest_name not in ("sha256", "sha384", "sha512"):
            raise SignatureInvalid(f"the signature uses {digest_name.upper()}, which is not accepted; sign with SHA-256 "
                                   "(in PowerShell, set $signer.DigestAlgorithm as `grantstamp owner publisher` shows)")
        encap = sd["encap_content_info"]
        ctype = encap["content_type"].dotted
        # what CMS hashes is the value of the content, without its outer tag and length
        content = encap["content"].native if ctype == "1.2.840.113549.1.7.1" else encap["content"].contents
        if not isinstance(content, bytes) or not content:
            raise SignatureInvalid("the signed content is not included (detached signatures are not accepted)")
        attrs = signer["signed_attrs"]
        if len(attrs):
            md = next((a["values"][0].native for a in attrs if a["type"].native == "message_digest"), None)
            if md != hashlib.new(digest_name, content).digest():
                raise SignatureInvalid("the signed digest does not match the content")
            signed = b"\x31" + attrs.dump()[1:]
        else:
            signed = content  # no signed attributes: the signature is over the content itself
        algo = getattr(hashes, digest_name.upper())()
        key = leaf.public_key()
        sig = signer["signature"].native
        scheme = signer["signature_algorithm"].signature_algo
        try:
            if isinstance(key, rsa.RSAPublicKey) and scheme in ("rsassa_pkcs1v15", "rsa"):
                key.verify(sig, signed, padding.PKCS1v15(), algo)
            elif isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(sig, signed, ec.ECDSA(algo))
            else:
                raise SignatureInvalid("unsupported signature algorithm")
        except InvalidSignature as exc:
            raise SignatureInvalid("the signature does not verify") from exc

        try:
            eku = leaf.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
            if CODE_SIGNING not in {u.dotted_string for u in eku}:
                raise SignatureInvalid("the certificate is not a code-signing certificate")
        except x509.ExtensionNotFound as exc:
            raise SignatureInvalid("the certificate is not a code-signing certificate") from exc

        now = now or dt.datetime.now(dt.timezone.utc)
        expired = not (leaf.not_valid_before_utc <= now <= leaf.not_valid_after_utc)
        if expired and strict_time:
            raise SignatureInvalid("the certificate is not valid today")
        at = now if not expired else leaf.not_valid_before_utc + (leaf.not_valid_after_utc - leaf.not_valid_before_utc) / 2
        path = _chain(leaf, pool, trust, at)
        root = path[-1]
        status = revocation(leaf, path[1]) if check_revocation and len(path) > 1 else "unknown"
        if status == "revoked" and strict_time:
            raise SignatureInvalid("the certificate has been revoked by its issuer")

        out: dict[str, Any] = {
            "publisher": _name(leaf, NameOID.ORGANIZATION_NAME) or _name(leaf, NameOID.COMMON_NAME),
            "common_name": _name(leaf, NameOID.COMMON_NAME),
            "country": _name(leaf, NameOID.COUNTRY_NAME),
            "issuer": _name(root, NameOID.ORGANIZATION_NAME) or _name(root, NameOID.COMMON_NAME),
            "serial": format(leaf.serial_number, "x"),
            "key": hashlib.sha256(key.public_bytes(serialization.Encoding.DER,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest(),
            "expired": expired, "revocation": status, "content_type": ctype, "content": content,
            "signature": sig,
            "covers": len(content) + (len(signed) if signed is not content else 0) + len(sig),   # bytes of the blob
        }
        if ctype == SPC_INDIRECT_DATA:
            spc = SpcIndirectData.load(b"\x30" + _der_len(len(content)) + content)
            out["pe_digest"] = spc["message_digest"]["digest"].native.hex()
            out["pe_digest_algorithm"] = spc["message_digest"]["digest_algorithm"]["algorithm"].native
        return out
    except SignatureInvalid:
        raise
    except Exception as exc:  # noqa: BLE001  (malformed ASN.1, unknown structures)
        raise SignatureInvalid(f"the signature could not be read: {type(exc).__name__}") from exc


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def nested_signatures(blob: bytes) -> list[bytes]:
    """The signatures that stand inside a signature.

    For old versions of Windows, a file was signed with SHA-1, and again with SHA-256. The newer signature stands in the
    older one, as an attribute that the older one does not cover. So it counts only by what it proves itself."""
    from asn1crypto import cms

    if not blob or len(blob) > MAX_BLOB:
        return []
    try:
        info = cms.ContentInfo.load(blob)
        if info["content_type"].native != "signed_data":
            return []
        attrs = info["content"]["signer_infos"][0]["unsigned_attrs"]
        return [v.dump() for a in attrs if a["type"].dotted == NESTED_SIGNATURE for v in a["values"]][:MAX_NESTED]
    except Exception:  # noqa: BLE001  (no attributes, or malformed ASN.1)
        return []


def _old_way(blob: bytes) -> bool:
    """Whether a signature is made with SHA-1, which proves nothing now."""
    from asn1crypto import cms

    try:
        signer = cms.ContentInfo.load(blob)["content"]["signer_infos"][0]
        return signer["digest_algorithm"]["algorithm"].native == "sha1"
    except Exception:  # noqa: BLE001  (malformed ASN.1)
        return False


def read_pe(data: bytes, *, roots: dict[bytes, list[Any]] | None = None) -> dict[str, Any] | None:
    """Who published this PE file, or None if it is unsigned or its signature does not hold. Of a file signed twice, the
    outer signature counts. Only where that is made in the old way does the first one inside it that holds (0.7.9)."""
    blob = pe_signature(data)
    if not blob:
        return None
    held: list[dict[str, Any]] = []
    old = _old_way(blob)
    for one in (blob, *nested_signatures(blob)):
        try:
            got = verify_blob(one, roots=roots)
        except SignatureInvalid:
            got = {}
        if "pe_digest" in got and pe_digest(data, got["pe_digest_algorithm"]) == got["pe_digest"]:
            held.append(got)
        elif one is blob and not old:   # it does not hold, or this is not the file that was signed
            return None
    if not held:
        return None
    # what the publisher signed, each signature of theirs once. What another key signed is not the publisher's word
    own = {got["signature"]: got["covers"] for got in held if got["key"] == held[0]["key"]}
    spare = len(blob) - sum(own.values()) - _trusted_certificates(blob, roots if roots is not None else trusted_roots())
    if spare > MAX_SPARE * (2 if old or len({got["signature"] for got in held}) > 1 else 1):
        return None   # more in it than signatures, their certificates and timestamps
    return {k: held[0][k] for k in ("publisher", "common_name", "issuer", "serial", "key", "expired")}


def _trusted_certificates(blob: bytes, roots: dict[bytes, list[Any]]) -> int:
    """How many bytes of a signature are certificates that lead to a trusted root, each counted once. Those of its
    timestamp count, and those of the signatures inside it. Only those of issuers count, and those made for code or for
    timestamps. In one for a website, for example, its holder chooses many of the bytes."""
    from cryptography import x509

    def belongs(cert: Any) -> bool:
        found = {type(e.value): e.value for e in cert.extensions}
        issuer, uses = found.get(x509.BasicConstraints), found.get(x509.ExtendedKeyUsage) or ()
        return bool(issuer and issuer.ca) or bool({CODE_SIGNING, TIME_STAMPING} & {u.dotted_string for u in uses})

    pool = []
    for der in list(dict.fromkeys(_certificates_in(blob)))[:MAX_CERTIFICATES]:
        try:
            pool.append((x509.load_der_x509_certificate(der), len(der)))
        except ValueError:   # what is no certificate counts for nothing
            continue
    certs, known, total = [c for c, _ in pool], {}, 0
    for c, size in pool:
        try:
            half = (c.not_valid_after_utc - c.not_valid_before_utc) / 2
            _chain(c, certs, roots, c.not_valid_before_utc + half, known)
            total += size if belongs(c) else 0
        except ValueError:   # SignatureInvalid, or extensions that cannot be read
            continue
    return total


def _certificates_in(blob: bytes, depth: int = 0) -> list[bytes]:
    """The certificates in a signature, with those in the signatures and timestamps that stand inside it."""
    from asn1crypto import cms

    out: list[bytes] = []
    try:
        signed = cms.ContentInfo.load(blob)["content"]
        out += [c.chosen.dump() for c in signed["certificates"] if c.name == "certificate"]
        for signer in signed["signer_infos"]:
            attrs = signer["unsigned_attrs"]
            for a in attrs if depth < 3 and isinstance(attrs, cms.CMSAttributes) else ():
                if a["type"].dotted in (NESTED_SIGNATURE, TIMESTAMP):
                    for v in a["values"]:
                        out += _certificates_in(v.dump(), depth + 1)
    except Exception:  # noqa: BLE001  (what cannot be read counts for nothing)
        pass
    return out


def signer_key(blob: bytes) -> str | None:
    """The SHA-256 of the public key of the certificate that a CMS signature names as its signer, or None.

    Nothing is verified: not the signature, not the chain. Use it only where the answer can do no more than mark
    a file as someone else's, as for a registrant's own files (0.7.2). Anyone can put any certificate in a blob."""
    from cryptography.hazmat.primitives import serialization

    cert = _signer_cert(blob)
    try:
        return hashlib.sha256(cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest() if cert else None
    except Exception:  # noqa: BLE001  (a key of a kind that is not known)
        return None


def signer_name(blob: bytes) -> str:
    """The organisation, or else the name, in the certificate that a CMS signature names as its signer, or "".

    Nothing is verified, as in signer_key. It is for the owner's report, where a name only asks a question (0.7.9)."""
    from cryptography.x509.oid import NameOID

    cert = _signer_cert(blob)
    try:
        return (_name(cert, NameOID.ORGANIZATION_NAME) or _name(cert, NameOID.COMMON_NAME)) if cert else ""
    except Exception:  # noqa: BLE001  (an odd name)
        return ""


def _signer_cert(blob: bytes) -> Any:
    """The certificate that a CMS signature names as its signer's, or None. Nothing is verified."""
    from asn1crypto import cms
    from cryptography import x509

    if not blob or len(blob) > MAX_BLOB:
        return None
    try:
        info = cms.ContentInfo.load(blob)
        if info["content_type"].native != "signed_data":
            return None
        sd = info["content"]
        sid = sd["signer_infos"][0]["sid"]
        if sid.name != "issuer_and_serial_number":
            return None
        serial, issuer_der = sid.chosen["serial_number"].native, sid.chosen["issuer"].dump()
        for c in sd["certificates"]:
            if c.name != "certificate":
                continue
            cert = x509.load_der_x509_certificate(c.chosen.dump())
            if cert.serial_number == serial and cert.issuer.public_bytes() == issuer_der:
                return cert
    except Exception:  # noqa: BLE001  (malformed ASN.1: no certificate)
        return None
    return None


KEY_RE = re.compile(r"[0-9a-f]{64}")


def is_key(value: Any) -> bool:
    """Whether a value is a key as Grantstamp names one: the SHA-256 of a public key, in lowercase hex."""
    return isinstance(value, str) and KEY_RE.fullmatch(value) is not None


def verify_challenge(blob: bytes, expected: str, *, roots: dict[bytes, list[Any]] | None = None) -> dict[str, Any]:
    """Proof of possession: the blob must be a currently valid code-signing signature over ``expected``."""
    got = verify_blob(blob, roots=roots, strict_time=True, check_revocation=True)
    if got["content"].strip() != expected.encode():
        raise SignatureInvalid("the signed text is not the challenge that was issued")
    if not got["publisher"]:
        raise SignatureInvalid("the certificate names no organisation")
    return got
