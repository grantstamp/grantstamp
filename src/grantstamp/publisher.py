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

What is checked: the signature over the signed attributes, the digest of the signed content, for a PE
file that the signed digest equals the file's Authenticode hash, the certificate chain up to a root in
the trust list, and that the signing certificate is meant for code signing. What is not checked:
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
CODE_SIGNING = "1.3.6.1.5.5.7.3.3"
MAX_BLOB = 256 * 1024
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
    """The first Authenticode signature blob embedded in a PE file, if it has one."""
    lay = _pe_layout(data)
    if not lay or not lay[2] or lay[2] + 8 > len(data):
        return None
    _, _, off, size = lay
    length, _rev, kind = struct.unpack_from("<IHH", data, off)
    if kind != 2 or length < 8 or length > size or off + length > len(data) or length - 8 > MAX_BLOB:
        return None
    return bytes(data[off + 8: off + length])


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


def _chain(leaf: Any, pool: list[Any], roots: dict[bytes, list[Any]], at: dt.datetime) -> list[Any]:
    """Walk from the signing certificate to a trusted root; return the path, leaf first, root last."""
    from cryptography import x509

    def valid(cert: Any) -> bool:
        return cert.not_valid_before_utc <= at <= cert.not_valid_after_utc

    def issued(child: Any, parent: Any) -> bool:
        try:
            child.verify_directly_issued_by(parent)
            return True
        except Exception:  # noqa: BLE001  (wrong name, bad signature, unsupported algorithm)
            return False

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


def read_pe(data: bytes, *, roots: dict[bytes, list[Any]] | None = None) -> dict[str, Any] | None:
    """Who published this PE file, or None if it is unsigned or the signature does not hold."""
    blob = pe_signature(data)
    if not blob:
        return None
    try:
        got = verify_blob(blob, roots=roots)
    except SignatureInvalid:
        return None
    if "pe_digest" not in got or pe_digest(data, got["pe_digest_algorithm"]) != got["pe_digest"]:
        return None  # signed, but this is not the file that was signed
    return {k: got[k] for k in ("publisher", "common_name", "issuer", "serial", "expired")}


def verify_challenge(blob: bytes, expected: str, *, roots: dict[bytes, list[Any]] | None = None) -> dict[str, Any]:
    """Proof of possession: the blob must be a currently valid code-signing signature over ``expected``."""
    got = verify_blob(blob, roots=roots, strict_time=True, check_revocation=True)
    if got["content"].strip() != expected.encode():
        raise SignatureInvalid("the signed text is not the challenge that was issued")
    if not got["publisher"]:
        raise SignatureInvalid("the certificate names no organisation")
    return got


# ---------------------------------------------------------------- comparing names
_SUFFIX = re.compile(r"\b(incorporated|inc|llc|ltd|limited|corp|corporation|co|company|gmbh|ag|sa|sas|srl|bv|oy|ab|"
                     r"plc|pty|kk|lp|llp|the)\b")


def normalize_party(name: str) -> str:
    """An organisation name reduced for comparison: lower case, no punctuation, no legal suffixes."""
    s = re.sub(r"[^\w\s]", " ", str(name).lower())
    return " ".join(_SUFFIX.sub(" ", s).split())


def same_party(a: str, b: str) -> bool:
    """Whether two names are the same organisation: "Rockstar Games, Inc." and "rockstar games" are; a part
    of a name never is ("Games" is not "Rockstar Games"). Case, punctuation and legal suffixes are ignored."""
    x, y = normalize_party(a), normalize_party(b)
    return bool(x) and x == y


def proof_level(publisher: str, names: Any) -> str | None:
    """How an owner is known to be this publisher: "publisher" (they signed a challenge with its certificate),
    "operator" (the registry's operator checked the name), or None. names: the owner's proven names, as
    (level, name) pairs."""
    return next((level for level, name in names if same_party(publisher, name)), None)


def party_digest(name: str) -> str | None:
    """A name's digest, to compare it with others without showing it: the SHA-256 of its reduced form. None for a
    name that reduces to nothing, which is the same party as no one."""
    x = normalize_party(name)
    return hashlib.sha256(x.encode()).hexdigest() if x else None


def proof_level_by_digest(publisher: str, digests: Any) -> str | None:
    """proof_level() against an owner's proven names given as (level, party_digest) pairs, as the check map's
    sealed stamp records hold them (0.7). Two names are the same party exactly when their digests are equal."""
    d = party_digest(publisher)
    levels = {level for level, x in digests if d is not None and x == d}
    return "publisher" if "publisher" in levels else next(iter(sorted(levels)), None)   # the strongest, as the registry
