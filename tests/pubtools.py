"""Test helpers: a private certificate authority, code-signing certificates, signed PE files."""
import datetime as dt
import hashlib
import struct

from asn1crypto import algos, cms, core
from asn1crypto import x509 as ax509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from grantstamp import publisher

NOW = dt.datetime.now(dt.timezone.utc)


CRL_URL = "http://crl.test/code-signing.crl"


def _cert(subject, issuer, pub, signer, *, ca, days=(-30, 365), eku=None, crl=False, room=0):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
         .serial_number(x509.random_serial_number())
         .not_valid_before(NOW + dt.timedelta(days=days[0])).not_valid_after(NOW + dt.timedelta(days=days[1]))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    if crl:
        b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier(CRL_URL)], relative_name=None, reasons=None, crl_issuer=None)]),
            critical=False)
    if room:   # as an installer has, whose download page writes a tag there
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.2"), b"\0" * room),
                            critical=False)
    return b.sign(signer, hashes.SHA256())


def name(org, cn=None):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn or org)])


class Authority:
    """A root and an intermediate, like a commercial code-signing CA."""

    def __init__(self, org="Test Trust Services"):
        self.root_key = rsa.generate_private_key(65537, 2048)
        self.root = _cert(name(org, org + " Root"), name(org, org + " Root"), self.root_key.public_key(),
                          self.root_key, ca=True, days=(-3650, 3650))
        self.mid_key = rsa.generate_private_key(65537, 2048)
        self.mid = _cert(name(org, org + " Code Signing CA"), self.root.subject, self.mid_key.public_key(),
                         self.root_key, ca=True, days=(-2000, 2000))

    def roots(self):
        return {self.root.subject.public_bytes(): [self.root]}

    def pem(self, path):
        path.write_bytes(self.root.public_bytes(serialization.Encoding.PEM))
        return str(path)

    def issue(self, org, *, days=(-30, 365), eku=ExtendedKeyUsageOID.CODE_SIGNING):
        key = rsa.generate_private_key(65537, 2048)
        return key, _cert(name(org), self.mid.subject, key.public_key(), self.mid_key, ca=False, days=days, eku=eku,
                          crl=True)

    def crl(self, revoked=(), *, signer=None, stale=False):
        """The intermediate's revocation list, listing the given certificates."""
        b = (x509.CertificateRevocationListBuilder().issuer_name(self.mid.subject)
             .last_update(NOW - dt.timedelta(days=9 if stale else 1))
             .next_update(NOW - dt.timedelta(days=2) if stale else NOW + dt.timedelta(days=6)))
        for cert in revoked:
            b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(cert.serial_number)
                                          .revocation_date(NOW - dt.timedelta(days=1)).build())
        return b.sign(signer or self.mid_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def sign_text(text, key, cert, chain):
    """What `openssl cms -sign -nodetach` or signtool produce: SignedData with the text inside."""
    return (pkcs7.PKCS7SignatureBuilder().set_data(text.encode()).add_signer(cert, key, hashes.SHA256())
            .add_certificate(chain[0]).sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary]))


class _DigestInfo(core.Sequence):
    _fields = [("digest_algorithm", algos.DigestAlgorithm), ("digest", core.OctetString)]


class _SpcData(core.Sequence):
    _fields = [("type", core.ObjectIdentifier), ("value", core.Any, {"optional": True})]


class _SpcIndirect(core.Sequence):
    _fields = [("data", _SpcData), ("message_digest", _DigestInfo)]


def minimal_pe(payload=b""):
    """A tiny, structurally valid 64-bit PE image (headers only) with some payload after them."""
    dos = bytearray(0x80)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 240, 0x22)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes
    body = bytes(dos) + b"PE\0\0" + coff + bytes(opt) + payload
    return body + b"\0" * (-len(body) % 8)


def signature_of(pe, key, cert, chain, algorithm="sha256", nested=(), *, says=(), timestamp=None):
    """An Authenticode signature for a PE image, with others inside it as a file signed twice has them. ``says``: more
    attributes that it signs. ``timestamp``: a signature that stands in it as a timestamp's does."""
    digest = bytes.fromhex(publisher.pe_digest(pe, algorithm))
    spc = _SpcIndirect({"data": {"type": "1.3.6.1.4.1.311.2.1.15"},
                        "message_digest": {"digest_algorithm": {"algorithm": algorithm}, "digest": digest}})
    content = spc.dump()
    inner = core.Sequence.load(content).contents            # what CMS hashes: the value without tag and length
    attrs = cms.CMSAttributes([
        {"type": "content_type", "values": [publisher.SPC_INDIRECT_DATA]},
        {"type": "message_digest", "values": [hashlib.new(algorithm, inner).digest()]}, *says])
    sig = key.sign(b"\x31" + attrs.dump()[1:], padding.PKCS1v15(), getattr(hashes, algorithm.upper())())
    oid = core.ObjectIdentifier(publisher.SPC_INDIRECT_DATA).dump()
    wrapped = b"\xa0" + publisher._der_len(len(content)) + content          # [0] EXPLICIT, as signtool writes it
    encap = cms.ContentInfo.load(b"\x30" + publisher._der_len(len(oid) + len(wrapped)) + oid + wrapped)
    a_cert = ax509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))
    beside = [{"type": kind, "values": [cms.ContentInfo.load(x) for x in those]} for kind, those in (
        (publisher.NESTED_SIGNATURE, nested), (publisher.TIMESTAMP, [timestamp] if timestamp else [])) if those]
    sd = cms.SignedData({
        "version": "v1", "digest_algorithms": [{"algorithm": algorithm}],
        "encap_content_info": encap,
        "certificates": [a_cert] + [ax509.Certificate.load(c.public_bytes(serialization.Encoding.DER)) for c in chain],
        "signer_infos": [{
            "version": "v1",
            "sid": cms.SignerIdentifier({"issuer_and_serial_number": {"issuer": a_cert.issuer,
                                                                      "serial_number": a_cert.serial_number}}),
            "digest_algorithm": {"algorithm": algorithm}, "signed_attrs": attrs,
            "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"}, "signature": sig,
            **({"unsigned_attrs": beside} if beside else {})}]})
    return cms.ContentInfo({"content_type": "signed_data", "content": sd}).dump()


def sign_pe(pe, key, cert, chain, algorithm="sha256", nested=(), **more):
    """Attach an Authenticode signature to an unsigned PE image."""
    lay = publisher._pe_layout(pe)
    assert lay and lay[2] == 0, "expected an unsigned PE"
    blob = signature_of(pe, key, cert, chain, algorithm, nested, **more)
    blob += b"\0" * (-(len(blob) + 8) % 8)
    table = struct.pack("<IHH", len(blob) + 8, 0x0200, 2) + blob
    out = bytearray(pe + table)
    struct.pack_into("<II", out, lay[1], len(pe), len(table))
    return bytes(out)
