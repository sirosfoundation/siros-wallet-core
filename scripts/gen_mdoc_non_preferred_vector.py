#!/usr/bin/env python3
"""Regenerates crates/siros-mdoc/tests/vectors/non_preferred.json and admitted_headers.json.

An IssuerSigned (ISO/IEC 18013-5:2021 §8.3.2.1.2.2) in another serialization than RFC 8949 §4.1's
preferred one. Its CBOR is written here byte by byte from RFC 8949 §3. The heads that differ:

- family_name's IssuerSignedItemBytes: a byte string head of 3 bytes (59 00 53), and
  `digestID` as 18 00.
- given_name's IssuerSignedItemBytes: a tag head of 3 bytes (d9 00 18), its only longer head.
- each IssuerSignedItem: its members in the reverse of the CDDL order.
- the MSO: its keys in another order than RFC 8949 §4.2.1's; MobileSecurityObjectBytes' byte
  string head of 5 bytes.
- issuerAuth: an array head of 2 bytes (98 04), a payload head of 5 bytes, a signature head of
  2 bytes.
- IssuerSigned: issuerAuth before nameSpaces, the name space's array head of 2 bytes (98 02).

ISO/IEC 18013-5:2021 §8.1 admits the tag head and the key orders. Each other longer head breaks
its first rule (integers) or its second (lengths).

The MSO's value digests are SHA-256 over each IssuerSignedItemBytes as written (§9.1.2.5). The
issuer signs RFC 9052 §4.4's Sig_structure with ES256 (RFC 9053 §2.1). The Sig_structure holds
the protected header's and the payload's bytes as written, under §9's shortest heads. The
signature follows RFC 6979 §3.2, so a second run writes the same file. `cryptography` verifies
it, and cbor2 confirms that its own encoding of the decoded items differs from the bytes.

admitted_headers.json holds the same IssuerSigned under unprotected buckets that RFC 9052 admits
and coset 0.4.2 refuses. The signature does not cover the unprotected bucket, so it stays valid:

- `{4: h'', 33: x5chain}`: Table 3 types `kid` as a bstr, an empty one included (§3.1).
- `{33: x5chain, -18446744073709551616: h''}`: a label is an int (§3), and RFC 8949 §3.1's major
  type 1 reaches -2^64.

    python3 scripts/gen_mdoc_non_preferred_vector.py   # needs cbor2 and cryptography
"""
import base64
import hashlib
import hmac
import json
import os

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

VECTORS = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "crates", "siros-mdoc", "tests", "vectors")
OUT = os.path.join(VECTORS, "non_preferred.json")
ADMITTED = os.path.join(VECTORS, "admitted_headers.json")

# ---- CBOR (RFC 8949 §3), each head of a chosen width ----------------------
def head(major, n, width=None):
    """A head with the shortest argument, or with an argument of `width` bytes."""
    if width is None:
        width = 0 if n < 24 else 1 if n < 1 << 8 else 2 if n < 1 << 16 else 4 if n < 1 << 32 else 8
    info = {0: n, 1: 24, 2: 25, 4: 26, 8: 27}[width]
    return bytes([major << 5 | info]) + (n.to_bytes(width, "big") if width else b"")
def uint(n, width=None): return head(0, n, width)
def nint(n): return head(1, -1 - n)
def bstr(b, width=None): return head(2, len(b), width) + b
def tstr(s): return head(3, len(s.encode())) + s.encode()
def arr(items, width=None): return head(4, len(items), width) + b"".join(items)
def mp(pairs): return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
def tag(n, item, width=None): return head(6, n, width) + item
def tdate(s): return tag(0, tstr(s))

# ---- ECDSA over P-256 with SHA-256, k by RFC 6979 §3.2 ---------------------
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)

def add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0: return None
    if p1 == p2:
        slope = 3 * (p1[0] * p1[0] - 1) * pow(2 * p1[1], -1, P) % P
    else:
        slope = (p2[1] - p1[1]) * pow(p2[0] - p1[0], -1, P) % P
    x = (slope * slope - p1[0] - p2[0]) % P
    return x, (slope * (p1[0] - x) - p1[1]) % P

def times(k, point):
    out = None
    while k:
        if k & 1: out = add(out, point)
        point, k = add(point, point), k >> 1
    return out

def nonce(x, digest):
    """RFC 6979 §3.2 with HMAC-SHA-256; qlen and hlen are both 256."""
    data = x.to_bytes(32, "big") + (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    mac = lambda key, message: hmac.new(key, message, hashlib.sha256).digest()
    v, k = b"\x01" * 32, b"\x00" * 32
    k = mac(k, v + b"\x00" + data); v = mac(k, v)
    k = mac(k, v + b"\x01" + data); v = mac(k, v)
    while True:
        v = mac(k, v)
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N: return candidate
        k = mac(k, v + b"\x00"); v = mac(k, v)

def sign(x, message):
    """The 64 bytes r || s of RFC 9053 §2.1."""
    digest = hashlib.sha256(message).digest()
    k = nonce(x, digest)
    r = times(k, G)[0] % N
    s = pow(k, -1, N) * (int.from_bytes(digest, "big") + r * x) % N
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")

# RFC 6979 A.2.5, P-256 with SHA-256, the message "sample".
_x = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
assert nonce(_x, hashlib.sha256(b"sample").digest()) == \
    0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
assert sign(_x, b"sample").hex().upper() == (
    "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
    "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8")

# ---- the mdoc --------------------------------------------------------------
DOC_TYPE = "org.example.ka.1"
NAME_SPACE = "org.example.ka.1"
ISSUER = 0x1F2E3D4C5B6A79881F2E3D4C5B6A79881F2E3D4C5B6A79881F2E3D4C5B6A7988
DEVICE = 0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20
# x5chain (RFC 9360): a self-signed certificate of ISSUER's key, CN "non-preferred issuer",
# valid 2026 to 2028, which cryptography 41's CertificateBuilder made once.
CERTIFICATE = bytes.fromhex(
    "3082012b3081d1a003020102020101300a06082a8648ce3d040302301f311d301b06035504030c146e6f6e2d70726566"
    "657272656420697373756572301e170d3236303130313030303030305a170d3238303130313030303030305a301f311d"
    "301b06035504030c146e6f6e2d707265666572726564206973737565723059301306072a8648ce3d020106082a8648ce"
    "3d03010703420004bd7c73b88b2e9b4ceda62022b2da8be13193a5b56edc26e7df7842e24cd0b5eb0605ada7bda83ac6"
    "a2b80d7e314040fa47ff16b83bac85cedb014451bb7ce71a300a06082a8648ce3d0403020349003046022100bebfc2e2"
    "8f04446759d1812b8b7a2e8274164166d2e03ef1be4183c412ca1ee2022100f6c3a436e99d9cd29471cbace52d4c7a13"
    "ee040b1758d4a5a2b45c69fe248e7a")
issuer_point = times(ISSUER, G)
assert CERTIFICATE.find(b"\x04" + issuer_point[0].to_bytes(32, "big") + issuer_point[1].to_bytes(32, "big")) > 0
device_point = times(DEVICE, G)

def item(digest_id, random, identifier, value, *, tag_width=None, length_width=None,
         id_width=None):
    """IssuerSignedItemBytes, its members in the reverse of the CDDL order."""
    content = mp([
        (tstr("elementValue"), value),
        (tstr("elementIdentifier"), tstr(identifier)),
        (tstr("random"), bstr(random)),
        (tstr("digestID"), uint(digest_id, id_width)),
    ])
    return tag(24, bstr(content, length_width), tag_width)

items = [
    ("family_name", item(0, bytes(range(16)), "family_name", tstr("Doe"), length_width=2,
                         id_width=1)),
    ("given_name", item(1, bytes(range(16, 32)), "given_name", tstr("John"), tag_width=2)),
]
mso = mp([
    (tstr("docType"), tstr(DOC_TYPE)),
    (tstr("version"), tstr("1.0")),
    (tstr("validityInfo"), mp([
        (tstr("validUntil"), tdate("2027-01-01T00:00:00Z")),
        (tstr("validFrom"), tdate("2026-01-01T00:00:00Z")),
        (tstr("signed"), tdate("2026-01-01T00:00:00Z")),
    ])),
    (tstr("deviceKeyInfo"), mp([(tstr("deviceKey"), mp([
        (uint(1), uint(2)),
        (nint(-1), uint(1)),
        (nint(-2), bstr(device_point[0].to_bytes(32, "big"))),
        (nint(-3), bstr(device_point[1].to_bytes(32, "big"))),
    ]))])),
    (tstr("digestAlgorithm"), tstr("SHA-256")),
    (tstr("valueDigests"), mp([(tstr(NAME_SPACE), mp([
        (uint(digest_id), bstr(hashlib.sha256(written).digest()))
        for digest_id, (_, written) in enumerate(items)
    ]))])),
])
payload = tag(24, bstr(mso, 4))
protected = mp([(uint(1), nint(-7))])
sig_structure = arr([tstr("Signature1"), bstr(protected), bstr(b""), bstr(payload)])
signature = sign(ISSUER, sig_structure)
ec.derive_private_key(ISSUER, ec.SECP256R1()).public_key().verify(
    encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")),
    sig_structure, ec.ECDSA(hashes.SHA256()))
def signed_under(unprotected):
    """issuerAuth with the unprotected bucket `unprotected`, and the IssuerSigned around it."""
    auth = arr([bstr(protected), unprotected, bstr(payload, 4), bstr(signature, 2)], 1)
    return auth, mp([
        (tstr("issuerAuth"), auth),
        (tstr("nameSpaces"), mp([(tstr(NAME_SPACE), arr([written for _, written in items], 1))])),
    ])

issuer_auth, issuer_signed = signed_under(mp([(uint(33), bstr(CERTIFICATE))]))

assert cbor2.dumps(cbor2.loads(issuer_signed)) != issuer_signed
for _, written in items:
    assert cbor2.dumps(cbor2.loads(written)) != written
assert cbor2.loads(issuer_auth)[2] == payload

# One byte of family_name's value flipped: "Doe" becomes "Dof".
family = items[0][1]
flipped = issuer_signed.replace(family, family.replace(tstr("Doe"), tstr("Dof")))
assert flipped != issuer_signed and len(flipped) == len(issuer_signed)
cbor2.loads(flipped)

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

with open(OUT, "w") as out:
    json.dump({
        "doc_type": DOC_TYPE,
        "name_space": NAME_SPACE,
        "issuer_signed": b64u(issuer_signed),
        "flipped": b64u(flipped),
        "items": [{"element": element, "bytes": written.hex()} for element, written in items],
        "issuer_auth": issuer_auth.hex(),
        "sig_structure": sig_structure.hex(),
    }, out, indent=1)
    out.write("\n")

admitted = [
    ("an empty kid", mp([(uint(4), bstr(b"")), (uint(33), bstr(CERTIFICATE))])),
    ("the label -2^64", mp([(uint(33), bstr(CERTIFICATE)), (head(1, (1 << 64) - 1), bstr(b""))])),
]
cases = []
for name, unprotected in admitted:
    auth, signed = signed_under(unprotected)
    read = cbor2.loads(unprotected)
    assert read[33] == CERTIFICATE and read.get(4, b"") == b"" and len(read) == 2
    assert name != "the label -2^64" or read[-(1 << 64)] == b""
    assert cbor2.loads(auth)[1] == read
    cases.append({"name": name, "issuer_signed": b64u(signed), "issuer_auth": auth.hex()})
with open(ADMITTED, "w") as out:
    json.dump({"doc_type": DOC_TYPE, "name_space": NAME_SPACE, "cases": cases}, out, indent=1)
    out.write("\n")
