"""Builds test-vectors/key_fingerprint.json, independently of the Rust code that computes it.

Usage: python3 -I gen_key_fingerprint.py > ../key_fingerprint.json
Needs the `cryptography` and `blake3` packages (pip install blake3==1.0.0 cryptography).
No signatures and no randomness, so a new run gives the same file.

The rule the file pins down:

    f           = blake3("keystone/v1/key-fingerprint" || 0x00 || utf8(wire(key)))
    fingerprint = lowercase_hex(f[0..10]), in 5 groups of 4, joined by single spaces

wire(key) is the one spelling a key has in a signed message's `author`: lowercase hex of the
32 bytes for Ed25519, "p256:" + lowercase hex of the 33-byte compressed point for P-256.
"""

import json

import blake3
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

DOMAIN = b"keystone/v1/key-fingerprint"


def ed_wire(seed_byte):
    key = Ed25519PrivateKey.from_private_bytes(bytes([seed_byte] * 32))
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def p256_wire(scalar_byte):
    key = ec.derive_private_key(int(f"{scalar_byte:02x}" * 32, 16), ec.SECP256R1())
    return "p256:" + key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()


def fingerprint(wire):
    preimage = DOMAIN + b"\x00" + wire.encode()
    h = blake3.blake3(preimage).hexdigest()[:20]
    return preimage.hex(), " ".join(h[i:i + 4] for i in range(0, 20, 4))


cases = []


def good(name, wire, given=None, note=None):
    preimage, fp = fingerprint(wire)
    c = {"name": name, "valid": True, "key": given or wire, "wire": wire, "preimage_hex": preimage,
         "fingerprint": fp}
    if note:
        c["note"] = note
    cases.append(c)


def bad(name, key, note=None):
    c = {"name": name, "valid": False, "key": key}
    if note:
        c["note"] = note
    cases.append(c)


service = ed_wire(0x0C)
p256 = p256_wire(0x0F)

good("ed25519_service", service)
good("ed25519_person", ed_wire(0x0D))
good("ed25519_other", ed_wire(0x0E))
good("p256_device", p256, note="The prefix is part of what is hashed.")
good("p256_other", p256_wire(0x10))
good("ed25519_uppercase_hex", service, given=service.upper(),
     note="Ed25519 hex is read in any letter case; the fingerprint is of the lowercase wire form.")

bad("empty", "")
bad("ed25519_display_prefix", "ed25519:" + service, note="Wire form only: an Ed25519 key has no prefix.")
bad("unknown_prefix", "rsa:" + service)
bad("ed25519_too_short", service[:-2])
bad("ed25519_too_long", service + "00")
bad("ed25519_odd_length", service[:-1])
bad("not_hex", "zz" * 32)
bad("p256_uppercase_hex", "p256:" + p256[5:].upper())
bad("p256_prefix_uppercase", "P256:" + p256[5:])
bad("p256_uncompressed_length", p256 + "00" * 32)
bad("p256_not_on_curve", "p256:02" + "ff" * 32)
bad("p256_no_key", "p256:")
bad("surrounding_space", " " + service)
bad("trailing_newline", service + "\n")

print(json.dumps({
    "description": ("Key fingerprints: the short form of a public key that a person compares by eye. "
                    "f = blake3('keystone/v1/key-fingerprint' + 0x00 + the key's wire form as UTF-8); the "
                    "fingerprint is the lowercase hex of the first 10 bytes of f, in 5 groups of 4 joined by "
                    "single spaces. `key` is what is given; `wire` is the one wire spelling of that key; "
                    "`preimage_hex` is the hashed bytes. Made with Python blake3 and OpenSSL, independently "
                    "of the Rust code. Every implementation must agree on `valid` (whether `key` is a key in "
                    "wire form) and on `fingerprint`."),
    "cases": cases,
}, indent=2, ensure_ascii=False))
