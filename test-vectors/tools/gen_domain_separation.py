"""Builds test-vectors/domain_separation.json, independently of the Rust code that verifies it.

Usage: python3 -I gen_domain_separation.py > ../domain_separation.json
Needs `blake3` and `cryptography` 43 or newer (pip install blake3==1.0.0 'cryptography>=43').
P-256 signatures use RFC 6979, so a new run gives the same file.

The rule the file pins down:

    preimage(kind, content) = "keystone/v1/" || kind || 0x00 || lowercase_hex(blake3(utf8(content)))

Ed25519 signs the preimage. P-256 signs it with ECDSA and SHA-256, low-S, 64-byte r || s.
A passkey cannot sign the preimage, so its challenge is blake3(preimage), 32 raw bytes.
"""

import json

import blake3
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # P-256 group order
DOMAIN = b"keystone/v1/"
KINDS = ["signin", "request", "approval", "pair", "file-offer", "grant", "revocation", "follow"]
CONTENT = "front desk check-in: ticket 0001"

ED_SEED = "11" * 32
P256_SCALAR = "12" * 32
ed_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ED_SEED))
p256_key = ec.derive_private_key(int(P256_SCALAR, 16), ec.SECP256R1())
KEYS = {"ed25519": ed_key, "p256": p256_key}


def hash_hex(content: str) -> str:
    return blake3.blake3(content.encode()).hexdigest()


def preimage(kind: str, content: str) -> bytes:
    return DOMAIN + kind.encode() + b"\x00" + hash_hex(content).encode()


def author(key) -> str:
    if isinstance(key, Ed25519PrivateKey):
        return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return "p256:" + key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()


def sign_bytes(key, m: bytes, high_s=False) -> str:
    if isinstance(key, Ed25519PrivateKey):
        return key.sign(m).hex()
    r, s = decode_dss_signature(key.sign(m, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    s = max(s, N - s) if high_s else min(s, N - s)
    return r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()


def message(key, content: str, m: bytes, **sign):
    return {"author": author(key), "content": content, "content_hash": hash_hex(content),
            "signature": sign_bytes(key, m, **sign)}


# --- The preimage itself ------------------------------------------------------------------
preimages = []
for kind, content in [(k, CONTENT) for k in KINDS] + [
    ("signin", ""),
    ("approval", "Réception ✓"),
    ("request", '{"kind":"keystone.request","v":1}'),
]:
    p = preimage(kind, content)
    preimages.append({"kind": kind, "content": content, "content_hash": hash_hex(content),
                      "preimage_hex": p.hex(), "passkey_challenge_hex": blake3.blake3(p).hexdigest()})

# --- Signed messages: each verifies as the kinds listed, and as no other ------------------
messages = []


def add(name, alg, signed_as, msg, accept, reject, note=None):
    m = {"name": name, "alg": alg, "signed_as": signed_as,
         "valid_as": {"accept": accept, "reject": reject}, "message": msg}
    if note:
        m["note"] = note
    messages.append(m)


for alg, key in KEYS.items():
    for kind in KINDS:
        add(f"{alg}_{kind}", alg, kind, message(key, CONTENT, preimage(kind, CONTENT)), [kind], [kind])
    add(f"{alg}_legacy", alg, "legacy", message(key, CONTENT, hash_hex(CONTENT).encode()), KINDS, [],
        note="Signed over the Blake3 hex alone. Passes as any kind where the old form is still "
             "accepted, which is why it has to go; passes as none where it is refused.")

# --- Near misses: none verifies as any kind, under either setting -------------------------
h = hash_hex(CONTENT).encode()
for alg, key in KEYS.items():
    def miss(name, m, note, content=CONTENT, **sign):
        add(f"{alg}_{name}", alg, None, message(key, content, m, **sign), [], [], note=note)

    miss("wrong_version", b"keystone/v2/signin\x00" + h, "The domain names another version.")
    miss("no_separator", b"keystone/v1/signin" + h, "No zero byte between the kind and the hash.")
    miss("newline_separator", b"keystone/v1/signin\n" + h, "A newline where the zero byte belongs.")
    miss("kind_uppercase", b"keystone/v1/SIGNIN\x00" + h, "Kinds are lowercase.")
    miss("unknown_kind", b"keystone/v1/generic\x00" + h, "There is no generic kind.")
    miss("no_domain", b"signin\x00" + h, "The kind without the domain in front.")
    miss("raw_content", b"keystone/v1/signin\x00" + CONTENT.encode(), "The content where its hash belongs.")
    miss("raw_hash_bytes", b"keystone/v1/signin\x00" + bytes.fromhex(h.decode()),
         "The hash as 32 raw bytes, not as 64 hex characters.")
    miss("uppercase_hash", b"keystone/v1/signin\x00" + h.upper(), "The hash hex in uppercase.")

    changed = message(key, CONTENT, preimage("signin", CONTENT))
    changed["content"] = CONTENT + "!"
    add(f"{alg}_content_changed", alg, None, changed, [], [], note="Content changed after signing; hash left stale.")
    rehashed = dict(changed, content_hash=hash_hex(changed["content"]))
    add(f"{alg}_content_changed_and_rehashed", alg, None, rehashed, [], [],
        note="Content changed after signing; hash recomputed to match.")
    shouted = message(key, CONTENT, preimage("signin", CONTENT))
    shouted["content_hash"] = shouted["content_hash"].upper()
    add(f"{alg}_content_hash_field_uppercase", alg, None, shouted, [], [],
        note="A good signature, but the content_hash field is not the lowercase hex.")

add("p256_high_s", "p256", None, message(p256_key, CONTENT, preimage("signin", CONTENT), high_s=True), [], [],
    note="A correct ECDSA signature with s in the high half. Only low-S is accepted.")

print(json.dumps({
    "description": "Domain separation for every Keystone signature (core/src/identity.rs). A key signs "
                   "preimage(kind, content) = 'keystone/v1/' + kind + 0x00 + lowercase hex of "
                   "blake3(utf8(content)): Ed25519 directly, P-256 as ECDSA with SHA-256 (low-S, r||s). "
                   "A passkey challenge is blake3(preimage), 32 bytes. Signed with OpenSSL and Python "
                   "blake3, independently of the Rust verifier. `preimages`: every implementation must "
                   "build exactly these bytes. `messages`: each message must verify as every kind in "
                   "`valid_as.accept` when old-form signatures are accepted, as every kind in "
                   "`valid_as.reject` when they are refused, and must fail as every other kind in `kinds`.",
    "domain": DOMAIN.decode(),
    "kinds": KINDS,
    "keys": {"ed25519_private_hex": ED_SEED, "p256_private_hex": P256_SCALAR},
    "preimages": preimages,
    "messages": messages,
}, indent=2, ensure_ascii=False))
