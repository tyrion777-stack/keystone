"""Builds test-vectors/pairing.json, independently of the Rust code that verifies it.

Usage: python3 -I gen_pairing.py > ../pairing.json
Needs `blake3` and `cryptography` 43 or newer (pip install blake3==1.0.0 'cryptography>=43').
P-256 signatures use RFC 6979 and every "random" value is fixed, so a new run gives the same
file.

The rules the file pins down (docs/PAIRING.md):

    preimage(kind, content) = "keystone/v1/" || kind || 0x00 || lowercase_hex(blake3(utf8(content)))

    pair request  a keystone.request with purpose "pair", signed as kind "request": pairing_id
                  (16 bytes hex), nonce of exactly 32 bytes, relay, channel == pairing_id,
                  expires_at <= issued_at + 120, no payload
    issue         from 48 random bytes r: pairing_id = hex(r[0..16]), claim_token = hex(r[16..48]),
                  token_hash = hex(blake3(r[16..48])),
                  request nonce = hex(blake3("keystone/v1/pair-nonce" || 0x00 || r))
    claim         {"kind":"keystone.pair","v":1,"origin","pairing_id","challenge","request",
                  "pubkey","nonce","ts"}, at most 1024 bytes, signed as kind "pair" by pubkey
    claim_hash    lowercase_hex(blake3(utf8(claim content)))
    code          d = blake3("keystone/v1/pair-code" || 0x00 || ascii(claim_hash));
                  u64_be(d[0..8]) mod 1_000_000, 6 digits with leading zeros
    confirm       {"kind":"keystone.pair-confirm","v":1,"pairing_id","claim":claim_hash},
                  signed as kind "pair" by the key that opened the pairing
    envelope      {"v":1,"e","iv","ct"}, at most 4096 bytes;
                  k = HKDF-SHA256(ikm = X25519(e_sk, epk), salt = utf8(pairing_id),
                                  info = "keystone/v1/pair-envelope" || e (32 bytes) || epk (32 bytes));
                  ct = AES-256-GCM(k, iv, plaintext = the signed claim as JSON,
                                   aad = utf8(pairing_id)), tag at the end
"""

import json

import blake3
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # P-256 group order
DOMAIN = b"keystone/v1/"
NOW = 1_800_000_000
ORIGIN = "https://desk.example.com"
RELAY = "wss://relay.example.com"
SERVICE = "Front desk"
ACCOUNT = "account-0001"

SEEDS = {
    "service_ed25519": "21" * 32,      # signs the pair request
    "init_ed25519": "22" * 32,         # the existing device: opened the pairing, signs the confirm
    "init_p256": "23" * 32,
    "phone_ed25519": "24" * 32,        # the new device
    "phone_p256": "25" * 32,
    "other_ed25519": "26" * 32,        # anyone else
    "other_p256": "27" * 32,
    "esk_x25519": "31" * 32,           # the existing device's one-time key; epk goes in the QR
    "other_x25519": "32" * 32,
}


def ed(name):
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(SEEDS[name]))


def p256(name):
    return ec.derive_private_key(int(SEEDS[name], 16), ec.SECP256R1())


SERVICE_KEY = ed("service_ed25519")
INIT = {"ed25519": ed("init_ed25519"), "p256": p256("init_p256")}
PHONE = {"ed25519": ed("phone_ed25519"), "p256": p256("phone_p256")}
OTHER = {"ed25519": ed("other_ed25519"), "p256": p256("other_p256")}


def compact(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def hash_hex(content: str) -> str:
    return blake3.blake3(content.encode()).hexdigest()


def preimage(kind: str, content: str) -> bytes:
    return DOMAIN + kind.encode() + b"\x00" + hash_hex(content).encode()


def wire(key) -> str:
    if isinstance(key, Ed25519PrivateKey):
        return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return "p256:" + key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()


def sign_bytes(key, m: bytes, high_s=False) -> str:
    if isinstance(key, Ed25519PrivateKey):
        return key.sign(m).hex()
    r, s = decode_dss_signature(key.sign(m, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    s = max(s, N - s) if high_s else min(s, N - s)
    return r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()


def signed(key, kind, content: str, **sign):
    """A SignedMessage. kind None is the old form: over the hash hex alone."""
    m = hash_hex(content).encode() if kind is None else preimage(kind, content)
    return {"author": wire(key), "content": content, "content_hash": hash_hex(content),
            "signature": sign_bytes(key, m, **sign)}


def fingerprint(wire_key: str) -> str:
    h = blake3.blake3(b"keystone/v1/key-fingerprint\x00" + wire_key.encode()).hexdigest()[:20]
    return " ".join(h[i:i + 4] for i in range(0, 20, 4))


def code_preimage(claim_hash: str) -> bytes:
    return b"keystone/v1/pair-code\x00" + claim_hash.encode()


def pair_code(claim_hash: str) -> str:
    d = blake3.blake3(code_preimage(claim_hash)).digest()
    return f"{int.from_bytes(d[:8], 'big') % 1_000_000:06d}"


# --- Issue: what a service makes from 48 random bytes -------------------------------------
ISSUE_RANDOM = bytes(range(0x40, 0x70))
PAIRING_ID = ISSUE_RANDOM[:16].hex()
CLAIM_TOKEN = ISSUE_RANDOM[16:].hex()
REQUEST_NONCE = blake3.blake3(b"keystone/v1/pair-nonce\x00" + ISSUE_RANDOM).hexdigest()
ISSUED_AT = NOW
EXPIRES_AT = NOW + 120


def request_fields(**changes):
    """A pair request's fields in the order keystone-core writes them. A change to None drops
    the field; a key that is not there yet is added at the end."""
    fields = {"kind": "keystone.request", "v": 1, "service": SERVICE, "origin": ORIGIN, "purpose": "pair",
              "nonce": REQUEST_NONCE, "issued_at": ISSUED_AT, "expires_at": EXPIRES_AT, "relay": RELAY,
              "channel": PAIRING_ID, "pairing_id": PAIRING_ID}
    for k, v in changes.items():
        if v is None:
            fields.pop(k, None)
        else:
            fields[k] = v
    return fields


REQUEST_CONTENT = compact(request_fields())
REQUEST = signed(SERVICE_KEY, "request", REQUEST_CONTENT)
REQUEST_HASH = REQUEST["content_hash"]

issue = {
    "note": "PairingSession::issue with these inputs gives exactly these outputs. The request is "
            "then signed by the service as kind 'request'.",
    "service": SERVICE, "origin": ORIGIN, "relay": RELAY, "account": ACCOUNT,
    "init_key": wire(INIT["ed25519"]), "lifetime_secs": 120, "now": NOW,
    "random_hex": ISSUE_RANDOM.hex(),
    "pairing_id": PAIRING_ID, "claim_token": CLAIM_TOKEN,
    "token_hash": blake3.blake3(ISSUE_RANDOM[16:]).hexdigest(),
    "nonce": REQUEST_NONCE, "request_content": REQUEST_CONTENT, "request_hash": REQUEST_HASH,
}

# --- Pair requests: what ServiceRequest::verify says --------------------------------------
requests = []


def request_case(name, valid, note, key=SERVICE_KEY, kind="request", now=NOW, content=None, **changes):
    content = content if content is not None else compact(request_fields(**changes))
    requests.append({"name": name, "valid": valid, "now": now, "note": note,
                     "signed": signed(key, kind, content)})


request_case("pair", True, "The issued request.")
request_case("pair_short_lived", True, "Sixty seconds.", expires_at=ISSUED_AT + 60)
request_case("pair_at_last_second", True, "Phones are allowed 60 s of clock skew.", now=EXPIRES_AT + 59)
request_case("pair_expired", False, "Past the skew.", now=EXPIRES_AT + 60)
request_case("pair_lifetime_121", False, "A pair request lives at most 120 s.", expires_at=ISSUED_AT + 121)
request_case("pair_lifetime_600", False, "The limit of other requests is not a pair request's.",
             expires_at=ISSUED_AT + 600)
request_case("pair_no_pairing_id", False, "pairing_id is required.", pairing_id=None)
request_case("pair_pairing_id_null", False, "null is not a string.",
             content=REQUEST_CONTENT.replace(f'"pairing_id":"{PAIRING_ID}"', '"pairing_id":null'))
request_case("pair_pairing_id_uppercase", False, "Lowercase hex only.",
             channel=PAIRING_ID.upper(), pairing_id=PAIRING_ID.upper())
request_case("pair_pairing_id_15_bytes", False, "Exactly 16 bytes.",
             channel=PAIRING_ID[:30], pairing_id=PAIRING_ID[:30])
request_case("pair_pairing_id_17_bytes", False, "Exactly 16 bytes.",
             channel=PAIRING_ID + "aa", pairing_id=PAIRING_ID + "aa")
request_case("pair_pairing_id_not_hex", False, "A channel may hold other letters; a pairing id may not.",
             channel="g" * 32, pairing_id="g" * 32)
request_case("pair_channel_differs", False, "The answer goes to the pairing's own channel.",
             channel="c0ffee00c0ffee00c0ffee00c0ffee00")
request_case("pair_no_reply", False, "A pair request names its relay and channel.", relay=None, channel=None)
request_case("pair_nonce_16_bytes", False, "The nonce of a pair request is exactly 32 bytes.",
             nonce=REQUEST_NONCE[:32])
request_case("pair_nonce_31_bytes", False, "Exactly 32 bytes.", nonce=REQUEST_NONCE[:62])
request_case("pair_nonce_33_bytes", False, "Exactly 32 bytes.", nonce=REQUEST_NONCE + "aa")
request_case("pair_with_payload", False, "Only a sign request has a payload.",
             content=REQUEST_CONTENT.replace(',"relay"', ',"payload":"I agree","relay"'))
request_case("pair_unknown_field", False, "Unknown fields are refused.", epk="31" * 32)
request_case("pair_old_form", False,
             "Signed in the old form, with no kind. Refused even where old-form requests are still "
             "accepted: no pair request was ever signed that way.", kind=None)
request_case("pair_signed_as_pair", False, "A request is signed as kind 'request'.", kind="pair")
for purpose in ["link", "check-in"]:
    request_case(f"{purpose}_with_pairing_id", False, "Only a pair request has a pairing_id.", purpose=purpose)
request_case("sign_with_pairing_id", False, "Only a pair request has a pairing_id.",
             content=compact({"kind": "keystone.request", "v": 1, "service": SERVICE, "origin": ORIGIN,
                              "purpose": "sign", "nonce": REQUEST_NONCE, "issued_at": ISSUED_AT,
                              "expires_at": EXPIRES_AT, "payload": "I agree", "relay": RELAY,
                              "channel": PAIRING_ID, "pairing_id": PAIRING_ID}))
request_case("link_with_32_byte_nonce_and_reply", True,
             "Everything a pair request has but the purpose and the pairing_id: an ordinary request.",
             purpose="link", pairing_id=None)

# --- Claims -------------------------------------------------------------------------------
CLAIM_NONCE = "a7" * 16
CLAIM_TS = NOW + 5


def claim_fields(key, **changes):
    fields = {"kind": "keystone.pair", "v": 1, "origin": ORIGIN, "pairing_id": PAIRING_ID,
              "challenge": REQUEST_NONCE, "request": REQUEST_HASH, "pubkey": wire(key),
              "nonce": CLAIM_NONCE, "ts": CLAIM_TS}
    for k, v in changes.items():
        if v is None:
            fields.pop(k, None)
        else:
            fields[k] = v
    return fields


claims = []
contents = []


def claim_case(name, alg, valid, note, kind="pair", now=NOW + 10, content=None, signer=None, sign=None,
               **changes):
    key = PHONE[alg]
    content = content if content is not None else compact(claim_fields(key, **changes))
    msg = signed(signer or key, kind, content, **(sign or {}))
    case = {"name": f"{alg}_{name}", "alg": alg, "valid": valid, "now": now, "note": note, "claim": msg}
    if valid:
        case.update(new_key=msg["author"], claim_hash=msg["content_hash"],
                    code=pair_code(msg["content_hash"]), fingerprint=fingerprint(msg["author"]))
    claims.append(case)
    return msg


VALID_CLAIM = {}
for alg in ["ed25519", "p256"]:
    key = PHONE[alg]
    base = compact(claim_fields(key))
    contents.append({"alg": alg, "pubkey": wire(key), "nonce": CLAIM_NONCE, "ts": CLAIM_TS, "content": base})

    VALID_CLAIM[alg] = claim_case("valid", alg, True, "The new device's claim.")
    claim_case("ts_60s_before_issue", alg, True, "A slow phone clock: issued_at - 60 is still inside.",
               ts=ISSUED_AT - 60)
    claim_case("ts_at_expiry", alg, True, "ts == expires_at is inside.", ts=EXPIRES_AT, now=EXPIRES_AT)
    claim_case("checked_at_expiry", alg, True, "now == expires_at is still in time.", now=EXPIRES_AT)
    claim_case("padded_to_1024_bytes", alg, True, "JSON may carry spaces; 1024 bytes is the limit.",
               content=base + " " * (1024 - len(base)))

    claim_case("padded_to_1025_bytes", alg, False, "One byte over the limit.",
               content=base + " " * (1025 - len(base)))
    claim_case("checked_after_expiry", alg, False, "The pairing has expired.", now=EXPIRES_AT + 1)
    claim_case("ts_61s_before_issue", alg, False, "Before the window.", ts=ISSUED_AT - 61)
    claim_case("ts_after_expiry", alg, False, "After the window.", ts=EXPIRES_AT + 1)
    claim_case("ts_string", alg, False, "ts is a number.", ts=str(CLAIM_TS))
    claim_case("ts_negative", alg, False, "ts is not negative.", ts=-1)
    for kind in ["signin", "approval", "request", "file-offer", "grant", "revocation", "follow"]:
        claim_case(f"signed_as_{kind}", alg, False, "A claim is signed as kind 'pair' and nothing else.",
                   kind=kind)
    claim_case("old_form", alg, False, "Signed over the hash alone, with no kind. Never accepted.", kind=None)
    claim_case("other_origin", alg, False, "For another site.", origin="https://other.example.com")
    claim_case("other_pairing", alg, False, "For another pairing.", pairing_id="ab" * 16)
    claim_case("other_challenge", alg, False, "Not the request's nonce.", challenge="cd" * 32)
    claim_case("other_request", alg, False, "Not the request's hash.", request="ef" * 32)
    claim_case("names_another_key", alg, False,
               "Signed by the phone, but it names somebody else's key.", pubkey=wire(OTHER[alg]))
    claim_case("signed_by_another_key", alg, False,
               "Names the phone's key, but somebody else signed it.", signer=OTHER[alg])
    claim_case("wrong_kind_field", alg, False, "The content says it is something else.",
               content=base.replace('"keystone.pair"', '"keystone.pairing"'))
    claim_case("version_2", alg, False, "Only version 1.", v=2)
    claim_case("unknown_field", alg, False, "Unknown fields are refused.", account="account-0001")
    claim_case("missing_nonce", alg, False, "Every field is required.", nonce=None)
    claim_case("missing_ts", alg, False, "Every field is required.", ts=None)
    claim_case("nonce_15_bytes", alg, False, "The nonce is exactly 16 bytes.", nonce="a7" * 15)
    claim_case("nonce_32_bytes", alg, False, "The nonce is exactly 16 bytes.", nonce="a7" * 32)
    claim_case("nonce_uppercase", alg, False, "Lowercase hex only.", nonce="A7" * 16)
    claim_case("not_json", alg, False, "Not a claim at all.", content="pair me")
    claim_case("a_confirmation", alg, False, "A confirmation is not a claim, though both are kind 'pair'.",
               content=compact({"kind": "keystone.pair-confirm", "v": 1, "pairing_id": PAIRING_ID,
                                "claim": "ab" * 32}))
    changed = dict(VALID_CLAIM[alg], content=base.replace(CLAIM_NONCE, "b8" * 16))
    claims.append({"name": f"{alg}_content_changed", "alg": alg, "valid": False, "now": NOW + 10,
                   "note": "Content changed after signing; hash left stale.", "claim": changed})
    claims.append({"name": f"{alg}_content_changed_and_rehashed", "alg": alg, "valid": False, "now": NOW + 10,
                   "note": "Content changed after signing; hash recomputed.",
                   "claim": dict(changed, content_hash=hash_hex(changed["content"]))})

claim_case("high_s", "p256", False, "A correct ECDSA signature with s in the high half.", sign={"high_s": True})
upper = wire(PHONE["ed25519"]).upper()
shouted = signed(PHONE["ed25519"], "pair", compact(claim_fields(PHONE["ed25519"], pubkey=upper)))
claims.append({"name": "ed25519_key_uppercase", "alg": "ed25519", "valid": False, "now": NOW + 10,
               "note": "The same key spelled in uppercase, as author and as pubkey. A key has one wire "
                       "spelling, and the code is made from the claim's bytes.",
               "claim": dict(shouted, author=upper)})
prefixed = "ed25519:" + wire(PHONE["ed25519"])
claims.append({"name": "ed25519_key_with_prefix", "alg": "ed25519", "valid": False, "now": NOW + 10,
               "note": "The display form is not the wire form.",
               "claim": dict(signed(PHONE["ed25519"], "pair",
                                    compact(claim_fields(PHONE["ed25519"], pubkey=prefixed))), author=prefixed)})

# --- Codes --------------------------------------------------------------------------------
codes = []


def code_case(claim_hash, note=None):
    c = {"claim_hash": claim_hash, "preimage_hex": code_preimage(claim_hash).hex(),
         "code": pair_code(claim_hash)}
    if note:
        c["note"] = note
    codes.append(c)


for alg in ["ed25519", "p256"]:
    code_case(VALID_CLAIM[alg]["content_hash"], f"The valid {alg} claim.")
code_case("00" * 32)
code_case("ff" * 32)
# Codes that start with zeros: found by counting, so the padding is pinned down.
for digits in [5, 3, 1]:
    i = 0
    while True:
        h = blake3.blake3(f"front desk {i}".encode()).hexdigest()
        if int(pair_code(h)) < 10 ** digits and int(pair_code(h)) >= 10 ** (digits - 1):
            code_case(h, f"Leading zeros are kept: the number has {digits} digits.")
            break
        i += 1
bad_code_inputs = [
    {"claim_hash": "", "note": "Empty."},
    {"claim_hash": "ab" * 31, "note": "Too short."},
    {"claim_hash": "ab" * 33, "note": "Too long."},
    {"claim_hash": "AB" * 32, "note": "Uppercase."},
    {"claim_hash": "zz" * 32, "note": "Not hex."},
]

# --- Confirmations ------------------------------------------------------------------------
CLAIM_HASH = VALID_CLAIM["ed25519"]["content_hash"]
CONFIRM_CONTENT = compact({"kind": "keystone.pair-confirm", "v": 1, "pairing_id": PAIRING_ID,
                           "claim": CLAIM_HASH})
confirms = []


def confirm_case(name, valid, note, alg="ed25519", key=None, kind="pair", content=CONFIRM_CONTENT, msg=None):
    confirms.append({"name": name, "valid": valid, "note": note, "init_key": wire(INIT[alg]),
                     "pairing_id": PAIRING_ID, "claim_hash": CLAIM_HASH,
                     "confirm": msg or signed(key or INIT[alg], kind, content)})


confirm_case("ed25519_valid", True, "Signed by the key that opened the pairing.")
confirm_case("p256_valid", True, "The same, when that key is P-256.", alg="p256")
confirm_case("signed_by_another_key", False, "A good signature by a key that did not open the pairing.",
             key=OTHER["ed25519"])
confirm_case("signed_by_the_new_device", False, "The new device cannot confirm itself.", key=PHONE["ed25519"])
confirm_case("p256_signed_by_another_key", False, "The same, for P-256.", alg="p256", key=OTHER["p256"])
for kind in ["signin", "approval", "request"]:
    confirm_case(f"signed_as_{kind}", False, "A confirmation is signed as kind 'pair'.", kind=kind)
confirm_case("old_form", False, "Signed over the hash alone. Never accepted.", kind=None)
confirm_case("other_pairing", False, "For another pairing.",
             content=CONFIRM_CONTENT.replace(PAIRING_ID, "ab" * 16))
confirm_case("other_claim", False, "For another claim: here, the P-256 phone's.",
             content=CONFIRM_CONTENT.replace(CLAIM_HASH, VALID_CLAIM["p256"]["content_hash"]))
confirm_case("kind_is_a_claims", False, "The content says keystone.pair.",
             content=CONFIRM_CONTENT.replace("keystone.pair-confirm", "keystone.pair"))
confirm_case("version_2", False, "Only version 1.", content=CONFIRM_CONTENT.replace('"v":1', '"v":2'))
confirm_case("unknown_field", False, "Unknown fields are refused.",
             content=CONFIRM_CONTENT[:-1] + ',"code":"000000"}')
confirm_case("a_claim", False, "The claim itself, offered as its own confirmation.",
             msg=VALID_CLAIM["ed25519"])
confirm_case("a_claim_signed_by_the_init_key", False,
             "Claim content, signed as 'pair' by the right key: still not a confirmation.",
             content=VALID_CLAIM["ed25519"]["content"])
confirm_case("padded_to_1025_bytes", False, "Over the limit.",
             content=CONFIRM_CONTENT + " " * (1025 - len(CONFIRM_CONTENT)))

# --- Envelopes ----------------------------------------------------------------------------
ESK = bytes.fromhex(SEEDS["esk_x25519"])
EPK = X25519PrivateKey.from_private_bytes(ESK).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
OTHER_EPK = X25519PrivateKey.from_private_bytes(bytes.fromhex(SEEDS["other_x25519"])).public_key() \
    .public_bytes(Encoding.Raw, PublicFormat.Raw)
INFO = b"keystone/v1/pair-envelope"


def seal(plaintext: bytes, e_sk: bytes, iv: bytes, epk=EPK, pairing_id=PAIRING_ID, info_epk=None, aad=None,
         salt=None):
    """Returns the envelope's fields and the AES key."""
    secret = X25519PrivateKey.from_private_bytes(e_sk)
    e = secret.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = secret.exchange(X25519PublicKey.from_public_bytes(epk))
    key = HKDF(algorithm=hashes.SHA256(), length=32,
               salt=(pairing_id if salt is None else salt).encode(),
               info=INFO + e + (epk if info_epk is None else info_epk)).derive(shared)
    ct = AESGCM(key).encrypt(iv, plaintext, (pairing_id if aad is None else aad).encode())
    return {"v": 1, "e": e.hex(), "iv": iv.hex(), "ct": ct.hex()}, key


def claim_json(msg) -> bytes:
    return compact({k: msg[k] for k in ["author", "content", "content_hash", "signature"]}).encode()


seals = []
envelopes = []
for i, alg in enumerate(["ed25519", "p256"]):
    random = bytes([0x51 + i] * 32) + bytes([0x61 + i] * 12)
    env, key = seal(claim_json(VALID_CLAIM[alg]), random[:32], random[32:])
    seals.append({"alg": alg, "note": "seal_pair_claim with these inputs gives exactly this envelope.",
                  "claim": VALID_CLAIM[alg], "epk": EPK.hex(), "pairing_id": PAIRING_ID,
                  "random_hex": random.hex(), "aes_key_hex": key.hex(),
                  "plaintext": claim_json(VALID_CLAIM[alg]).decode(), "envelope": compact(env)})
    envelopes.append({"name": f"{alg}_valid", "valid": True, "note": "Opens to the claim.",
                      "pairing_id": PAIRING_ID, "envelope": compact(env), "claim": VALID_CLAIM[alg]})

E_SK = bytes([0x53] * 32)
IV = bytes([0x63] * 12)
PLAIN = claim_json(VALID_CLAIM["ed25519"])
GOOD, _ = seal(PLAIN, E_SK, IV)


def envelope_case(name, note, env=None, text=None, pairing_id=PAIRING_ID, valid=False, claim=None):
    case = {"name": name, "valid": valid, "note": note, "pairing_id": pairing_id,
            "envelope": text if text is not None else compact(env)}
    if claim:
        case["claim"] = claim
    envelopes.append(case)


def flip(hex_str, at):
    b = bytearray.fromhex(hex_str)
    b[at] ^= 1
    return b.hex()


envelope_case("not_sealed_plain_claim", "The claim itself, not sealed at all.", text=PLAIN.decode())
envelope_case("sealed_to_another_key", "Sealed to a key the existing device does not hold.",
              env=seal(PLAIN, E_SK, IV, epk=OTHER_EPK)[0])
envelope_case("other_pairing", "A good envelope, offered for another pairing.", env=GOOD, pairing_id="ab" * 16)
envelope_case("sealed_for_another_pairing", "Sealed for another pairing, offered for this one.",
              env=seal(PLAIN, E_SK, IV, pairing_id="ab" * 16)[0])
envelope_case("no_associated_data", "The pairing id was left out of the associated data.",
              env=seal(PLAIN, E_SK, IV, aad="")[0])
envelope_case("no_salt", "The pairing id was left out of the key derivation.",
              env=seal(PLAIN, E_SK, IV, salt="")[0])
envelope_case("info_without_epk", "The key was derived without the two public keys in info.",
              env=seal(PLAIN, E_SK, IV, info_epk=b"")[0])
envelope_case("ciphertext_bit_flipped", "One bit of the ciphertext changed.", env=dict(GOOD, ct=flip(GOOD["ct"], 0)))
envelope_case("tag_bit_flipped", "One bit of the tag changed.", env=dict(GOOD, ct=flip(GOOD["ct"], -1)))
envelope_case("iv_changed", "Another nonce.", env=dict(GOOD, iv=flip(GOOD["iv"], 0)))
envelope_case("e_changed", "Another sender key.", env=dict(GOOD, e=flip(GOOD["e"], 0)))
envelope_case("truncated_ciphertext", "Cut short by one byte.", env=dict(GOOD, ct=GOOD["ct"][:-2]))
envelope_case("truncated_text", "The envelope itself cut short.", text=compact(GOOD)[:-20])
envelope_case("tag_only", "No ciphertext, only 16 bytes.", env=dict(GOOD, ct=GOOD["ct"][-32:]))
envelope_case("empty_ct", "Nothing sealed.", env=dict(GOOD, ct=""))
envelope_case("odd_ct", "Half a byte.", env=dict(GOOD, ct=GOOD["ct"][:-1]))
envelope_case("uppercase_ct", "Lowercase hex only.", env=dict(GOOD, ct=GOOD["ct"].upper()))
envelope_case("uppercase_e", "Lowercase hex only.", env=dict(GOOD, e=GOOD["e"].upper()))
envelope_case("e_31_bytes", "The sender key is 32 bytes.", env=dict(GOOD, e=GOOD["e"][:-2]))
envelope_case("iv_11_bytes", "The nonce is 12 bytes.", env=dict(GOOD, iv=GOOD["iv"][:-2]))
envelope_case("iv_16_bytes", "The nonce is 12 bytes.", env=dict(GOOD, iv=GOOD["iv"] + "00" * 4))
envelope_case("e_all_zero", "A low-order sender key: the shared secret would be the same for everyone.",
              env=dict(GOOD, e="00" * 32))
envelope_case("version_2", "Only version 1.", env=dict(GOOD, v=2))
envelope_case("unknown_field", "Unknown fields are refused.", env=dict(GOOD, room="aa" * 16))
envelope_case("missing_iv", "Every field is required.", env={k: v for k, v in GOOD.items() if k != "iv"})
envelope_case("not_json", "Not an envelope at all.", text="pair me")
envelope_case("sealed_empty_object", "Well sealed, but what is inside is not a claim.",
              env=seal(b"{}", E_SK, IV)[0])
envelope_case("sealed_claim_with_extra_field", "Well sealed, but the claim carries a field of its own.",
              env=seal(PLAIN[:-1] + b',"room":"x"}', E_SK, IV)[0])
envelope_case("sealed_not_utf8", "Well sealed bytes that are not text.", env=seal(b"\xff\xfe\xfd", E_SK, IV)[0])
long_claim = dict(VALID_CLAIM["ed25519"], content=VALID_CLAIM["ed25519"]["content"] + " " * 1100)
envelope_case("sealed_claim_too_long", "Well sealed, fits the envelope, but the claim is over 1024 bytes.",
              env=seal(claim_json(long_claim), E_SK, IV)[0])
big, _ = seal(PLAIN + b" " * 1700, E_SK, IV)
assert len(compact(big)) > 4096
envelope_case("over_4096_bytes", "Well sealed, but the envelope is over 4096 bytes.", env=big)
padded = compact(GOOD) + " " * (4096 - len(compact(GOOD)))
envelope_case("padded_to_4096_bytes", "4096 bytes is the limit.", text=padded, valid=True,
              claim=VALID_CLAIM["ed25519"])
envelope_case("padded_to_4097_bytes", "One byte over.", text=padded + " ")

print(json.dumps({
    "description": "Pairing a new device (core/src/pair.rs, docs/PAIRING.md). Built with OpenSSL and "
                   "Python blake3, independently of the Rust code. `issue`: what a service makes from 48 "
                   "random bytes. `request`: the issued pair request, signed. `requests`: each must verify "
                   "as a request, at `now`, exactly when `valid`, whether old-form signatures are accepted "
                   "or not. `claim_contents`: pair_content must build exactly these bytes. `claims`: each "
                   "must pass verify_pair_claim against `request` at the case's `now` exactly when "
                   "`valid`, and a valid one has this claim_hash, code and fingerprint. `codes`: "
                   "pair_code. `confirm_content` and `confirms`: verify_pair_confirm against `init_key`, "
                   "`pairing_id` and `claim_hash`. `seals`: seal_pair_claim, byte for byte. `envelopes`: "
                   "each must open with `esk_x25519`, for the case's `pairing_id`, exactly when `valid`, "
                   "and a valid one opens to `claim`.",
    "keys": dict({f"{k}_private_hex": v for k, v in SEEDS.items()}, epk_hex=EPK.hex()),
    "now": NOW,
    "issue": issue,
    "request": REQUEST,
    "requests": requests,
    "claim_contents": contents,
    "claims": claims,
    "codes": codes,
    "bad_code_inputs": bad_code_inputs,
    "confirm_content": {"pairing_id": PAIRING_ID, "claim_hash": CLAIM_HASH, "content": CONFIRM_CONTENT},
    "confirms": confirms,
    "seals": seals,
    "envelopes": envelopes,
}, indent=2, ensure_ascii=False))
