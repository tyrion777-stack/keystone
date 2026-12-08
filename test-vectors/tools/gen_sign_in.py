"""Builds test-vectors/sign_in.json, independently of the Rust code that verifies it.

Usage: python3 -I gen_sign_in.py > ../sign_in.json
       python3 -I gen_sign_in.py --form domain > ../sign_in_domain.json
Needs the `cryptography` and `blake3` packages (pip install blake3==1.0.0 cryptography).

--form legacy (the default) signs the Blake3 hex alone, as before domain separation.
sign_in.json was made that way and is kept as it is: do not regenerate it (its P-256
signatures use a random nonce, so a new run gives different bytes).
--form domain signs "keystone/v1/" + kind + 0x00 + Blake3 hex, and adds the cases that only
exist in that form. Every case then carries `valid` (old form accepted) and `valid_reject`
(old form refused).
"""

import argparse
import json

import blake3
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # P-256 group order
ORIGIN = "https://desk.example.com"
CHALLENGE = "c4" * 32

parser = argparse.ArgumentParser()
parser.add_argument("--form", choices=["legacy", "domain"], default="legacy")
FORM = parser.parse_args().form
DOMAIN = FORM == "domain"

person = Ed25519PrivateKey.from_private_bytes(bytes([0x0D] * 32))
p256_person = ec.derive_private_key(int("10" * 32, 16), ec.SECP256R1())


def ecdsa():
    """Legacy form: as before. Domain form: RFC 6979 where the library has it, so a new run
    gives the same file."""
    if DOMAIN:
        try:
            return ec.ECDSA(hashes.SHA256(), deterministic_signing=True)
        except TypeError:
            pass
    return ec.ECDSA(hashes.SHA256())


def signed(key, content: str, kind="signin"):
    """Legacy form, or kind None: sign the UTF-8 bytes of the Blake3 hex of the content.
    Domain form: sign "keystone/v1/" + kind + 0x00 + that hex."""
    h = blake3.blake3(content.encode()).hexdigest()
    m = b"keystone/v1/" + kind.encode() + b"\x00" + h.encode() if DOMAIN and kind else h.encode()
    if isinstance(key, Ed25519PrivateKey):
        author = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        return {"author": author, "content": content, "content_hash": h,
                "signature": key.sign(m).hex()}
    r, s = decode_dss_signature(key.sign(m, ecdsa()))
    s = min(s, N - s)
    author = "p256:" + key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
    return {"author": author, "content": content, "content_hash": h,
            "signature": r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()}


def content(**over):
    c = {"kind": "keystone.signin", "v": 1, "origin": ORIGIN, "challenge": CHALLENGE}
    c.update(over)
    return json.dumps({k: v for k, v in c.items() if v is not None}, separators=(",", ":"))


cases = []


def case(name, valid, text, key=person, origin=ORIGIN, challenge=CHALLENGE, note=None, kind="signin"):
    c = {"name": name, "valid": valid, "expected_origin": origin, "expected_challenge": challenge,
         "signed": signed(key, text, kind)}
    if DOMAIN:
        # An old-form signature (kind None) passes only where the old form is still accepted.
        c["valid_reject"] = valid and kind is not None
    if note:
        c["note"] = note
    cases.append(c)


case("valid", True, content(), note="sign_in_content(origin, challenge) must produce exactly this content.")
case("valid_p256_person", True, content(), key=p256_person)
case("valid_localhost", True, content(origin="http://localhost:5173"), origin="http://localhost:5173")
case("signed_on_another_site", False, content(origin="https://other.example.com"),
     note="The phishing case: a real challenge, signed on the wrong site.")
case("other_challenge", False, content(challenge="d5" * 32))
case("expected_origin_differs_only_by_slash", False, content(), origin=ORIGIN + "/")
case("wrong_kind", False, content(kind="keystone.approval"))
case("wrong_version", False, content(v=2))
case("unknown_field", False, content()[:-1] + ',"next":"/admin"}')
case("duplicate_origin", False, content(origin="https://other.example.com")[:-1] + ',"origin":"' + ORIGIN + '"}',
     note="A second origin must not override the first.")
case("missing_challenge", False, content(challenge=None))
case("challenge_uppercase", False, content(challenge=CHALLENGE.upper()), challenge=CHALLENGE.upper())
case("challenge_too_short", False, content(challenge="c4" * 15), challenge="c4" * 15)
case("origin_with_path", False, content(origin=ORIGIN + "/login"), origin=ORIGIN + "/login")
case("origin_http", False, content(origin="http://desk.example.com"), origin="http://desk.example.com")
case("not_json", False, CHALLENGE, note="A bare challenge, as signed before sign-in was bound to a site.")
case("v_as_string", False, content(v="1"))

tampered = signed(person, content())
tampered["content"] = content(origin="https://other.example.com")
cases.append({"name": "content_changed_after_signing", "valid": False, "expected_origin": "https://other.example.com",
              "expected_challenge": CHALLENGE, "signed": tampered})

if DOMAIN:
    cases[-1]["valid_reject"] = False
    case("signed_as_approval", False, content(), kind="approval",
         note="A good sign-in text under a signature made for another kind.")
    case("signed_as_request", False, content(), kind="request")
    case("legacy_form", True, content(), kind=None,
         note="Signed over the Blake3 hex alone, as before domain separation.")
    case("legacy_form_p256", True, content(), key=p256_person, kind=None)
    description = ("Sign-in bound to a site (core/src/sign_in.rs), domain-separated. The browser signs "
                   "'keystone/v1/signin' + 0x00 + the Blake3 hex of "
                   "{kind:'keystone.signin',v:1,origin,challenge}; the service accepts only its own "
                   "origin and the challenge it issued. Every implementation must agree on `valid` "
                   "(old-form signatures accepted) and on `valid_reject` (old form refused) for "
                   "every case.")
else:
    description = ("Sign-in bound to a site (core/src/sign_in.rs). The browser signs "
                   "{kind:'keystone.signin',v:1,origin,challenge} with the SignedMessage rule; the "
                   "service accepts only its own origin and the challenge it issued. Every "
                   "implementation must agree on `valid` for every case.")

print(json.dumps({
    "description": description,
    "cases": cases,
}, indent=2))
