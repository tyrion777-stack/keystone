"""Builds test-vectors/sign_in.json, independently of the Rust code that verifies it.

Usage: python3 -I gen_sign_in.py > ../sign_in.json
       python3 -I gen_sign_in.py --form domain > ../sign_in_domain.json
       python3 -I gen_sign_in.py --v2 > ../sign_in_v2.json
Needs the `cryptography` and `blake3` packages (pip install blake3==1.0.0 cryptography).

--form legacy (the default) signs the Blake3 hex alone, as before domain separation.
sign_in.json was made that way and is kept as it is: do not regenerate it (its P-256
signatures use a random nonce, so a new run gives different bytes).
--form domain signs "keystone/v1/" + kind + 0x00 + Blake3 hex, and adds the cases that only
exist in that form. Every case then carries `valid` (old form accepted) and `valid_reject`
(old form refused).
--v2 builds the cases for sign-in content version 2, which carries `iat`, the time it was
signed (Unix seconds). Every case then also carries `now`, the verifier's clock. Signatures
are in the domain form unless a case says otherwise. Version 1 content, which has no time,
passes only where the old form is still accepted (`valid`), whatever form its signature is in.
"""

import argparse
import json
import sys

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
parser.add_argument("--v2", action="store_true")
ARGS = parser.parse_args()
V2 = ARGS.v2
DOMAIN = ARGS.form == "domain" or V2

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


IAT = 1800000000
MAX_AGE = 300   # a sign-in older than this is refused
MAX_SKEW = 60   # a sign-in dated further ahead of the verifier's clock than this is refused


def content2(**over):
    c = {"kind": "keystone.signin", "v": 2, "origin": ORIGIN, "challenge": CHALLENGE, "iat": IAT}
    c.update(over)
    return json.dumps({k: v for k, v in c.items() if v is not None}, separators=(",", ":"))


def with_iat(text):
    """Version 2 content with `iat` written as `text`, for values json.dumps will not write."""
    return content2(iat=None)[:-1] + ',"iat":' + text + "}"


def case2(name, valid, text, now=IAT, key=person, origin=ORIGIN, challenge=CHALLENGE, note=None,
          kind="signin", valid_reject=None):
    c = {"name": name, "valid": valid, "valid_reject": valid if valid_reject is None else valid_reject,
         "now": now, "expected_origin": origin, "expected_challenge": challenge,
         "signed": signed(key, text, kind)}
    if note:
        c["note"] = note
    cases.append(c)


if V2:
    case2("valid", True, content2(),
          note="sign_in_content(origin, challenge, iat) with iat 1800000000 must produce exactly this content.")
    case2("valid_p256_person", True, content2(), key=p256_person)
    case2("valid_localhost", True, content2(origin="http://localhost:5173"), origin="http://localhost:5173")
    case2("valid_any_field_order", True,
          '{"iat":%d,"challenge":"%s","origin":"%s","v":2,"kind":"keystone.signin"}' % (IAT, CHALLENGE, ORIGIN),
          note="The verifier reads the fields; it does not compare the text.")

    # The time window: now - 300 <= iat <= now + 60.
    case2("fresh_one_second_old", True, content2(), now=IAT + 1)
    case2("fresh_at_max_age", True, content2(), now=IAT + MAX_AGE, note="Exactly 300 seconds old: still taken.")
    case2("stale_301_seconds", False, content2(), now=IAT + MAX_AGE + 1, note="One second too old.")
    case2("stale_one_day", False, content2(), now=IAT + 86400)
    case2("stale_p256_person", False, content2(), now=IAT + MAX_AGE + 1, key=p256_person)
    case2("future_at_max_skew", True, content2(), now=IAT - MAX_SKEW,
          note="Dated exactly 60 seconds ahead of the verifier's clock: still taken.")
    case2("future_61_seconds", False, content2(), now=IAT - MAX_SKEW - 1, note="One second too far ahead.")
    case2("future_one_day", False, content2(), now=IAT - 86400)
    case2("iat_zero_now_zero", True, content2(iat=0), now=0)
    case2("iat_zero_now_300", True, content2(iat=0), now=MAX_AGE)
    case2("iat_zero_now_301", False, content2(iat=0), now=MAX_AGE + 1)
    case2("iat_60_now_zero", True, content2(iat=MAX_SKEW), now=0)
    case2("iat_61_now_zero", False, content2(iat=MAX_SKEW + 1), now=0)
    case2("iat_zero_today", False, content2(iat=0))
    case2("iat_u64_max", False, with_iat(str(2**64 - 1)), note="The largest u64. Refused as too far ahead, with no overflow.")

    # iat must be there, and a whole number that fits a u64.
    case2("iat_missing", False, content2(iat=None))
    case2("iat_null", False, with_iat("null"))
    case2("iat_as_string", False, with_iat('"%d"' % IAT))
    case2("iat_negative", False, with_iat("-1"))
    case2("iat_fraction", False, with_iat("%d.0" % IAT))
    case2("iat_exponent", False, with_iat("1.8e9"))
    case2("iat_past_u64", False, with_iat(str(2**64)))
    case2("iat_twice", False, content2()[:-1] + ',"iat":%d}' % IAT)
    case2("iat_in_milliseconds", False, content2(iat=IAT * 1000),
          note="A signer that used milliseconds is dated far ahead.")

    # Everything version 1 checked still holds.
    case2("signed_on_another_site", False, content2(origin="https://other.example.com"),
          note="The phishing case: a real challenge, signed on the wrong site.")
    case2("other_challenge", False, content2(challenge="d5" * 32))
    case2("expected_origin_differs_only_by_slash", False, content2(), origin=ORIGIN + "/")
    case2("wrong_kind", False, content2(kind="keystone.approval"))
    case2("version_3", False, content2(v=3))
    case2("v_as_string", False, content2(v="2"))
    case2("unknown_field", False, content2()[:-1] + ',"next":"/admin"}')
    case2("duplicate_origin", False,
          content2(origin="https://other.example.com")[:-1] + ',"origin":"' + ORIGIN + '"}')
    case2("missing_challenge", False, content2(challenge=None))
    case2("challenge_uppercase", False, content2(challenge=CHALLENGE.upper()), challenge=CHALLENGE.upper())
    case2("origin_http", False, content2(origin="http://desk.example.com"), origin="http://desk.example.com")
    case2("not_json", False, CHALLENGE)

    tampered = signed(person, content2(iat=IAT - 86400))
    tampered["content"] = content2()
    cases.append({"name": "iat_changed_after_signing", "valid": False, "valid_reject": False, "now": IAT,
                  "expected_origin": ORIGIN, "expected_challenge": CHALLENGE, "signed": tampered,
                  "note": "An old sign-in with its time moved forward: the signature no longer covers it."})

    # The kind in the signature (domain separation).
    case2("signed_as_approval", False, content2(), kind="approval",
          note="A good sign-in text under a signature made for another kind.")
    case2("signed_as_request", False, content2(), kind="request")
    case2("signed_as_pair", False, content2(), kind="pair")
    case2("old_form_signature", False, content2(), kind=None,
          note="Version 2 never existed in the old form, signed over the Blake3 hex alone: refused "
               "under either setting.")
    case2("old_form_signature_p256", False, content2(), key=p256_person, kind=None)

    # Version 1 has no time. It is taken only where the old form is, whatever its signature.
    case2("v1_domain_form", True, content(), valid_reject=False,
          note="Version 1 content, signed as a sign-in. Taken with the old form accepted, at any time.")
    case2("v1_domain_form_p256", True, content(), key=p256_person, valid_reject=False)
    case2("v1_domain_form_years_later", True, content(), now=IAT + 10 * 365 * 86400, valid_reject=False,
          note="Nothing in version 1 says when it was signed. This is why it goes.")
    case2("v1_old_form", True, content(), kind=None, valid_reject=False)
    case2("v1_with_iat", False, content(iat=IAT), note="Version 1 has no iat.")
    case2("v1_signed_as_approval", False, content(), kind="approval")

    print(json.dumps({
        "description": ("Sign-in bound to a site and to a time (core/src/sign_in.rs), version 2. The browser "
                        "signs 'keystone/v1/signin' + 0x00 + the Blake3 hex of "
                        "{kind:'keystone.signin',v:2,origin,challenge,iat}, where iat is the time of "
                        "signing in Unix seconds. The service, whose clock reads `now`, accepts only its "
                        "own origin, the challenge it issued, and now - max_age_secs <= iat <= now + "
                        "max_skew_secs. Every implementation must agree on `valid` (old form accepted, "
                        "which also takes version 1) and on `valid_reject` (old form refused) for every "
                        "case."),
        "max_age_secs": MAX_AGE,
        "max_skew_secs": MAX_SKEW,
        "iat": IAT,
        "cases": cases,
    }, indent=2))
    sys.exit(0)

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
