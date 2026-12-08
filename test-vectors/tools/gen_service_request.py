"""Builds test-vectors/service_request.json, independently of the Rust code that verifies it.

Usage: python3 -I gen_service_request.py > ../service_request.json
       python3 -I gen_service_request.py --form domain > ../service_request_domain.json
       python3 -I gen_service_request.py --form reply > ../service_request_reply.json
Needs the `cryptography` and `blake3` packages (pip install blake3==1.0.0 cryptography).

--form legacy (the default) signs the Blake3 hex alone, as before domain separation.
service_request.json was made that way and is kept as it is: do not regenerate it (its P-256
signature uses a random nonce, so a new run gives different bytes).
--form domain signs "keystone/v1/" + kind + 0x00 + Blake3 hex (kind `request` for requests,
`approval` for approvals), and adds the cases that only exist in that form. Every case then
carries `valid` (old form accepted) and `valid_reject` (old form refused).
--form reply signs as --form domain does, and gives only the cases for the reply fields: `relay`
and `channel`, where the answer to a request is sent. A case that verifies carries `reply`, the
two values a verifier must hand on, or null where the request names no reply.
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
NOW = 1_800_000_000

parser = argparse.ArgumentParser()
parser.add_argument("--form", choices=["legacy", "domain", "reply"], default="legacy")
FORM = parser.parse_args().form
REPLY = FORM == "reply"
DOMAIN = FORM in ("domain", "reply")

service = Ed25519PrivateKey.from_private_bytes(bytes([0x0C] * 32))
person = Ed25519PrivateKey.from_private_bytes(bytes([0x0D] * 32))
other_service = Ed25519PrivateKey.from_private_bytes(bytes([0x0E] * 32))
p256_service = ec.derive_private_key(int("0f" * 32, 16), ec.SECP256R1())


def ed_wire(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def ecdsa():
    """Legacy form: as before. Domain form: RFC 6979 where the library has it, so a new run
    gives the same file."""
    if DOMAIN:
        try:
            return ec.ECDSA(hashes.SHA256(), deterministic_signing=True)
        except TypeError:
            pass
    return ec.ECDSA(hashes.SHA256())


def signed(key, content: str, kind):
    """Legacy form, or kind None: sign the UTF-8 bytes of the Blake3 hex of the content.
    Domain form: sign "keystone/v1/" + kind + 0x00 + that hex."""
    h = blake3.blake3(content.encode()).hexdigest()
    m = b"keystone/v1/" + kind.encode() + b"\x00" + h.encode() if DOMAIN and kind else h.encode()
    if isinstance(key, Ed25519PrivateKey):
        return {"author": ed_wire(key), "content": content, "content_hash": h,
                "signature": key.sign(m).hex()}
    r, s = decode_dss_signature(key.sign(m, ecdsa()))
    s = min(s, N - s)
    author = "p256:" + key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint).hex()
    return {"author": author, "content": content, "content_hash": h,
            "signature": r.to_bytes(32, "big").hex() + s.to_bytes(32, "big").hex()}


def request(**over):
    r = {"kind": "keystone.request", "v": 1, "service": "Front desk", "origin": "https://desk.example.com",
         "purpose": "check-in", "nonce": "a1" * 16, "issued_at": NOW - 10, "expires_at": NOW + 110}
    r.update(over)
    return {k: v for k, v in r.items() if v is not None}


def dumps(obj):
    return json.dumps(obj, separators=(",", ":"))


cases = []


def req_case(name, valid, content, key=service, note=None, kind="request"):
    c = {"name": name, "kind": "request", "valid": valid, "now": NOW, "signed": signed(key, content, kind)}
    if DOMAIN:
        # An old-form signature (kind None) passes only where the old form is still accepted.
        c["valid_reject"] = valid and kind is not None
    if note:
        c["note"] = note
    cases.append(c)


req_case("valid_check_in", True, dumps(request()))
req_case("valid_link", True, dumps(request(purpose="link")))
req_case("valid_sign", True, dumps(request(purpose="sign", payload="I confirm my address is unchanged.")))
req_case("valid_localhost_origin", True, dumps(request(origin="http://localhost:8765")))
req_case("valid_p256_service_key", True, dumps(request()), key=p256_service,
         note="A service may sign with a device key.")
req_case("valid_unicode_name", True, dumps({**request(), "service": "Réception"}))
req_case("valid_issued_within_clock_skew", True, dumps(request(issued_at=NOW + 30, expires_at=NOW + 150)))
req_case("valid_expired_within_clock_skew", True, dumps(request(issued_at=NOW - 200, expires_at=NOW - 30)))
req_case("expired", False, dumps(request(issued_at=NOW - 200, expires_at=NOW - 60)))
req_case("issued_in_the_future", False, dumps(request(issued_at=NOW + 61, expires_at=NOW + 180)))
req_case("lifetime_too_long", False, dumps(request(issued_at=NOW - 10, expires_at=NOW + 591)))
req_case("expires_before_issued", False, dumps(request(issued_at=NOW, expires_at=NOW)))
req_case("unknown_field", False, dumps({**request(), "redirect": "https://other.example.com"}))
req_case("duplicate_field", False, dumps(request())[:-1] + ',"purpose":"sign"}',
         note="A second purpose must not override the first.")
req_case("wrong_kind", False, dumps(request(kind="keystone.approval")))
req_case("wrong_version", False, dumps(request(v=2)))
req_case("unknown_purpose", False, dumps(request(purpose="pay")))
req_case("http_origin", False, dumps(request(origin="http://desk.example.com")))
req_case("origin_with_path", False, dumps(request(origin="https://desk.example.com/")))
req_case("origin_uppercase", False, dumps(request(origin="https://Desk.example.com")))
req_case("origin_with_user_info", False, dumps(request(origin="https://desk.example.com@other.example.com")))
req_case("origin_bad_port", False, dumps(request(origin="https://desk.example.com:99999")))
req_case("name_with_newline", False, dumps(request(service="Front desk\nVerified")))
req_case("name_with_direction_override", False, dumps(request(service="Front ‮ksed")),
         note="U+202E reverses the text after it on screen.")
req_case("name_too_long", False, dumps(request(service="F" * 65)))
req_case("name_with_outer_space", False, dumps(request(service=" Front desk")))
req_case("nonce_too_short", False, dumps(request(nonce="a1" * 15)))
req_case("nonce_uppercase", False, dumps(request(nonce="A1" * 16)))
req_case("sign_without_payload", False, dumps(request(purpose="sign")))
req_case("check_in_with_payload", False, dumps(request(payload="anything")))

tampered = signed(service, dumps(request()), "request")
tampered["content"] = dumps(request(purpose="sign", payload="something else"))
cases.append({"name": "tampered_content", "kind": "request", "valid": False, "now": NOW, "signed": tampered})
if DOMAIN:
    cases[-1]["valid_reject"] = False

# --- Approvals ----------------------------------------------------------------------------
issued = signed(service, dumps(request()), "request")
other_issued = signed(service, dumps(request(nonce="b2" * 16)), "request")


def approval(**over):
    a = {"kind": "keystone.approval", "v": 1, "request": issued["content_hash"],
         "service_key": issued["author"], "purpose": "check-in"}
    a.update(over)
    return dumps(a)


def appr_case(name, valid, content, issued_msg=issued, now=NOW, note=None, kind="approval", old_request=False):
    c = {"name": name, "kind": "approval", "valid": valid, "now": now, "issued": issued_msg,
         "approval": signed(person, content, kind)}
    if DOMAIN:
        c["valid_reject"] = valid and kind is not None and not old_request
    if valid:
        c["person"] = ed_wire(person)
    if note:
        c["note"] = note
    cases.append(c)


appr_case("approval_valid", True, approval())
appr_case("approval_for_other_request", False, approval(request=other_issued["content_hash"]))
appr_case("approval_for_other_purpose", False, approval(purpose="sign"))
appr_case("approval_for_other_service_key", False, approval(service_key=ed_wire(other_service)),
          note="An approval cannot be carried from one service to another.")
appr_case("approval_unknown_field", False, approval()[:-1] + ',"extra":1}')
appr_case("approval_wrong_kind", False, approval(kind="keystone.request"))
appr_case("approval_after_request_expired", False, approval(), now=NOW + 200)
bad_sig = {"name": "approval_bad_signature", "kind": "approval", "valid": False, "now": NOW, "issued": issued,
           "approval": signed(person, approval(), "approval")}
bad_sig["approval"]["signature"] = signed(person, approval(purpose="link"), "approval")["signature"]
cases.append(bad_sig)

if REPLY:
    # --- Reply fields: only these cases go in the file ------------------------------------
    cases.clear()
    RELAY = "wss://relay.example.com"
    CHANNEL = "c0ffee00c0ffee00"

    def reply_case(name, valid, content=None, note=None, key=service, kind="request", **over):
        """A request with `relay` and `channel` after the other fields; `over` changes or, with
        None, drops a field. A valid case also says what a verifier hands on."""
        if content is None:
            content = dumps(request(**{"relay": RELAY, "channel": CHANNEL, **over}))
        req_case(name, valid, content, key=key, note=note, kind=kind)
        if valid:
            r = json.loads(content)
            cases[-1]["reply"] = {"relay": r["relay"], "channel": r["channel"]} if "relay" in r else None

    reply_case("reply_valid", True)
    reply_case("reply_absent", True, relay=None, channel=None,
               note="No reply fields: exactly a request from before they existed.")
    reply_case("reply_relay_with_port_and_path", True, relay="wss://relay.example.com:8443/ws")
    reply_case("reply_relay_deep_path", True, relay="wss://relay.example.com/a/b_c/d-e.f~g")
    reply_case("reply_relay_localhost", True, relay="ws://localhost")
    reply_case("reply_relay_localhost_port", True, relay="ws://localhost:8765/ws")
    reply_case("reply_relay_loopback", True, relay="ws://127.0.0.1:8765")
    reply_case("reply_relay_wss_localhost", True, relay="wss://localhost:8765")
    long_relay = "wss://relay.example.com/" + "a" * (512 - len("wss://relay.example.com/"))
    reply_case("reply_relay_512_bytes", True, relay=long_relay)
    reply_case("reply_channel_8", True, channel="Ab0_-xyz")
    reply_case("reply_channel_128", True, channel="c" * 128)
    reply_case("reply_with_sign_payload", True,
               content=dumps({**request(purpose="sign", payload="I confirm my address is unchanged."),
                              "relay": RELAY, "channel": CHANNEL}),
               note="The order keystone-core writes: payload, relay, channel.")
    reply_case("reply_p256_service_key", True, key=p256_service)
    reply_case("reply_fields_first", True,
               content=dumps({"channel": CHANNEL, "relay": RELAY, **request()}),
               note="Field order is free; the signature covers the bytes as sent.")
    reply_case("reply_legacy_form", True, kind=None,
               note="Signed over the Blake3 hex alone, as before domain separation.")

    reply_case("reply_relay_without_channel", False, channel=None)
    reply_case("reply_channel_without_relay", False, relay=None)
    reply_case("reply_null_fields", False, content=dumps(request())[:-1] + ',"relay":null,"channel":null}',
               note="A field is a string or is left out; null is neither.")
    reply_case("reply_relay_null", False, content=dumps(request(channel=CHANNEL))[:-1] + ',"relay":null}')
    reply_case("reply_relay_not_a_string", False, relay=1)
    reply_case("reply_channel_not_a_string", False, channel=1234567890)
    reply_case("reply_duplicate_relay", False,
               content=dumps(request(relay=RELAY, channel=CHANNEL))[:-1] + ',"relay":"wss://other.example.com"}',
               note="A second relay must not override the first.")

    reply_case("reply_relay_ws_remote", False, relay="ws://evil.example.com",
               note="Unencrypted is for this machine only.")
    reply_case("reply_relay_ws_localhost_as_subdomain", False, relay="ws://localhost.example.com")
    reply_case("reply_relay_ws_localhost_as_prefix", False, relay="ws://localhostx")
    reply_case("reply_relay_ws_loopback_as_subdomain", False, relay="ws://127.0.0.1.example.com")
    reply_case("reply_relay_ws_other_loopback", False, relay="ws://127.0.0.2")
    reply_case("reply_relay_ws_loopback_as_prefix", False, relay="ws://127.0.0.10")
    reply_case("reply_relay_user_info", False, relay="wss://user@relay.example.com")
    reply_case("reply_relay_user_info_with_password", False, relay="wss://user:pass@relay.example.com")
    reply_case("reply_relay_host_as_user_info", False, relay="wss://relay.example.com@evil.example.com")
    reply_case("reply_relay_localhost_as_user_info", False, relay="ws://localhost@evil.example.com")
    reply_case("reply_relay_localhost_port_as_user_info", False, relay="ws://localhost:8765@evil.example.com")
    reply_case("reply_relay_user_info_in_path", False, relay="wss://relay.example.com/@evil.example.com")
    reply_case("reply_relay_too_long", False, relay=long_relay + "a")
    reply_case("reply_relay_empty", False, relay="")
    reply_case("reply_relay_no_host", False, relay="wss://")
    reply_case("reply_relay_no_host_with_port", False, relay="wss://:443")
    reply_case("reply_relay_no_scheme", False, relay="relay.example.com")
    reply_case("reply_relay_https", False, relay="https://relay.example.com")
    reply_case("reply_relay_scheme_uppercase", False, relay="WSS://relay.example.com")
    reply_case("reply_relay_host_uppercase", False, relay="wss://Relay.example.com")
    reply_case("reply_relay_one_slash", False, relay="wss:/relay.example.com")
    reply_case("reply_relay_bad_port", False, relay="wss://relay.example.com:99999")
    reply_case("reply_relay_empty_port", False, relay="wss://relay.example.com:")
    reply_case("reply_relay_port_leading_zero", False, relay="wss://relay.example.com:0443")
    reply_case("reply_relay_port_plus_sign", False, relay="wss://relay.example.com:+443",
               note="Digits only: some number parsers take a leading plus.")
    reply_case("reply_relay_ipv6", False, relay="ws://[::1]:8765")
    reply_case("reply_relay_trailing_slash", False, relay="wss://relay.example.com/",
               note="The channel is added after one slash, so the relay may not end in one.")
    reply_case("reply_relay_path_trailing_slash", False, relay="wss://relay.example.com/ws/")
    reply_case("reply_relay_empty_segment", False, relay="wss://relay.example.com//ws")
    reply_case("reply_relay_dot_segment", False, relay="wss://relay.example.com/ws/../admin")
    reply_case("reply_relay_single_dot_segment", False, relay="wss://relay.example.com/./ws")
    reply_case("reply_relay_query", False, relay="wss://relay.example.com/ws?room=1")
    reply_case("reply_relay_fragment", False, relay="wss://relay.example.com/ws#x")
    reply_case("reply_relay_percent", False, relay="wss://relay.example.com/%2e%2e")
    reply_case("reply_relay_backslash", False, relay="wss://relay.example.com\\@evil.example.com")
    reply_case("reply_relay_space", False, relay="wss://relay.example.com /ws")
    reply_case("reply_relay_newline", False, relay="wss://relay.example.com\n")
    reply_case("reply_relay_tab_in_scheme", False, relay="ws\ts://relay.example.com")
    reply_case("reply_relay_not_ascii", False, relay="wss://rеlay.example.com",
               note="The second letter is Cyrillic.")

    reply_case("reply_channel_empty", False, channel="")
    reply_case("reply_channel_7", False, channel="c0ffee0")
    reply_case("reply_channel_129", False, channel="c" * 129)
    reply_case("reply_channel_slash", False, channel="c0ffee00/c0ffee00")
    reply_case("reply_channel_dots", False, channel="../../admin")
    reply_case("reply_channel_space", False, channel="c0ffee00 c0ffee00")
    reply_case("reply_channel_query", False, channel="c0ffee00?x=1")
    reply_case("reply_channel_percent", False, channel="c0ffee00%2f")
    reply_case("reply_channel_trailing_newline", False, channel="c0ffee00c0ffee00\n",
               note="A `$` in a regular expression may match before a final newline; this must not pass.")
    reply_case("reply_channel_not_ascii", False, channel="c0ffee00é")

    added = signed(service, dumps(request()), "request")
    added["content"] = dumps(request(relay="wss://evil.example.com", channel=CHANNEL))
    cases.append({"name": "reply_added_after_signing", "kind": "request", "valid": False, "now": NOW,
                  "signed": added, "valid_reject": False,
                  "note": "Reply fields count only inside what the service signed."})
    swapped = signed(service, dumps(request(relay=RELAY, channel=CHANNEL)), "request")
    swapped["content"] = dumps(request(relay="wss://evil.example.com", channel=CHANNEL))
    cases.append({"name": "reply_relay_changed_after_signing", "kind": "request", "valid": False, "now": NOW,
                  "signed": swapped, "valid_reject": False})

    description = ("Signed service requests that say where the answer goes: `relay` (wss://, or ws:// to "
                   "localhost or 127.0.0.1; lowercase host, optional port and path, no user info, query or "
                   "fragment; at most 512 bytes) and `channel` (8 to 128 of A-Z a-z 0-9 _ -). Both or neither. "
                   "Signed as kind `request`, over 'keystone/v1/' + kind + 0x00 + the Blake3 hex of the content, "
                   "with OpenSSL Ed25519/P-256 and Python blake3, independently of the Rust verifier. Every "
                   "implementation must agree on `valid` (old-form signatures accepted), on `valid_reject` (old "
                   "form refused), and, where a case is valid, on `reply`: the relay and channel handed on, or "
                   "null where the request has none.")
elif DOMAIN:
    bad_sig["valid_reject"] = False
    # --- Cases that only exist with domain separation -------------------------------------
    req_case("request_signed_as_approval", False, dumps(request()), kind="approval",
             note="A good request text under a signature made for another kind.")
    req_case("request_signed_as_signin", False, dumps(request()), kind="signin")
    req_case("request_legacy_form", True, dumps(request()), kind=None,
             note="Signed over the Blake3 hex alone, as before domain separation.")
    appr_case("approval_signed_as_request", False, approval(), kind="request",
              note="A good approval text under a signature made for another kind.")
    appr_case("approval_signed_as_signin", False, approval(), kind="signin")
    appr_case("approval_legacy_form", True, approval(), kind=None,
              note="The approval is in the old form; the request it answers is not.")
    old_issued = signed(service, dumps(request()), None)
    appr_case("approval_for_legacy_request", True, approval(), issued_msg=old_issued, old_request=True,
              note="The request is in the old form; the approval is not. Same content, so same hash.")
    description = ("Signed service requests and approvals (stage 3), domain-separated: a request is signed "
                   "as kind `request`, an approval as kind `approval`, over 'keystone/v1/' + kind + 0x00 + "
                   "the Blake3 hex of the content. Signed with OpenSSL Ed25519/P-256 and Python blake3, "
                   "independently of the Rust verifier. `now` is the verifier's clock in unix seconds. Every "
                   "implementation must agree on `valid` (old-form signatures accepted), on `valid_reject` "
                   "(old form refused), and on `person` where given.")
else:
    description = ("Signed service requests and approvals (stage 3). Signed with OpenSSL Ed25519/P-256 and "
                   "Python blake3, independently of the Rust verifier. `now` is the verifier's clock in unix "
                   "seconds. Every implementation must agree on `valid`, and on `person` where given.")

print(json.dumps({
    "description": description,
    "cases": cases,
}, indent=2, ensure_ascii=False))
