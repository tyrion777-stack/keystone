"""Builds test-vectors/key_blob_v3.json, independently of the JavaScript that reads it.

Usage: python3 -I gen_key_blob_v3.py > ../key_blob_v3.json
Needs `argon2-cffi` and `cryptography` 43 or newer (pip install argon2-cffi 'cryptography>=43').
Every "random" value is fixed, so a new run gives the same file.

The seeds and passwords are dummies made for this file. They protect nothing.

The format the file pins down (extension/src/crypto.ts, app/src/lib/key-blob.ts):

    blob    0x03 || salt (16) || nonce (12) || ct (48)                      77 bytes
    key     Argon2id(password = utf8(password), salt, m = 65536 KiB, t = 3, p = 1, 32 bytes);
            the password is not normalised
    ct      AES-256-GCM(key, nonce, plaintext = the 32-byte seed,
                        aad = the first 29 bytes of the blob), tag at the end
    file    {"keystone":"key-backup","v":3,"pubkey":<64 hex>,"blob":<base64 of the blob>}
            pubkey is the Ed25519 public key of the seed, checked after the blob is opened

Every blob under "invalid" must be refused with the password given beside it.
"""

import base64
import json

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

M_KIB, T, P, DK_LEN = 65536, 3, 1, 32
VERSION = 0x03


def kdf(password: str, salt: bytes, m_kib: int = M_KIB) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=T,
        memory_cost=m_kib,
        parallelism=P,
        hash_len=DK_LEN,
        type=Type.ID,
    )


def pubkey_hex(seed: bytes) -> str:
    public = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def seal(seed: bytes, password: str, salt: bytes, nonce: bytes, *, aad="header", m_kib=M_KIB) -> bytes:
    header = bytes([VERSION]) + salt + nonce
    associated = {"header": header, "none": None, "no-version": salt + nonce}[aad]
    return header + AESGCM(kdf(password, salt, m_kib)).encrypt(nonce, seed, associated)


def flip(blob: bytes, index: int) -> bytes:
    out = bytearray(blob)
    out[index] ^= 0x01
    return bytes(out)


def valid(name: str, seed: bytes, password: str, salt: bytes, nonce: bytes) -> dict:
    blob = seal(seed, password, salt, nonce)
    assert len(blob) == 77
    pubkey = pubkey_hex(seed)
    return {
        "name": name,
        "password": password,
        "seed": seed.hex(),
        "pubkey": pubkey,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "derived_key": kdf(password, salt).hex(),
        "blob": b64(blob),
        "file": json.dumps(
            {"keystone": "key-backup", "v": 3, "pubkey": pubkey, "blob": b64(blob)},
            separators=(",", ":"),
        ),
    }


def main() -> None:
    seed = bytes(range(32))
    password = "dummy-vector-password"
    salt = bytes(range(0xA0, 0xB0))
    nonce = bytes(range(0xC0, 0xCC))
    good = seal(seed, password, salt, nonce)

    def invalid(name: str, blob: bytes, why: str, pw: str = password) -> dict:
        return {"name": name, "password": pw, "blob": b64(blob), "why": why}

    out = {
        "description": "The v3 encrypted key blob and the backup file that carries it. "
        "Made by test-vectors/tools/gen_key_blob_v3.py. The seeds and passwords are dummies.",
        "argon2id": {"m_kib": M_KIB, "t": T, "p": P, "dk_len": DK_LEN},
        "valid": [
            valid("ascii password", seed, password, salt, nonce),
            # Not normalised: "e" + U+0301 stays two code points. The key emoji is one.
            valid(
                "password outside ASCII",
                bytes([0xFF - i for i in range(32)]),
                "clé-\U0001F511-dummy-üñ",
                bytes(range(0x10, 0x20)),
                bytes(range(0x30, 0x3C)),
            ),
        ],
        "invalid": [
            invalid("wrong password", good, "the password is another one", "dummy-vector-passwore"),
            invalid("version byte 0x02", bytes([0x02]) + good[1:], "the version is in the additional data"),
            invalid("version byte 0x04", bytes([0x04]) + good[1:], "unknown version"),
            invalid("salt bit flipped", flip(good, 1), "the salt derives the key and is in the additional data"),
            invalid("nonce bit flipped", flip(good, 17), "the nonce is in the additional data"),
            invalid("ciphertext bit flipped", flip(good, 29), "the ciphertext is authenticated"),
            invalid("tag bit flipped", flip(good, 76), "the tag is checked"),
            invalid(
                "no additional data",
                seal(seed, password, salt, nonce, aad="none"),
                "sealed as the older v2 was, with no additional data, under the v3 marker",
            ),
            invalid(
                "additional data without the version byte",
                seal(seed, password, salt, nonce, aad="no-version"),
                "the additional data is all 29 header bytes, version first",
            ),
            invalid(
                "Argon2id at 32 MiB",
                seal(seed, password, salt, nonce, m_kib=32768),
                "the key derivation is 64 MiB; a lighter one is another format",
            ),
            invalid("one byte short", good[:-1], "a v3 blob is exactly 77 bytes"),
            invalid("one byte long", good + b"\x00", "a v3 blob is exactly 77 bytes"),
        ],
    }
    print(json.dumps(out, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
