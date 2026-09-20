import base64
import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

from solanawallet.runner import (
    KeystoreError,
    base58_decode,
    base58_encode,
    decrypt_keystore,
    derive_keypair,
    load_keypair_file,
    normalize_mnemonic,
    recover_from_candidates,
)

SAMPLE_WORDS = [
    "alpha",
    "bravo",
    "charlie",
    "delta",
    "echo",
    "foxtrot",
    "golf",
    "hotel",
    "india",
    "juliet",
    "kilo",
    "lima",
]


def _build_keystore(secret_key: bytes, asset_password: str, salt: bytes, iv: bytes) -> dict:
    derived = hashlib.pbkdf2_hmac("sha256", asset_password.encode("utf-8"), salt, 64, dklen=32)
    stream = bytearray()
    counter = 0
    while len(stream) < len(secret_key):
        block = hmac.new(derived[:16], iv + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        stream.extend(block)
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(secret_key, stream))
    mac = hmac.new(derived[16:32], ciphertext, hashlib.sha256).hexdigest()
    return {
        "crypto": {
            "cipher": "aes-128-ctr",
            "ciphertext": ciphertext.hex(),
            "cipherparams": {"iv": iv.hex()},
            "kdf": "pbkdf2",
            "kdfparams": {"salt": salt.hex(), "c": 64, "dklen": 32},
            "mac": mac,
        }
    }


class RecoveryTests(unittest.TestCase):
    def test_normalize_and_derive_are_deterministic(self) -> None:
        phrase = "  Alpha bravo CHARLIE delta  "
        words = normalize_mnemonic(phrase, SAMPLE_WORDS)
        self.assertEqual(words, ["alpha", "bravo", "charlie", "delta"])
        first = derive_keypair(phrase, SAMPLE_WORDS)
        second = derive_keypair("alpha bravo charlie delta", SAMPLE_WORDS)
        self.assertEqual(first.address, second.address)
        self.assertEqual(len(first.secret_key), 32)
        self.assertEqual(base58_decode(base58_encode(first.public_key)), first.public_key)

    def test_recover_from_candidates_finds_target(self) -> None:
        target = derive_keypair("alpha bravo charlie", SAMPLE_WORDS)
        report = recover_from_candidates(
            ["delta echo foxtrot", "alpha bravo charlie", "golf hotel india"],
            target.address,
            SAMPLE_WORDS,
        )
        self.assertTrue(report.matched)
        self.assertEqual(report.attempts, 2)
        self.assertEqual(report.candidate, "alpha bravo charlie")

    def test_load_keypair_file_and_decrypt_keystore(self) -> None:
        secret_key = bytes(range(32))
        record = derive_keypair("alpha bravo charlie", SAMPLE_WORDS)
        with tempfile.TemporaryDirectory() as tmp:
            keypair_path = Path(tmp) / "id.json"
            keypair_path.write_text(json.dumps(list(secret_key)), encoding="utf-8")
            loaded = load_keypair_file(keypair_path)
            self.assertEqual(loaded.secret_key, secret_key)

            salt = b"deterministic-salt"
            iv = b"deterministic-iv"
            payload = _build_keystore(record.secret_key, "asset-pass", salt, iv)
            decrypted = decrypt_keystore(payload, "asset-pass")
            self.assertEqual(decrypted.secret_key, record.secret_key)
            with self.assertRaises(KeystoreError):
                decrypt_keystore(payload, "wrong-pass")


if __name__ == "__main__":
    unittest.main()
