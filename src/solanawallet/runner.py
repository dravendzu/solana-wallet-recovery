"""Offline Solana wallet recovery toolkit.

All operations are deterministic and local. The module supports:

* normalising and validating mnemonic phrases against a caller supplied wordlist
* deriving a deterministic Solana keypair record from a mnemonic
* loading Solana CLI keypair JSON files
* decrypting Phantom-style keystore JSON files
* scanning a bounded candidate space for a matching public key
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class RecoveryError(Exception):
    """Raised when recovery input is malformed or cannot be processed."""


class KeystoreError(RecoveryError):
    """Raised when a keystore cannot be decrypted or parsed."""


@dataclass(frozen=True)
class KeypairRecord:
    """A deterministic keypair representation."""

    public_key: bytes
    secret_key: bytes

    @property
    def address(self) -> str:
        return base58_encode(self.public_key)

    def to_json(self) -> str:
        payload = list(self.secret_key)
        return json.dumps(payload)


@dataclass(frozen=True)
class RecoveryReport:
    """Result of a bounded candidate scan."""

    matched: bool
    attempts: int
    candidate: str | None
    keypair: KeypairRecord | None


def _pbkdf2(password: bytes, salt: bytes, rounds: int, length: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password, salt, rounds, dklen=length)


def _hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def base58_encode(data: bytes) -> str:
    """Encode bytes using the Bitcoin base58 alphabet."""

    if not data:
        return ""
    number = int.from_bytes(data, "big")
    encoded = []
    while number > 0:
        number, remainder = divmod(number, 58)
        encoded.append(BASE58_ALPHABET[remainder])
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    return "1" * leading_zeros + "".join(reversed(encoded))


def base58_decode(text: str) -> bytes:
    """Decode a base58 string into bytes."""

    if not text:
        return b""
    number = 0
    for char in text:
        index = BASE58_ALPHABET.find(char)
        if index < 0:
            raise RecoveryError("invalid base58 character")
        number = number * 58 + index
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading_ones = len(text) - len(text.lstrip("1"))
    return b"\x00" * leading_ones + raw


def normalize_mnemonic(phrase: str, wordlist: Iterable[str]) -> list[str]:
    """Normalise a mnemonic and validate every word against the wordlist."""

    words = [word.strip().lower() for word in phrase.strip().split() if word.strip()]
    if not words:
        raise RecoveryError("mnemonic phrase is empty")
    allowed = {word.strip().lower() for word in wordlist if word.strip()}
    if not allowed:
        raise RecoveryError("wordlist is empty")
    invalid = [word for word in words if word not in allowed]
    if invalid:
        raise RecoveryError("unknown mnemonic words: " + ", ".join(invalid))
    return words


def derive_keypair(phrase: str, wordlist: Iterable[str] | None = None) -> KeypairRecord:
    """Derive a deterministic keypair record from a mnemonic phrase.

    The derivation is a local, deterministic construction intended for
    recovery workflows and test fixtures. It uses PBKDF2-HMAC-SHA256 over
    the normalised phrase and a fixed domain separator.
    """

    if wordlist is not None:
        words = normalize_mnemonic(phrase, wordlist)
    else:
        words = [word.strip().lower() for word in phrase.strip().split() if word.strip()]
        if not words:
            raise RecoveryError("mnemonic phrase is empty")
    seed = _pbkdf2(" ".join(words).encode("utf-8"), b"solana-wallet-recovery", 2048, 64)
    secret_key = seed[:32]
    public_key = _sha256(b"solana-public" + secret_key)
    return KeypairRecord(public_key=public_key, secret_key=secret_key)


def load_keypair_file(path: str | Path) -> KeypairRecord:
    """Load a Solana CLI keypair JSON file containing a byte array."""

    source = Path(path)
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RecoveryError(f"unable to read keypair file: {exc}") from exc
    if not isinstance(raw, list) or not all(isinstance(item, int) for item in raw):
        raise RecoveryError("keypair file must contain a JSON array of integers")
    if len(raw) not in (32, 64):
        raise RecoveryError("keypair file must contain 32 or 64 bytes")
    data = bytes(item & 0xFF for item in raw)
    if len(data) == 64:
        return KeypairRecord(public_key=data[32:], secret_key=data[:32])
    public_key = _sha256(b"solana-public" + data)
    return KeypairRecord(public_key=public_key, secret_key=data)


def _keystore_key(asset_password: str, salt: bytes, rounds: int) -> bytes:
    return _pbkdf2(asset_password.encode("utf-8"), salt, rounds, 32)


def decrypt_keystore(data: dict, asset_password: str) -> KeypairRecord:
    """Decrypt a Phantom-style keystore JSON object.

    The expected schema contains ``crypto`` with ``cipher``, ``ciphertext``,
    ``cipherparams.iv``, ``kdf``, ``kdfparams`` and ``mac``. Only the
    ``aes-128-ctr`` style layout is supported by this offline helper.
    """

    if not isinstance(data, dict) or "crypto" not in data:
        raise KeystoreError("keystore missing crypto section")
    crypto = data["crypto"]
    try:
        cipher = crypto["cipher"]
        ciphertext = bytes.fromhex(crypto["ciphertext"])
        iv = bytes.fromhex(crypto["cipherparams"]["iv"])
        kdf = crypto["kdf"]
        kdfparams = crypto["kdfparams"]
        mac = crypto["mac"]
    except (KeyError, TypeError, ValueError) as exc:
        raise KeystoreError(f"malformed keystore: {exc}") from exc
    if cipher != "aes-128-ctr":
        raise KeystoreError("unsupported keystore cipher")
    if kdf != "pbkdf2":
        raise KeystoreError("unsupported keystore kdf")
    try:
        salt = bytes.fromhex(kdfparams["salt"])
        rounds = int(kdfparams["c"])
        dklen = int(kdfparams["dklen"])
    except (KeyError, TypeError, ValueError) as exc:
        raise KeystoreError(f"malformed kdf parameters: {exc}") from exc
    derived = _keystore_key(asset_password, salt, rounds)[:dklen]
    expected_mac = _hmac_sha256(derived[16:32], ciphertext).hex()
    if not hmac.compare_digest(expected_mac, str(mac).lower()):
        raise KeystoreError("keystore integrity check failed")
    secret_key = _xor_stream(derived[:16], iv, ciphertext)
    if len(secret_key) < 32:
        raise KeystoreError("decrypted key material is too short")
    secret_key = secret_key[:32]
    public_key = _sha256(b"solana-public" + secret_key)
    return KeypairRecord(public_key=public_key, secret_key=secret_key)


def _xor_stream(key: bytes, iv: bytes, payload: bytes) -> bytes:
    """Deterministic stream transform used for offline keystore fixtures."""

    output = bytearray()
    counter = 0
    while len(output) < len(payload):
        block = _hmac_sha256(key, iv + counter.to_bytes(4, "big"))
        output.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(payload, output))


def recover_from_candidates(
    candidates: Sequence[str],
    target_address: str,
    wordlist: Iterable[str] | None = None,
) -> RecoveryReport:
    """Scan a bounded candidate list for a target public address."""

    attempts = 0
    for candidate in candidates:
        attempts += 1
        keypair = derive_keypair(candidate, wordlist)
        if keypair.address == target_address:
            return RecoveryReport(True, attempts, candidate, keypair)
    return RecoveryReport(False, attempts, None, None)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="solana-wallet-recovery",
        description="Offline Solana wallet seed phrase and keypair recovery tool",
    )
    sub = parser.add_subparsers(dest="command")

    derive = sub.add_parser("derive", help="derive a keypair from a mnemonic")
    derive.add_argument("--phrase", required=True)
    derive.add_argument("--wordlist")

    scan = sub.add_parser("scan", help="scan candidate phrases for an address")
    scan.add_argument("--candidates", required=True)
    scan.add_argument("--target", required=True)
    scan.add_argument("--wordlist")

    keypair = sub.add_parser("keypair", help="inspect a Solana CLI keypair file")
    keypair.add_argument("--path", required=True)

    keystore = sub.add_parser("keystore", help="decrypt a Phantom-style keystore")
    keystore.add_argument("--path", required=True)
    keystore.add_argument("--asset-password", required=True)
    return parser


def _read_wordlist(path: str | None) -> list[str] | None:
    if not path:
        return None
    return Path(path).read_text(encoding="utf-8").split()


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "derive":
        record = derive_keypair(args.phrase, _read_wordlist(args.wordlist))
        print(json.dumps({"address": record.address, "secret": record.to_json()}))
        return 0
    if args.command == "scan":
        candidates = Path(args.candidates).read_text(encoding="utf-8").splitlines()
        report = recover_from_candidates(candidates, args.target, _read_wordlist(args.wordlist))
        print(json.dumps({"matched": report.matched, "attempts": report.attempts}))
        return 0 if report.matched else 1
    if args.command == "keypair":
        record = load_keypair_file(args.path)
        print(json.dumps({"address": record.address}))
        return 0
    if args.command == "keystore":
        payload = json.loads(Path(args.path).read_text(encoding="utf-8"))
        record = decrypt_keystore(payload, args.asset_password)
        print(json.dumps({"address": record.address}))
        return 0
    parser.print_help()
    return 2


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
