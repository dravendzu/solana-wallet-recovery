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


