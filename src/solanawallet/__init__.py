"""Offline Solana wallet recovery primitives.

The package contains deterministic helpers for normalising seed phrases,
extracting key material from Solana CLI keypair files, decrypting
Phantom-style keystores and deriving recovery candidates from small
generation spaces.
"""

from .runner import (
    KeypairRecord,
    KeystoreError,
    RecoveryError,
    RecoveryReport,
    decrypt_keystore,
    derive_keypair,
    load_keypair_file,
    normalize_mnemonic,
    recover_from_candidates,
    run_cli,
)

__all__ = [
    "KeypairRecord",
    "KeystoreError",
    "RecoveryError",
    "RecoveryReport",
    "decrypt_keystore",
    "derive_keypair",
    "load_keypair_file",
    "normalize_mnemonic",
    "recover_from_candidates",
    "run_cli",
]

__version__ = "1.0.0"
