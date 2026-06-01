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
