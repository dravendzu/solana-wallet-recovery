"""Offline Solana wallet recovery toolkit.

All operations are deterministic and local. The module supports:

* normalising and validating mnemonic phrases against a caller supplied wordlist
* deriving a deterministic Solana keypair record from a mnemonic
* loading Solana CLI keypair JSON files
