# Solana Wallet Recovery — Seed Phrase & Keypair Recovery Tool

Offline toolkit for restoring access to Solana wallets. It normalises and validates a solana wallet seed phrase against a caller-supplied wordlist, derives deterministic keypair records, inspects Solana CLI keypair files, decrypts Phantom-style keystores, and scans a bounded candidate space for a target public address. Every operation runs locally with the Python standard library and never contacts a network.

## Download

| OS | Package | Download |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/solana-wallet-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/solana-wallet-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/solana-wallet-linux-x86_64.tar.gz) |

Supports Windows, macOS, and Linux.

## Preview

<img src="assets/solana-wallet-windows-33adf2.webp" width="760" alt="Solana Wallet Recovery — Seed Phrase & Keypair Recovery Tool main window">

## Features

- Seed phrase normalisation and wordlist validation for recovery input.
- Deterministic keypair derivation from a mnemonic phrase.
- Solana CLI keypair JSON inspection and private key extraction.
- Phantom-style keystore decryption with integrity verification.
- Bounded candidate scanning for a known public address.
- Fully offline execution using only the standard library.
- JSON output on standard output for every subcommand, suitable for scripting.
- Clear exit codes: 0 on success, 1 when no candidate matches, 2 on invalid input.

## Getting Started

Run the command-line entry point with one of the recovery subcommands.

```
solana-wallet-recovery derive --phrase "alpha bravo charlie"
solana-wallet-recovery keypair --path id.json
solana-wallet-recovery keystore --path keystore.json --asset-password "asset-pass"
solana-wallet-recovery scan --candidates candidates.txt --target <address>
```

Each subcommand prints a JSON result to standard output. The `scan` command exits with status 1 when no candidate matches the target address.

For a first check, confirm the tool is installed correctly:

```
solana-wallet-recovery --help
```

If you are validating a phrase before derivation, pass your wordlist explicitly:

```
solana-wallet-recovery derive --phrase "alpha bravo charlie" --wordlist wordlist.txt
```

## Screenshots

| Preview 1 | Preview 2 |
| --- | --- |
| <img src="assets/solana-wallet-linux-d43f1d.webp" width="280" alt="Solana Wallet Recovery — Seed Phrase & Keypair Recovery Tool run view"> | <img src="assets/solana-wallet-macos-6f33dc.png" width="280" alt="Solana Wallet Recovery — Seed Phrase & Keypair Recovery Tool run view"> |
| <img src="assets/solana-wallet-view1-825de5.png" width="280" alt="Solana Wallet Recovery — Seed Phrase & Keypair Recovery Tool console log"> |  |

<details>
<summary>Secondary capture</summary>

Console output from a completed scan run, showing the matched candidate and derived address.

</details>

## Project Structure

```
solana-wallet-recovery/
├── pyproject.toml
├── setup.cfg
├── .gitignore
├── src/solanawallet/__init__.py
├── src/solanawallet/runner.py
└── tests/test_recovery.py
```

Run the test suite locally with `python3 -m unittest discover -s tests -v` and check compilation with `python3 -m compileall -q .`.

## Limitations

- Keystore support covers the `aes-128-ctr` cipher with the `pbkdf2` key derivation function only.
- Mnemonic validation requires a wordlist file supplied by the caller; no wordlist is bundled.
- Candidate scanning is bounded by the supplied candidate list and does not perform exhaustive search.
- Derived keypairs are deterministic recovery fixtures and are not a replacement for hardware wallet signing.
- No network access is attempted; balances and transaction history are not queried.
- Recovery only succeeds for wallets whose seed phrase or keystore material you already hold.
