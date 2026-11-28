# GPGForce

GPGForce is a simple Go application that generates GPG key pairs with custom fingerprint prefixes. It searches in parallel on all CPU cores and checks about 150 million fingerprints per second on an 8-core laptop CPU.

## Demonstration
![gpgforce finding an 8-digit prefix on a laptop CPU, then an 11-digit prefix on 8 GPUs on Modal](./resources/gpgforce.gif)

## Features

- Generate GPG key pairs with custom fingerprint prefixes
- Ed25519 keys with a Curve25519 encryption subkey by default (the key type GnuPG 2.3+ creates by default), RSA-2048 optional
- Parallel processing using all available CPU cores (configurable)
- Real-time progress monitoring
- Secure key storage with encryption

## How it works

A v4 OpenPGP fingerprint is the SHA-1 hash of the public key packet, and that packet includes the key's creation time:

```
0x99 | length | version 4 | creation time (4 bytes) | algorithm | public key
```

Moving the creation time back by one second gives a new, independent fingerprint for the same key pair. So instead of generating a new key pair for every attempt, each worker generates one key pair and then only rewrites the four creation time bytes and hashes again. One attempt costs a single SHA-1 (one 64-byte block for Ed25519) instead of a full key generation. The OpenPGP key with its user ID and encryption subkey is built only once, for the match.

Measured on an AMD Ryzen 7 5800H (8 cores, 16 threads):

| Method | Fingerprints per second |
|---|---|
| Previous version (new RSA-2048 key per attempt) | 67 |
| `-algo rsa` | ~60 million |
| `-algo ed25519` (default) | ~150 million |

Average search time on that CPU (each extra hex digit makes the search 16 times longer):

| Prefix length | Average time |
|---|---|
| 6 | < 1 second |
| 8 | ~30 seconds |
| 9 | ~8 minutes |
| 10 | ~2 hours |
| 12 | ~22 days |

## Prerequisites

- Go
- Environment variables (or a `.env` file in the working directory):
  - `GPG_KEY_PASSWORD`: **Required**. Password used to encrypt the private key with AES256
  - `NAME`: Name for the GPG key
  - `EMAIL`: Email address for the GPG key
  - `COMMENT`: Comment for key

## Installation

```bash
git clone https://github.com/tatlilimon/gpgforce.git
cd gpgforce
./install.sh
```

This will build the binary and install it to `/usr/local/bin`, making it available as a system-wide command. You'll need sudo privileges for the installation.

## Usage

```bash
gpgforce [flags] <desired-prefix>
```

Flags must come before the prefix:

| Flag | Default | Meaning |
|---|---|---|
| `-algo` | `ed25519` | Primary key algorithm: `ed25519` or `rsa` (RSA-2048) |
| `-max-age` | `365` | How many days back the key creation date may be set |
| `-workers` | number of CPU threads | Number of parallel workers |
| `-gpu-pipe` | off | Used by the GPU driver, see below |

Example:
```bash
gpgforce AA
gpgforce -algo rsa -workers 4 C0FFEE
```

This will generate a GPG key pair where the fingerprint starts with the prefix and save the keys in the `keys` directory:
- `keys/AA_private.gpg`: Encrypted private key
- `keys/AA_public.gpg`: Public key

## GPU (optional)

For 10 to 12 hex digits there is a GPU backend on [Modal](https://modal.com) in [`gpu/`](gpu/README.md). One NVIDIA L40S checks about 45 billion fingerprints per second, 300 times this laptop CPU; an 11-digit prefix costs about $0.21 on average and takes about a minute on 8 of them. The private keys never leave your machine: only public fingerprint inputs are sent to the GPUs.

## Security Considerations

- Ed25519 primary key with a Curve25519 encryption subkey by default; `-algo rsa` uses 2048-bit RSA keys
- The key material is generated with Go's `crypto/rand` as usual. Only the creation date is chosen by the search, and the creation date is public information, so the key is exactly as strong as any other key of its type
- The primary key's creation date is set back by up to `-max-age` days (never into the future). The user ID signature and the encryption subkey are dated at the moment the key is found. A short `-max-age` makes the search regenerate key pairs more often, which slows down `-algo rsa` noticeably
- Private keys are encrypted with `GPG_KEY_PASSWORD` using AES256 cipher + SHA256 hashing
- S2K (String-to-Key) iteration count set to **65,011,712** (maximum) for passphrase derivation
- Uses [`github.com/ProtonMail/go-crypto`](https://github.com/ProtonMail/go-crypto), a maintained fork of `golang.org/x/crypto/openpgp`
- Private key files are saved with **0600** permissions (owner read/write only)

## Uninstallation

```bash
pkill gpgforce
sudo rm /usr/local/bin/gpgforce

```
## Todo
- [x] Search by creation time instead of generating a new key per attempt
- [x] GPU (SHA-1 kernel) for longer prefixes
