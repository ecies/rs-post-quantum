# ecies-post-quantum

[![License](https://img.shields.io/github/license/ecies/rs-post-quantum.svg)](https://github.com/ecies/rs-post-quantum/blob/main/LICENSE)
[![Crates](https://img.shields.io/crates/v/ecies-post-quantum)](https://crates.io/crates/ecies-post-quantum)
[![Doc](https://docs.rs/ecies-post-quantum/badge.svg)](https://docs.rs/ecies-post-quantum/latest/ecies_post_quantum/)
[![Recent Downloads](https://img.shields.io/crates/dr/ecies-post-quantum)](https://lib.rs/crates/ecies-post-quantum)
[![CI](https://img.shields.io/github/actions/workflow/status/ecies/rs-post-quantum/ci.yml)](https://github.com/ecies/rs-post-quantum/actions)
[![Codecov](https://img.shields.io/codecov/c/github/ecies/rs-post-quantum.svg)](https://codecov.io/gh/ecies/rs-post-quantum)

Post-quantum public-key encryption in Rust — the **ML-KEM (FIPS 203)** counterpart to [`eciesrs`](https://github.com/ecies/rs). Each encryption encapsulates a fresh 32-byte shared secret to the recipient's ML-KEM public key and encrypts the message with authenticated symmetric encryption (**AES-256-GCM** or **XChaCha20-Poly1305**).

- **Wire-compatible with JavaScript/TypeScript:** payloads interoperate in both directions with [`@ecies/post-quantum`](https://github.com/ecies/js-post-quantum) (0.0.3 or later for AAD).
- **`no_std` + `alloc` and WASM ready:** supports native targets, `wasm32-unknown-unknown`, `wasm32-wasip2`, and embedded `no_std` targets (with an application-selected `getrandom` backend).
- **Pure Rust by default:** this crate uses `#![forbid(unsafe_code)]`; enable the optional `aes-openssl` feature on native targets for faster bulk AES-256-GCM.

## Quick start

Add the crate (requires **Rust 1.94** or later):

```bash
cargo add ecies-post-quantum
```

`encrypt` and `decrypt` use **ML-KEM-768** with **AES-256-GCM** (16-byte nonce) by default:

```rust
use ecies_post_quantum::config::AsymmetricAlgorithm;
use ecies_post_quantum::utils::generate_keypair;
use ecies_post_quantum::{decrypt, encrypt};

let (sk, pk) = generate_keypair(AsymmetricAlgorithm::MlKem768).unwrap();
let msg = "hello world🌍".as_bytes();

let encrypted = encrypt(pk.as_bytes(), msg).unwrap();
assert_eq!(decrypt(sk.as_bytes(), &encrypted).unwrap(), msg);
```

### Additional authenticated data (AAD)

If you're storing encrypted values by name, you can use the entry name as AAD.
The payload doesn't include the name, so pass it again when you decrypt the value.
If someone swaps two entries, neither value will decrypt under the other entry's name.

```rust
use ecies_post_quantum::config::{AsymmetricAlgorithm, Config};
use ecies_post_quantum::utils::generate_keypair;
use ecies_post_quantum::{Error, decrypt_with_config, encrypt_with_config};

let (sk, pk) = generate_keypair(AsymmetricAlgorithm::MlKem768).unwrap();
let config = Config::default();

let encrypted = encrypt_with_config(pk.as_bytes(), b"msg", b"DATABASE_PASSWORD", &config).unwrap();
assert_eq!(
    decrypt_with_config(sk.as_bytes(), &encrypted, b"DATABASE_PASSWORD", &config).unwrap(),
    b"msg"
);
assert_eq!(
    decrypt_with_config(sk.as_bytes(), &encrypted, b"API_TOKEN", &config),
    Err(Error::InvalidMessage)
);
```

`encrypt` and `decrypt` use empty AAD. In `@ecies/post-quantum` 0.0.3 and later, AAD is the last argument of `encrypt` and `decrypt`, after the config: `encrypt(publicKey, data, config, aad)`.

## Configuration

Use `encrypt_with_config` and `decrypt_with_config` to pick a different ML-KEM parameter set, symmetric cipher, or AES-GCM nonce length, with empty AAD if you don't need any:

```rust
use ecies_post_quantum::config::{AsymmetricAlgorithm, Config, SymmetricAlgorithm};
use ecies_post_quantum::utils::generate_keypair;
use ecies_post_quantum::{decrypt_with_config, encrypt_with_config};

let config = Config {
    asymmetric_algorithm: AsymmetricAlgorithm::MlKem1024,
    symmetric_algorithm: SymmetricAlgorithm::XChaCha20,
    ..Config::default()
};
let (sk, pk) = generate_keypair(config.asymmetric_algorithm).unwrap();

let encrypted = encrypt_with_config(pk.as_bytes(), b"hello", &[], &config).unwrap();
assert_eq!(decrypt_with_config(sk.as_bytes(), &encrypted, &[], &config).unwrap(), b"hello");
```

> **Note:** Payloads carry no algorithm metadata. Both sides must agree on `Config` out of band.

`Config` mirrors [`@ecies/post-quantum`](https://github.com/ecies/js-post-quantum)'s options and defaults:

| Field | Rust values | JS values | Default |
| --- | --- | --- | --- |
| `asymmetric_algorithm` | `MlKem512`, `MlKem768`, `MlKem1024` | `"ml-kem-512"`, `"ml-kem-768"`, `"ml-kem-1024"` | `MlKem768` |
| `symmetric_algorithm` | `Aes256Gcm`, `XChaCha20` | `"aes-256-gcm"`, `"xchacha20"` | `Aes256Gcm` |
| `symmetric_nonce_length` | `NonceLength::Twelve`, `NonceLength::Sixteen` | `12`, `16` | `Sixteen` (AES-256-GCM only) |

`symmetric_nonce_length` is ignored when `symmetric_algorithm` is `XChaCha20`, which always uses a 24-byte nonce.

### Choosing options

- **ML-KEM parameter set:** `MlKem768` is the NIST-recommended default (FIPS 203, Section 8). Choose `MlKem1024` for a higher security category at the cost of larger keys and ciphertexts, or `MlKem512` when smaller payloads matter more.
- **Symmetric cipher:** `Aes256Gcm` is fastest on CPUs with hardware AES instructions; choose `XChaCha20` on targets without hardware AES acceleration.
- **AES-GCM nonce length:** `NonceLength::Sixteen` matches `@ecies/post-quantum`'s default; `NonceLength::Twelve` uses standard 96-bit AES-GCM nonces. Both are safe here because every encryption derives a fresh key.

### Optional OpenSSL AES backend

AES-256-GCM runs in pure Rust by default. On native targets, enable `aes-openssl` to accelerate large AES-256-GCM messages with OpenSSL (`XChaCha20` remains pure Rust):

```toml
ecies-post-quantum = { version = "0.2", features = ["aes-openssl"] }
```

This links against the system OpenSSL library (on Windows, CI installs it via vcpkg).

## Storing secret keys

Expanded ML-KEM secret keys are large (1,632–3,168 bytes). For storage, persist a **64-byte `Seed`** instead:

```rust
use ecies_post_quantum::config::AsymmetricAlgorithm;
use ecies_post_quantum::utils::{generate_seed, keypair_from_seed};
use ecies_post_quantum::{decrypt, encrypt};

// Store seed.as_bytes() and protect it like any secret key.
let seed = generate_seed().unwrap();
let (_, pk) = keypair_from_seed(AsymmetricAlgorithm::MlKem768, seed.as_bytes());

let encrypted = encrypt(pk.as_bytes(), b"hello").unwrap();
// `decrypt` accepts either a 64-byte seed or an expanded secret key.
assert_eq!(decrypt(seed.as_bytes(), &encrypted).unwrap(), b"hello");
```

When using seeds:

- **Store the parameter set alongside the seed:** a seed is not tied to an `AsymmetricAlgorithm`, so derive keys and decrypt with the same one.
- **Expand once for repeated decryption:** passing a seed to `decrypt` or `decrypt_with_config` re-expands the secret key on every call. Call `keypair_from_seed` once and reuse the `SecretKey` when decrypting many messages.
- **JavaScript interop:** `keypair_from_seed` matches `keygen(seed)` in [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum). Because `@ecies/post-quantum`'s `decrypt` only accepts an expanded secret key, expand the seed in JS before calling it.

## API reference

### Functions

```rust,ignore
// ecies_post_quantum
/// Encrypts `msg` with the default `Config` (ML-KEM-768 + AES-256-GCM-16) and empty AAD.
pub fn encrypt(receiver_pk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error>;
/// Decrypts a default-config payload with empty AAD, using an expanded secret key or 64-byte seed.
pub fn decrypt(receiver_sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error>;
/// Encrypts `msg` with an explicit `Config`, authenticating `aad` (`&[]` for none) without including it.
pub fn encrypt_with_config(receiver_pk: &[u8], msg: &[u8], aad: &[u8], config: &Config) -> Result<Vec<u8>, Error>;
/// Decrypts a payload with the matching `aad` and `Config`, using an expanded secret key or 64-byte seed.
pub fn decrypt_with_config(receiver_sk: &[u8], msg: &[u8], aad: &[u8], config: &Config) -> Result<Vec<u8>, Error>;

// ecies_post_quantum::utils
/// Generates a key pair from the system RNG.
pub fn generate_keypair(algorithm: AsymmetricAlgorithm) -> Result<(SecretKey, PublicKey), Error>;
/// Generates a 64-byte `Seed` from the system RNG.
pub fn generate_seed() -> Result<Seed, Error>;
/// Deterministically derives a key pair from a 64-byte seed.
pub fn keypair_from_seed(algorithm: AsymmetricAlgorithm, seed: &[u8; 64]) -> (SecretKey, PublicKey);
```

### Key types

```rust,ignore
// ecies_post_quantum
impl PublicKey {
    pub fn as_bytes(&self) -> &[u8];
    pub fn algorithm(&self) -> AsymmetricAlgorithm;
}

impl SecretKey {
    /// The expanded FIPS 203 decapsulation key.
    pub fn as_bytes(&self) -> &[u8];
    pub fn algorithm(&self) -> AsymmetricAlgorithm;
}

impl Seed {
    pub fn as_bytes(&self) -> &[u8; 64];
}
```

`PublicKey` implements `Clone`, `Debug`, `Eq`, `PartialEq`, and `Hash`. `SecretKey` and `Seed` are zeroized on drop, compared in constant time by `PartialEq`/`Eq`, redacted in `Debug`, and do not implement `Clone`. `Seed` is heap-allocated, so moving it does not copy its bytes.

### Errors (`Error`)

| Variant | Cause |
| --- | --- |
| `InvalidPublicKey` | Wrong length for the parameter set, or failed the FIPS 203 modulus check. |
| `InvalidSecretKey` | Neither a 64-byte seed nor a valid-length expanded key, or failed the FIPS 203 hash check. |
| `InvalidMessage` | Decryption: payload is too short, tampered with, or encrypted for a different key, `Config`, or AAD. Encryption: message exceeds the symmetric cipher's length limit. |
| `RngFailure` | The system random number generator failed. |

`Error`, `config::AsymmetricAlgorithm`, and `config::SymmetricAlgorithm` are marked `#[non_exhaustive]`. The `consts` module exports the wire-format size constants: the ML-KEM ciphertext lengths (`ML_KEM_512_PKE_SIZE`, `ML_KEM_768_PKE_SIZE`, `ML_KEM_1024_PKE_SIZE`) and `XCHACHA20_NONCE_LENGTH`.

## Wire format and JavaScript interop

Each encrypted payload uses the layout:

```text
ML-KEM ciphertext || nonce (16, 12, or 24 B) || tag (16 B) || encrypted message
```

- **Nonce:** 16 or 12 bytes for AES-256-GCM; 24 bytes for XChaCha20-Poly1305.
- **Tag:** 16-byte AEAD authentication tag.
- **Encrypted message:** same length as the plaintext.
- **AAD:** authenticated by the tag as the AEAD's associated data, but not included in the payload. With empty AAD, payloads are the same as 0.1's.
- **Total overhead:** `ML-KEM ciphertext + nonce + 16` bytes (1,120 bytes with the default ML-KEM-768 + AES-256-GCM-16 config).

Keys follow FIPS 203 directly (encapsulation key and expanded decapsulation key), matching `@noble/post-quantum`'s `publicKey` and `secretKey`. A seed is the 64-byte concatenation `d || z` from FIPS 203.

| Component (bytes) | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
| --- | --- | --- | --- |
| Public key | 800 | 1,184 | 1,568 |
| Secret key (expanded) | 1,632 | 2,400 | 3,168 |
| Secret key (seed) | 64 | 64 | 64 |
| ML-KEM ciphertext | 768 | 1,088 | 1,568 |

CI tests interoperability in both directions against `@ecies/post-quantum` from npm across every ML-KEM parameter set and symmetric cipher configuration (AES-256-GCM with 16- and 12-byte nonces, and XChaCha20-Poly1305), each without AAD and with it, on both `x86_64` (AVX2) and `aarch64` (NEON):

- JavaScript decrypts payloads encrypted by Rust (both pure Rust and `aes-openssl` builds).
- Rust decrypts payloads encrypted by JavaScript, using both committed vectors and freshly generated payloads on every run.

On Node.js, `@ecies/post-quantum` 0.0.3 throws on a message or AAD of 2 GiB or more, since it passes each to `node:crypto` in one call. This crate handles both at that size, so such a payload from Rust won't decrypt there.

## WASM, `no_std`, and stack requirements

This crate is `#![no_std]` with `alloc`.

### Randomness backends (`getrandom`)

Key generation and encryption rely on [`getrandom`](https://docs.rs/getrandom), which leaves backend selection to the final application on targets without an OS:

- **Browsers and Node.js (`wasm32-unknown-unknown`):** enable `getrandom`'s `wasm_js` feature in your `Cargo.toml`:

  ```toml
  [target.'cfg(all(target_arch = "wasm32", target_os = "unknown"))'.dependencies]
  getrandom = { version = "0.4", features = ["wasm_js"] }
  ```

- **Embedded and custom runtimes (e.g. `thumbv7em-none-eabihf`):** pick one of `getrandom`'s [opt-in backends](https://docs.rs/getrandom/latest/getrandom/#opt-in-backends), such as `custom`. A backend is required even for decrypt-only builds — with `unsupported`, decryption succeeds while key generation and encryption return `Error::RngFailure`.

CI runs the library and integration tests on `wasm32-unknown-unknown` under Node.js and checks compilation of the library, tests, and examples for `wasm32-wasip2`.

### Stack space

Key derivation (`generate_keypair`, `keypair_from_seed`), encryption, and decryption each wipe **80 KiB** of stack via `zeroize::zeroize_stack` before returning:

| Build profile | Recommended free stack | Notes |
| --- | --- | --- |
| Optimized (`--release`, `opt-level = "s"`, LTO) | **≥ 84 KiB** | Inner frames stay within 80 KiB and unwind before the wipe; the 4 KiB margin covers the outer frame and call overhead. |
| Debug (unoptimized) | **≥ 710 KiB (`x86_64`) / ≥ 360 KiB (`aarch64`)** | Measured in CI (`cargo run -- --measure` in `tests/stack-probe`, also with `aes-openssl` and portable `libcrux`): peaks of 704.7 KiB and 352.5 KiB. Inner frames exceed the 80 KiB wipe. |

This matters most on `no_std` targets without stack guard pages, where a stack overflow silently corrupts adjacent memory. See [Secret zeroization](#secret-zeroization) for details and limitations.

## Security

> **Audit status:** This crate has not had an independent security audit, and its underlying ML-KEM implementation (`libcrux`) is currently pre-release (`0.0.x`).

### ML-KEM backend

ML-KEM is provided by [`libcrux-ml-kem`](https://github.com/cryspen/libcrux) `=0.0.12`:

- **Verified parts:** `libcrux` formally verifies (with hax and F\*) its portable and AVX2 implementations of field arithmetic, NTT, and serialization, as well as its generic high-level ML-KEM algorithms.
- **Unverified parts:** its [verification status](https://github.com/cryspen/libcrux/blob/24330863b3d1d4179e4bcea8cef6bf6fa313057e/libcrux-ml-kem/proofs/verification_status.md) still lists unproven components, including the IND-CPA scheme and sampling. Its SHA-3 dependency (`libcrux-sha3`) is marked pre-verification, and its `aarch64` NEON backend is not verified ([RUSTSEC-2025-0133](https://osv.dev/vulnerability/RUSTSEC-2025-0133), now fixed, was in the NEON code).
- **Side channels:** `libcrux` checks secret independence in its portable code via types and inspects generated assembly, which it describes as best-effort — the compiler gives no constant-time guarantee, and compiled machine code is not formally verified against side channels.

### Protocol design and key validation

- **Public-key check:** `encrypt` and `encrypt_with_config` run the FIPS 203 Section 7.2 modulus check before encapsulating.
- **Secret-key check:** `decrypt` and `decrypt_with_config` run the FIPS 203 Section 7.3 hash check on expanded secret keys. When decrypting from a 64-byte seed, the derived key satisfies this check by construction, so it is skipped.
- **Implicit rejection:** a wrong key or tampered ciphertext triggers ML-KEM implicit rejection (producing a pseudorandom shared secret), causing AEAD verification to fail with `Error::InvalidMessage`.
- **Direct shared secret (no separate KDF):** the 32-byte ML-KEM shared secret is used directly as the AEAD key (without HKDF), matching `@ecies/post-quantum`. ML-KEM already derives this secret with SHA-3, and each encryption generates a fresh key — so every AEAD key encrypts at most one message, which also makes random 12-byte AES-256-GCM nonces safe.

### Secret zeroization

**What is wiped:**

- `SecretKey` and `Seed` are zeroized on drop (`Seed` is heap-allocated so moving it does not copy its bytes).
- Ephemeral secrets — ML-KEM shared secrets, per-encryption randomness, pure-Rust symmetric cipher key states (`aes-gcm` / `chacha20poly1305` with `zeroize`), the expanded-key copy passed into `libcrux` during decryption, and unauthenticated plaintext buffers on OpenSSL AES tag failure — are wiped after use.
- Key derivation (`generate_keypair`, `keypair_from_seed`), encryption (`encrypt`, `encrypt_with_config`), and decryption (`decrypt`, `decrypt_with_config`, including error paths once the secret key is read) run inside an `#[inline(never)]` frame followed by `zeroize::zeroize_stack` (80 KiB). This clears the stack frames left by `libcrux`, the symmetric ciphers, and this crate in optimized builds (verified in CI by `tests/stack-probe` on `x86_64`/AVX2 and `aarch64`/NEON across release, `aes-openssl`, `opt-level = "s"`, LTO, and `libcrux`'s portable path).

**Known limitations (out of reach of stack wiping):**

- **Best-effort guarantee:** `zeroize::zeroize_stack` relies on the compiler honoring `#[inline(never)]` and on stack usage staying within 80 KiB. Unoptimized debug builds use much deeper frames, leaving copies of secrets — including whole expanded keys — deeper than the 80 KiB the wipe covers.
- **CPU and vector registers:** registers can still hold key material after a call returns, and a later signal handler may save them to the stack.
- **WASM locals:** on WebAssembly, the wipe covers only the linear-memory shadow stack; values the engine keeps in WASM locals live on its own stack and are out of reach.
- **Caller copies:** any copies of keys, seeds, or plaintexts your application creates or persists remain your responsibility to protect.

### Dependencies and audits

Because `libcrux` releases are `0.0.x`, `libcrux-ml-kem` is pinned to an exact version (`=0.0.12`), and upstream fixes are delivered through releases of this crate.

`cargo audit --deny warnings` runs on pushes, pull requests to `main`, and weekly. It fails on any advisory except `RUSTSEC-2026-0173` (`proc-macro-error2` is unmaintained, and is only reached under `libcrux-intrinsics`' `cfg(hax)`).

## Benchmarks

Run the Criterion benchmarks locally for both AES backends:

```sh
cargo bench
cargo bench --features aes-openssl
```

The suite benchmarks key generation for each ML-KEM level, plus encryption and decryption of 32 B, 100 MiB, and 200 MiB messages using the default AES-256-GCM configuration (16-byte nonce).

Measured on an Apple M4 (24 GiB, macOS 26.7) with Rust 1.100.0 and Homebrew OpenSSL 4.1 (2026-11-21):

**Small messages and key generation** (OpenSSL AES results are within 0.3 µs):

| Pure Rust AES | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
| --- | --- | --- | --- |
| Key generation | 7.6 µs | 13.7 µs | 19.9 µs |
| Encrypt 32 B | 7.7 µs | 12.0 µs | 16.4 µs |
| Decrypt 32 B | 7.4 µs | 12.2 µs | 16.9 µs |

**Large messages** (ML-KEM-768; AES-256-GCM and memory copying dominate, so ML-KEM-512 and ML-KEM-1024 are within 4%):

| Operation | Pure Rust AES | OpenSSL AES |
| --- | --- | --- |
| Encrypt 100 MiB | 19.2 ms | 11.8 ms |
| Decrypt 100 MiB | 19.3 ms | 11.9 ms |
| Encrypt 200 MiB | 38.5 ms | 23.8 ms |
| Decrypt 200 MiB | 38.6 ms | 24.1 ms |

## Sponsors

<a href="https://dotenvx.com"><img alt="dotenvx" src="https://dotenvx.com/logo.png" width="200" height="200"/></a>

## Changelog

See [CHANGELOG.md](https://github.com/ecies/rs-post-quantum/blob/main/CHANGELOG.md).
