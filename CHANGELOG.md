# Changelog

## 0.2.0

- **Breaking:** `encrypt_with_config` and `decrypt_with_config` take additional authenticated data (AAD) before the config, as in `eciesrs` 0.2.16: `encrypt_with_config(receiver_pk, msg, aad, config)`. The AEAD tag authenticates the AAD, which isn't included in the payload, so decryption needs the same bytes and returns `Error::InvalidMessage` for any others. Pass `&[]` for none, which gives the same payloads as 0.1. `encrypt` and `decrypt` use empty AAD
- With `aes-openssl`, feed AAD to OpenSSL in 1 GiB chunks, as with messages, since rust-openssl panics on more than `i32::MAX` bytes in one call
- Pass AAD in every `tests/stack-probe` encryption and decryption, so the wipe checks cover the ciphers' AAD code. Debug builds now peak at 704.7 KiB on `x86_64` and 352.5 KiB on `aarch64`, up from 704.6 KiB and 352.4 KiB, so the recommended 710 KiB and 360 KiB still hold
- Document AAD in the README, and that `@ecies/post-quantum` 0.0.3 and later take it as the last argument of `encrypt` and `decrypt`
- Test payloads with and without AAD against `@ecies/post-quantum` 0.0.3 in both directions, and note in the README that on Node.js it throws on a message or AAD of 2 GiB or more

## 0.1.2

- Correct the debug-build stack figure documented in 0.1.1: calls reach 704.6 KiB on `x86_64` and 352.4 KiB on `aarch64`, so allow at least 710 KiB and 360 KiB, not up to about 500 KiB. On `x86_64`, the 500 KiB was the limit of `tests/stack-probe`'s 512 KiB scan, not a measurement
- Scan 2 MiB of stack in `tests/stack-probe`'s debug builds, and fail any case that leaves under 16 KiB of the scan untouched, since its depth is then unknown, in every mode including `--measure`
- Measure debug builds in CI with OpenSSL AES and with portable `libcrux` too. Neither goes deeper, so the debug figure above covers them
- List the README's API reference as Rust signatures, and check their parameter and return types against the crate in a test

## 0.1.1

- Wipe 80 KiB of stack via `zeroize::zeroize_stack` after key derivation (`utils::generate_keypair`, `utils::keypair_from_seed`), encryption (`encrypt`, `encrypt_with_config`), and decryption (`decrypt`, `decrypt_with_config`, including error paths after decapsulation), clearing secret material left in `libcrux`, symmetric cipher, and crate stack frames in optimized builds
- Document the stack the calls need (about 84 KiB in optimized builds, up to about 500 KiB in debug builds), which matters most on `no_std` targets without guard pages, and what stays out of reach of stack wiping (CPU/vector registers, WASM locals, caller copies)
- Add an unpublished `tests/stack-probe` crate and run it in CI on `x86_64` (AVX2) and `aarch64` (NEON) across release, OpenSSL AES, `opt-level = "s"`, LTO, and portable `libcrux` builds, and print how deep each call goes in a debug build
- Publish releases to crates.io through Trusted Publishing instead of a stored API token
- Check the public API against the latest release with `cargo semver-checks` in CI

## 0.1.0

First release, compatible with `@ecies/post-quantum` 0.0.1 and 0.0.2.

- Add `config::SymmetricAlgorithm`, `config::NonceLength` and `consts::XCHACHA20_NONCE_LENGTH`: AES-256-GCM (16 or 12 bytes nonce) or XChaCha20-Poly1305 (24 bytes nonce), with the `nonce || tag || encrypted` layout of `@ecies/post-quantum`
- Add the `aes-openssl` feature to run AES-256-GCM on OpenSSL instead of pure Rust
- Add `encrypt`, `decrypt`, `encrypt_with_config` and `decrypt_with_config`, with the payload of `@ecies/post-quantum`: ML-KEM-512, 768 (default) or 1024, whose shared secret is the symmetric key
- Add `config::Config` and `config::AsymmetricAlgorithm`, with the same defaults as `@ecies/post-quantum`
- Add `SecretKey` (expanded FIPS 203 bytes, wiped on drop, compared in constant time, left out of `Debug`) and `PublicKey`
- Add `utils::generate_keypair`, and `utils::keypair_from_seed`, which derives the same keys as `@noble/post-quantum`'s `keygen(seed)`. `decrypt` also takes the 64-byte seed as the secret key
- Add `Seed` (64 bytes kept on the heap, wiped on drop, compared in constant time, left out of `Debug`) and `utils::generate_seed`, which draws one: the compact secret key to store, whose bytes `utils::keypair_from_seed` and `decrypt` take
- Add `Error`, including `RngFailure` for when the system random number generator fails
- Add `consts::ML_KEM_512_PKE_SIZE`, `ML_KEM_768_PKE_SIZE` and `ML_KEM_1024_PKE_SIZE`, the ML-KEM ciphertext lengths
- Set the MSRV to 1.94: libcrux-platform, pinned by libcrux-ml-kem, needs it on x86
- Mark `Error`, `config::AsymmetricAlgorithm` and `config::SymmetricAlgorithm` `#[non_exhaustive]`, so new variants are not breaking changes
- Run the test suite inside `wasm32-unknown-unknown`, build it for `wasm32-wasip2`, and check payloads against `@ecies/post-quantum` in both directions in CI
