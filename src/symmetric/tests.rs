use alloc::vec::Vec;

use super::{encrypt_into_with_nonce, sym_decrypt, sym_encrypt_into};
use crate::config::{NonceLength, SymmetricAlgorithm};
use crate::error::Error;
// wasm-bindgen-test runs only its own test attribute
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

/// Symmetric encryption into a new buffer, which holds only `nonce || tag || encrypted`
fn sym_encrypt(
    algorithm: SymmetricAlgorithm,
    nonce_length: NonceLength,
    key: &[u8],
    plain: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    sym_encrypt_into(&mut output, algorithm, nonce_length, key, plain, aad).ok()?;
    Some(output)
}

/// A known vector in the `nonce || tag || encrypted` layout, with every field in hex
struct Known {
    algorithm: SymmetricAlgorithm,
    nonce_length: NonceLength,
    key: &'static str,
    nonce: &'static str,
    tag: &'static str,
    encrypted: &'static str,
    plain: &'static str,
    aad: &'static str,
}

impl Known {
    fn key(&self) -> Vec<u8> {
        hex::decode(self.key).unwrap()
    }

    fn nonce(&self) -> Vec<u8> {
        hex::decode(self.nonce).unwrap()
    }

    fn plain(&self) -> Vec<u8> {
        hex::decode(self.plain).unwrap()
    }

    fn aad(&self) -> Vec<u8> {
        hex::decode(self.aad).unwrap()
    }

    /// `nonce || tag || encrypted`
    fn payload(&self) -> Vec<u8> {
        [self.nonce, self.tag, self.encrypted]
            .map(|part| hex::decode(part).unwrap())
            .concat()
    }
}

/// Copied from eciesrs, without AAD
const XCHACHA20_KNOWN: Known = Known {
    algorithm: SymmetricAlgorithm::XChaCha20,
    nonce_length: NonceLength::Sixteen,
    key: "27bd6ec46292a3b421cdaf8a3f0ca759cbc67bcbe7c5855aa0d1e0700fd0e828",
    nonce: "fbd5dd10431af533c403d6f4fa629931e5f31872d2f7e7b6",
    tag: "5b5ccc27324af03b7ca92dd067ad6eb5",
    encrypted: "aa0664f3c00a09d098bf",
    plain: "68656c6c6f776f726c64", // "helloworld"
    aad: "",
};

/// draft-irtf-cfrg-xchacha-03, Appendix A.3.1, with AAD
const XCHACHA20_AAD_KNOWN: Known = Known {
    algorithm: SymmetricAlgorithm::XChaCha20,
    nonce_length: NonceLength::Sixteen,
    key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    nonce: "404142434445464748494a4b4c4d4e4f5051525354555657",
    tag: "c0875924c1c7987947deafd8780acf49",
    encrypted: "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e",
    // "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    plain: "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e",
    aad: "50515253c0c1c2c3c4c5c6c7",
};

const KNOWN: [Known; 8] = [
    // copied from eciesrs, without AAD
    Known {
        algorithm: SymmetricAlgorithm::Aes256Gcm,
        nonce_length: NonceLength::Sixteen,
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        nonce: "f3e1ba810d2c8900b11312b7c725565f",
        tag: "ec3b71e17c11dbe31484da9450edcf6c",
        encrypted: "02d2ffed93b856f148b9",
        plain: "68656c6c6f776f726c64", // "helloworld"
        aad: "",
    },
    // the vector above with AAD, from Python's `cryptography` (on OpenSSL): AAD changes only the tag
    Known {
        algorithm: SymmetricAlgorithm::Aes256Gcm,
        nonce_length: NonceLength::Sixteen,
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        nonce: "f3e1ba810d2c8900b11312b7c725565f",
        tag: "c91a894cf872d705642efbad633e414e",
        encrypted: "02d2ffed93b856f148b9",
        plain: "68656c6c6f776f726c64", // "helloworld"
        aad: "656e7472792d6e616d65",   // "entry-name"
    },
    // copied from eciesrs, without AAD
    Known {
        algorithm: SymmetricAlgorithm::Aes256Gcm,
        nonce_length: NonceLength::Twelve,
        key: "0000000000000000000000000000000000000000000000000000000000000000",
        nonce: "000000000000000000000000",
        tag: "530f8afbc74536b9a963b4f1c4cb738b",
        encrypted: "",
        plain: "",
        aad: "",
    },
    // the GCM specification's (McGrew and Viega) test case 16, with AAD
    Known {
        algorithm: SymmetricAlgorithm::Aes256Gcm,
        nonce_length: NonceLength::Twelve,
        key: "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        nonce: "cafebabefacedbaddecaf888",
        tag: "76fc6ece0f4e1768cddf8853bb2d551b",
        encrypted: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        plain: "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        aad: "feedfacedeadbeeffeedfacedeadbeefabaddad2",
    },
    XCHACHA20_KNOWN,
    XCHACHA20_AAD_KNOWN,
    // the nonce length setting is AES-only, so XChaCha20-Poly1305 gives the same payload with either value
    Known {
        nonce_length: NonceLength::Twelve,
        ..XCHACHA20_KNOWN
    },
    Known {
        nonce_length: NonceLength::Twelve,
        ..XCHACHA20_AAD_KNOWN
    },
];

/// (algorithm, nonce length setting, nonce bytes in the payload)
const CIPHERS: [(SymmetricAlgorithm, NonceLength, usize); 4] = [
    (SymmetricAlgorithm::Aes256Gcm, NonceLength::Sixteen, 16),
    (SymmetricAlgorithm::Aes256Gcm, NonceLength::Twelve, 12),
    (SymmetricAlgorithm::XChaCha20, NonceLength::Sixteen, 24),
    (SymmetricAlgorithm::XChaCha20, NonceLength::Twelve, 24),
];

#[test]
fn round_trips_with_every_cipher() {
    let key = [7u8; 32];
    let big = alloc::vec![1u8; 2 * 1024 * 1024];
    let messages: [&[u8]; 3] = [b"", "hello world🌍".as_bytes(), &big];
    // not a multiple of the 16 bytes block size
    let big_aad = alloc::vec![2u8; 1024 * 1024 + 5];
    let aads: [&[u8]; 3] = [b"", b"entry-name", &big_aad];

    for (algorithm, nonce_length, nonce_bytes) in CIPHERS {
        for msg in messages {
            for aad in aads {
                let context = (algorithm, nonce_length, msg.len(), aad.len());
                let encrypted = sym_encrypt(algorithm, nonce_length, &key, msg, aad).unwrap();
                // the AAD isn't in the payload
                assert_eq!(encrypted.len(), nonce_bytes + 16 + msg.len(), "{context:?}");

                let decrypted = sym_decrypt(algorithm, nonce_length, &key, &encrypted, aad);
                assert_eq!(decrypted.as_deref(), Some(msg), "{context:?}");
            }
        }
    }
}

#[test]
fn rejects_any_other_aad() {
    let key = [7u8; 32];
    let aad = b"entry-name";
    // none, one byte shorter or longer, and each byte with a bit flipped
    let (shorter, longer) = (aad[..aad.len() - 1].to_vec(), [aad.as_slice(), b"\0"].concat());
    let mut others: Vec<Vec<u8>> = alloc::vec![Vec::new(), shorter, longer];
    for i in 0..aad.len() {
        let mut flipped = aad.to_vec();
        flipped[i] ^= 1;
        others.push(flipped);
    }

    for (algorithm, nonce_length, _) in CIPHERS {
        let encrypted = sym_encrypt(algorithm, nonce_length, &key, b"hello world", aad).unwrap();
        assert!(sym_decrypt(algorithm, nonce_length, &key, &encrypted, aad).is_some());
        for other in &others {
            let decrypted = sym_decrypt(algorithm, nonce_length, &key, &encrypted, other);
            assert_eq!(decrypted, None, "{algorithm:?} {nonce_length:?} {other:?}");
        }

        // a payload made without AAD doesn't decrypt with it either
        let without_aad = sym_encrypt(algorithm, nonce_length, &key, b"hello world", &[]).unwrap();
        let decrypted = sym_decrypt(algorithm, nonce_length, &key, &without_aad, aad);
        assert_eq!(decrypted, None, "{algorithm:?} {nonce_length:?}");
    }
}

#[test]
fn draws_every_nonce_byte_at_random() {
    let key = [7u8; 32];
    for (algorithm, nonce_length, nonce_bytes) in CIPHERS {
        let nonces: Vec<Vec<u8>> = (0..64)
            .map(|_| sym_encrypt(algorithm, nonce_length, &key, b"same message", &[]).unwrap()[..nonce_bytes].to_vec())
            .collect();

        // a random byte comes out the same 64 times with a chance of 256^-63
        for position in 0..nonce_bytes {
            let varies = nonces.iter().any(|nonce| nonce[position] != nonces[0][position]);
            assert!(varies, "{algorithm:?} {nonce_length:?} byte {position}");
        }
    }
}

#[test]
fn rejects_any_tampered_byte() {
    let key = [7u8; 32];
    for (algorithm, nonce_length, _) in CIPHERS {
        let encrypted = sym_encrypt(algorithm, nonce_length, &key, b"hello world", &[]).unwrap();
        assert!(sym_decrypt(algorithm, nonce_length, &key, &encrypted, &[]).is_some());

        // every byte of the nonce, the tag and the encrypted data
        for i in 0..encrypted.len() {
            let mut tampered = encrypted.clone();
            tampered[i] ^= 1;
            let decrypted = sym_decrypt(algorithm, nonce_length, &key, &tampered, &[]);
            assert_eq!(decrypted, None, "{algorithm:?} {nonce_length:?} byte {i}");
        }
    }
}

#[test]
fn rejects_the_wrong_key() {
    for (algorithm, nonce_length, _) in CIPHERS {
        let encrypted = sym_encrypt(algorithm, nonce_length, &[7u8; 32], b"hello world", &[]).unwrap();
        let decrypted = sym_decrypt(algorithm, nonce_length, &[8u8; 32], &encrypted, &[]);
        assert_eq!(decrypted, None, "{algorithm:?} {nonce_length:?}");
    }
}

#[test]
fn rejects_payloads_shorter_than_nonce_and_tag() {
    let key = [7u8; 32];
    for (algorithm, nonce_length, nonce_bytes) in CIPHERS {
        for length in 0..nonce_bytes + 16 {
            let decrypted = sym_decrypt(algorithm, nonce_length, &key, &alloc::vec![0u8; length], &[]);
            assert_eq!(decrypted, None, "{algorithm:?} {nonce_length:?} length {length}");
        }
    }
}

#[test]
fn rejects_keys_that_are_not_32_bytes() {
    for (algorithm, nonce_length, _) in CIPHERS {
        let encrypted = sym_encrypt(algorithm, nonce_length, &[7u8; 32], b"hello world", &[]).unwrap();
        for key_length in [0, 16, 31, 33, 64] {
            let key = alloc::vec![7u8; key_length];
            let context = (algorithm, nonce_length, key_length);
            assert_eq!(
                sym_encrypt(algorithm, nonce_length, &key, b"hello world", &[]),
                None,
                "{context:?}"
            );
            assert_eq!(
                sym_decrypt(algorithm, nonce_length, &key, &encrypted, &[]),
                None,
                "{context:?}"
            );
        }
    }
}

#[test]
fn rejects_payloads_from_another_cipher() {
    let key = [7u8; 32];
    for (algorithm, nonce_length, nonce_bytes) in CIPHERS {
        let encrypted = sym_encrypt(algorithm, nonce_length, &key, b"hello world", &[]).unwrap();

        for (other_algorithm, other_nonce_length, other_nonce_bytes) in CIPHERS {
            let decrypted = sym_decrypt(other_algorithm, other_nonce_length, &key, &encrypted, &[]);
            // XChaCha20-Poly1305 ignores the nonce length, so both of its settings are the same cipher
            let same_cipher = (algorithm, nonce_bytes) == (other_algorithm, other_nonce_bytes);
            let context = (algorithm, nonce_length, other_algorithm, other_nonce_length);
            assert_eq!(decrypted.is_some(), same_cipher, "{context:?}");
        }
    }
}

#[test]
fn leaves_existing_bytes_untouched_when_encryption_fails() {
    for (algorithm, nonce_length, _) in CIPHERS {
        let mut output = b"ml-kem ciphertext".to_vec();
        let result = sym_encrypt_into(&mut output, algorithm, nonce_length, &[7u8; 31], b"hello world", &[]);
        assert_eq!(result, Err(Error::InvalidMessage), "{algorithm:?} {nonce_length:?}");
        assert_eq!(output, b"ml-kem ciphertext", "{algorithm:?} {nonce_length:?}");
    }
}

#[test]
fn rejects_a_nonce_that_does_not_match_the_setting() {
    // (algorithm, nonce length setting, a nonce of the wrong size for it)
    let mismatches = [
        (SymmetricAlgorithm::Aes256Gcm, NonceLength::Sixteen, 12),
        (SymmetricAlgorithm::Aes256Gcm, NonceLength::Twelve, 16),
        (SymmetricAlgorithm::XChaCha20, NonceLength::Sixteen, 16),
        (SymmetricAlgorithm::XChaCha20, NonceLength::Twelve, 12),
    ];
    for (algorithm, nonce_length, nonce_size) in mismatches {
        let mut output = b"ml-kem ciphertext".to_vec();
        let nonce = alloc::vec![9u8; nonce_size];
        let result = encrypt_into_with_nonce(&mut output, algorithm, nonce_length, &[7u8; 32], &nonce, b"hi", &[]);
        let context = (algorithm, nonce_length, nonce_size);
        assert_eq!(result, None, "{context:?}");
        assert_eq!(output, b"ml-kem ciphertext", "{context:?}");
    }
}

#[test]
fn decrypts_known_vectors() {
    for known in KNOWN {
        let (key, payload) = (known.key(), known.payload());
        let decrypted = sym_decrypt(known.algorithm, known.nonce_length, &key, &payload, &known.aad());
        let context = (known.algorithm, known.nonce_length, known.aad);
        assert_eq!(decrypted, Some(known.plain()), "{context:?}");
    }
}

#[test]
fn encrypts_known_vectors_after_existing_bytes() {
    for known in KNOWN {
        let prefix = b"ml-kem ciphertext";
        let mut output = prefix.to_vec();
        let (algorithm, nonce_length) = (known.algorithm, known.nonce_length);
        encrypt_into_with_nonce(
            &mut output,
            algorithm,
            nonce_length,
            &known.key(),
            &known.nonce(),
            &known.plain(),
            &known.aad(),
        )
        .unwrap();

        let expected = [prefix.as_slice(), &known.payload()].concat();
        assert_eq!(output, expected, "{algorithm:?} {nonce_length:?} {}", known.aad);
    }
}

/// With `aes-openssl`, `sym_encrypt_into` and `sym_decrypt` run AES on OpenSSL, and so do the tests above.
/// These tests check it against pure Rust AES directly
#[cfg(feature = "aes-openssl")]
mod openssl_backend {
    use super::super::{Aes256Gcm12, Aes256Gcm16, aead, openssl_aes};

    fn rust_encrypt(output: &mut alloc::vec::Vec<u8>, key: &[u8], nonce: &[u8], msg: &[u8], aad: &[u8]) -> Option<()> {
        match nonce.len() {
            16 => aead::encrypt_into::<Aes256Gcm16>(output, key, nonce, msg, aad),
            _ => aead::encrypt_into::<Aes256Gcm12>(output, key, nonce, msg, aad),
        }
    }

    fn rust_decrypt(key: &[u8], nonce_length: usize, encrypted: &[u8], aad: &[u8]) -> Option<alloc::vec::Vec<u8>> {
        match nonce_length {
            16 => aead::decrypt::<Aes256Gcm16>(key, encrypted, aad),
            _ => aead::decrypt::<Aes256Gcm12>(key, encrypted, aad),
        }
    }

    #[test]
    fn openssl_and_rust_aes_produce_the_same_payloads() {
        let key = [7u8; 32];
        // not a multiple of the 16 bytes block size
        let big = alloc::vec![3u8; 1024 * 1024 + 5];
        let messages: [&[u8]; 3] = [b"", "hello world🌍".as_bytes(), &big];
        let big_aad = alloc::vec![2u8; 1024 * 1024 + 5];
        let aads: [&[u8]; 3] = [b"", b"entry-name", &big_aad];
        let prefix = b"ml-kem ciphertext";

        for nonce in [[9u8; 16].as_slice(), [9u8; 12].as_slice()] {
            for msg in messages {
                for aad in aads {
                    let context = (nonce.len(), msg.len(), aad.len());
                    let (mut from_rust, mut from_openssl) = (prefix.to_vec(), prefix.to_vec());
                    rust_encrypt(&mut from_rust, &key, nonce, msg, aad).unwrap();
                    openssl_aes::encrypt_into(&mut from_openssl, &key, nonce, msg, aad).unwrap();
                    assert_eq!(from_openssl, from_rust, "{context:?}");

                    let payload = &from_rust[prefix.len()..];
                    let by_openssl = openssl_aes::decrypt(&key, nonce.len(), payload, aad);
                    let by_rust = rust_decrypt(&key, nonce.len(), payload, aad);
                    assert_eq!(by_openssl.as_deref(), Some(msg), "{context:?}");
                    assert_eq!(by_rust.as_deref(), Some(msg), "{context:?}");
                }
            }
        }
    }

    #[test]
    fn leaves_existing_bytes_untouched_when_openssl_fails() {
        // OpenSSL refuses an empty nonce, which `sym_encrypt_into` never passes on
        let mut output = b"ml-kem ciphertext".to_vec();
        let result = openssl_aes::encrypt_into(&mut output, &[7u8; 32], &[], b"hello world", b"entry-name");
        assert_eq!(result, None);
        assert_eq!(output, b"ml-kem ciphertext");
    }

    // 251 is odd, so the pattern never repeats at a power-of-two distance, and misplaced bytes show
    #[cfg(target_pointer_width = "64")]
    fn byte_at(i: usize) -> u8 {
        (i % 251) as u8
    }

    // 32-bit targets can't hold a slice over `isize::MAX`, which is `i32::MAX` there, so the panic can't happen
    #[cfg(target_pointer_width = "64")]
    #[test]
    #[cfg_attr(
        debug_assertions,
        ignore = "allocates about 4 GiB, so it runs in release builds only"
    )]
    fn encrypts_and_decrypts_more_than_2_gib() {
        use super::{Vec, sym_decrypt, sym_encrypt};
        use crate::config::{NonceLength::Sixteen, SymmetricAlgorithm::Aes256Gcm};

        // over `i32::MAX`, the most rust-openssl takes in one call, and not a multiple of the 16 bytes block size
        let size = (1 << 31) + 5;
        let key = [7u8; 32];

        let plain: Vec<u8> = (0..size).map(byte_at).collect();
        let encrypted = sym_encrypt(Aes256Gcm, Sixteen, &key, &plain, &[]).unwrap();
        drop(plain);
        assert_eq!(encrypted.len(), 16 + 16 + size);

        // one decryption at a time, so at most two copies of the message are in memory
        let by_rust = rust_decrypt(&key, 16, &encrypted, &[]).unwrap();
        assert!(by_rust.iter().copied().eq((0..size).map(byte_at)), "pure Rust");
        drop(by_rust);

        let by_openssl = sym_decrypt(Aes256Gcm, Sixteen, &key, &encrypted, &[]).unwrap();
        assert!(by_openssl.iter().copied().eq((0..size).map(byte_at)), "OpenSSL");
    }

    // OpenSSL takes the AAD's length as an `int` too, so it goes through in chunks like the message
    #[cfg(target_pointer_width = "64")]
    #[test]
    #[cfg_attr(debug_assertions, ignore = "allocates over 2 GiB, so it runs in release builds only")]
    fn authenticates_more_than_2_gib_of_aad() {
        use super::{Vec, sym_decrypt, sym_encrypt};
        use crate::config::{NonceLength::Sixteen, SymmetricAlgorithm::Aes256Gcm};

        // over `i32::MAX`, the most rust-openssl takes in one call, and not a multiple of the 16 bytes block size
        let size = (1 << 31) + 5;
        let key = [7u8; 32];
        // not all zeros, so OpenSSL getting the chunks out of order gives a tag pure Rust rejects
        let mut aad: Vec<u8> = (0..size).map(byte_at).collect();

        let encrypted = sym_encrypt(Aes256Gcm, Sixteen, &key, b"msg", &aad).unwrap();
        let by_rust = rust_decrypt(&key, 16, &encrypted, &aad);
        assert_eq!(by_rust.as_deref(), Some(b"msg".as_slice()), "pure Rust");
        let by_openssl = sym_decrypt(Aes256Gcm, Sixteen, &key, &encrypted, &aad);
        assert_eq!(by_openssl.as_deref(), Some(b"msg".as_slice()), "OpenSSL");

        // the last byte, past the first chunk, counts too
        aad[size - 1] ^= 1;
        assert_eq!(sym_decrypt(Aes256Gcm, Sixteen, &key, &encrypted, &aad), None);
    }
}
