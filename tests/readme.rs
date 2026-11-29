//! The README's API reference lists signatures in `rust,ignore` blocks, which rustdoc never compiles. This checks the
//! parameter and return types of each signature listed here against the crate, and that those blocks hold exactly
//! these lines, in this order. It can't catch parameter names that differ from the crate's, or public items that
//! neither the README nor this list mentions.

use ecies_post_quantum::config::{AsymmetricAlgorithm, Config};
use ecies_post_quantum::{Error, PublicKey, SecretKey, Seed};
// wasm-bindgen-test runs only its own test attribute
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use wasm_bindgen_test::wasm_bindgen_test as test;

const README: &str = include_str!("../README.md");

/// One module's part of the README's API reference, as the README writes it: its `// module` line and the signatures
/// under it. Coerces each item to the function pointer type its signature spells, so a signature whose types no longer
/// match the crate fails to compile, and returns the group's lines other than blank lines and `///` doc comments.
macro_rules! api_block {
    (
        $($module:ident)::+ {
            $(pub fn $name:ident($($params:tt)*) -> $ret:ty;)*
            $(impl $ty:ident { $(pub fn $method:ident(&self) -> $method_ret:ty;)* })*
        }
    ) => {{
        use $($module)::+ as module;
        $(let _: fn($($params)*) -> $ret = module::$name;)*
        $($(let _: fn(&module::$ty) -> $method_ret = module::$ty::$method;)*)*

        let mut lines = vec![concat!("// ", stringify!($($module)::+))];
        $(lines.push(concat!(
            "pub fn ", stringify!($name), "(", stringify!($($params)*), ") -> ", stringify!($ret), ";"
        ));)*
        $(
            lines.push(concat!("impl ", stringify!($ty), " {"));
            $(lines.push(concat!("pub fn ", stringify!($method), "(&self) -> ", stringify!($method_ret), ";"));)*
            lines.push("}");
        )*
        lines
    }};
}

/// `stringify!` spaces tokens its own way, so lines are compared with whitespace kept only where it separates two
/// word characters (letters, digits, `_`), as in `pub fn`. Elsewhere, as in `& [u8]`, it is dropped.
fn normalized(line: &str) -> String {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut out = String::new();
    let mut after_space = false;
    for c in line.trim().chars() {
        if c.is_whitespace() {
            after_space = true;
            continue;
        }
        if after_space && is_word(c) && out.chars().next_back().is_some_and(is_word) {
            out.push(' ');
        }
        after_space = false;
        out.push(c);
    }
    out
}

/// The lines of the `rust,ignore` blocks in the README's "API reference" section, leaving out blank lines and `///` doc
/// comments.
fn readme_api_lines() -> Vec<String> {
    // `lines` also drops the `\r` that a Windows checkout (`core.autocrlf`) puts before each `\n`
    let mut lines = README.lines().skip_while(|line| *line != "## API reference");
    assert!(lines.next().is_some(), "README has an API reference");

    // a `rust,ignore` fence opens a block, and any other fence, the closing one included, ends it
    let mut in_block = false;
    lines
        .take_while(|line| !line.starts_with("## "))
        .filter(|line| {
            if line.starts_with("```") {
                in_block = *line == "```rust,ignore";
                return false;
            }
            in_block
        })
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("///"))
        .map(normalized)
        .collect()
}

#[test]
fn readme_api_reference_matches_the_crate() {
    let mut expected = api_block! {
        ecies_post_quantum {
            pub fn encrypt(receiver_pk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error>;
            pub fn decrypt(receiver_sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error>;
            pub fn encrypt_with_config(
                receiver_pk: &[u8], msg: &[u8], aad: &[u8], config: &Config
            ) -> Result<Vec<u8>, Error>;
            pub fn decrypt_with_config(
                receiver_sk: &[u8], msg: &[u8], aad: &[u8], config: &Config
            ) -> Result<Vec<u8>, Error>;
        }
    };
    expected.extend(api_block! {
        ecies_post_quantum::utils {
            pub fn generate_keypair(algorithm: AsymmetricAlgorithm) -> Result<(SecretKey, PublicKey), Error>;
            pub fn generate_seed() -> Result<Seed, Error>;
            pub fn keypair_from_seed(algorithm: AsymmetricAlgorithm, seed: &[u8; 64]) -> (SecretKey, PublicKey);
        }
    });
    expected.extend(api_block! {
        ecies_post_quantum {
            impl PublicKey {
                pub fn as_bytes(&self) -> &[u8];
                pub fn algorithm(&self) -> AsymmetricAlgorithm;
            }
            impl SecretKey {
                pub fn as_bytes(&self) -> &[u8];
                pub fn algorithm(&self) -> AsymmetricAlgorithm;
            }
            impl Seed {
                pub fn as_bytes(&self) -> &[u8; 64];
            }
        }
    });

    let expected: Vec<String> = expected.into_iter().map(normalized).collect();
    assert_eq!(readme_api_lines(), expected);
}
