//! Provider-neutral cryptography for the [`rtci`](https://docs.rs/rtci) sans-I/O WebRTC stack.
//!
//! The open traits in this crate ([`RTCCryptoProvider`], [`RTCCrypto`], [`RTCRandom`]) allow
//! applications to supply cryptography and randomness **per peer connection** without
//! registering process-global state. Built-in providers are selected with additive Cargo
//! features (`ring` via `rtci-ring`, or `aws-lc-rs` / `aws-lc-fips`), and applications can
//! plug in custom OpenSSL, HSM, or platform backends.
//!
//! # Architecture
//!
//! - [`RTCCryptoProvider`] & [`default_provider`] — Per-connection factory for AEAD, AES-CTR,
//!   HMAC, SHA, HKDF, ECDHE / post-quantum hybrid KEM (`X25519MLKEM768`, `SecP384r1MLKEM1024`),
//!   signing/verification, and CSPRNG operations.
//! - [`providers`] — Built-in provider implementations (`ring` and `aws-lc-rs` / FIPS 140-3).
//! - [`rfc6979`] — Deterministic ECDSA signing (RFC 6979 / RFC 8446 Appendix C.3, behind
//!   `ecdsa-rfc6979`).
//! - [`SecretVec`], [`on_erased_stack`], [`scrub_stack`], [`constant_time_eq`] — Secret-key
//!   memory hygiene and constant-time MAC/tag verification primitives.
//!
//! # Key Material & Erasure
//!
//! Every struct holding secret key material derives `Zeroize` and `ZeroizeOnDrop`, or holds
//! each secret in [`SecretVec`]; secret keys are drawn with [`RTCRandom::fill_secret`];
//! [`on_erased_stack`] runs key set-up and overwrites the stack it ran on, and [`scrub_stack`]
//! is the overwrite by itself. The RustCrypto primitives the built-in providers use (`aes`,
//! `ctr`, and the `sha1` of their HMAC-SHA1: the ring provider's, and the AWS-LC provider's on
//! SHA hardware outside FIPS mode) erase their key schedules and hash states when dropped, and
//! their keyed objects are used in place: an AES-CTR keystream runs over a reference to the
//! boxed schedule, an HMAC-SHA1 is computed in the boxed keyed object. `ring`'s own key objects
//! (AEAD, header-protection and HMAC keys) do not erase themselves, so the ring provider keeps
//! each in an allocation of its own and overwrites it after the drop (`docs/key-erasure.md`).
//! The ring provider's ML-KEM-768 (the `X25519MLKEM768` hybrid key exchange; `ring` has no
//! ML-KEM) is RustCrypto's `ml-kem`, whose decapsulation key erases itself when dropped.
//!
//! # Cargo Feature Flags
//!
//! Provider features are additive; when both `crypto-ring` and `crypto-aws-lc-rs` are enabled,
//! [`default_provider`] selects `ring`.
//!
//! | Feature | Default | Description |
//! | --- | --- | --- |
//! | `crypto-ring` | **Yes** | Built-in `rtci-ring` + RustCrypto ML-KEM provider |
//! | `crypto-aws-lc-rs` | No | Built-in AWS-LC (`aws-lc-rs`) provider |
//! | `crypto-aws-lc-fips` | No | FIPS 140-3 validated module boundary via `aws-lc-fips-sys` (implies `crypto-aws-lc-rs`) |
//! | `ecdsa-rfc6979` | No | Deterministic ECDSA (RFC 6979) via RustCrypto `p256`/`p384` |
//! | `openssl` | No | OpenSSL AES-CTR cipher backend for SRTP |
//! | `vendored-openssl` | No | Compiles and statically links a vendored OpenSSL (implies `openssl`) |
//! | `test-support` | No | Conformance suite (`conformance::assert_provider`) and test signers |
//! | `deterministic` | No | Seeded deterministic randomness for tests (`rtci_shared::random::Deterministic`) — **never enable in production** |
//!
//! # Quick Start
//!
//! Obtain the default provider and draw a zeroized secret key buffer:
//!
//! ```
//! # #[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use rtci_crypto::{SecretVec, default_provider};
//!
//! let provider = default_provider()?;
//! let mut key = SecretVec::new(vec![0u8; 32]);
//! provider.random().fill_secret(key.as_mut())?;
//! assert_eq!(key.len(), 32);
//! # Ok(())
//! # }
//! # #[cfg(not(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")))]
//! # fn main() {}
//! ```
//!
//! # See Also
//!
//! - [`rtci`](https://docs.rs/rtci) — Core sans-I/O WebRTC peer connection engine
//! - [`rtci-dtls`](https://docs.rs/rtci-dtls) — DTLS 1.3 & 1.2 transport using `RTCCryptoProvider`
//! - [`rtci-srtp`](https://docs.rs/rtci-srtp) — SRTP / SRTCP protection
//! - [`rtci-sframe`](https://docs.rs/rtci-sframe) — RFC 9605 SFrame end-to-end encryption
//! - [rtci.dev](https://rtci.dev) — Documentation site and security guides

#![warn(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]

mod algorithm;
mod erased_stack;
mod error;
mod hkdf;
#[cfg(feature = "openssl")]
mod openssl_ctr;
mod provider;
pub mod rfc6979;
mod rsa_pkcs1;
mod secret;
mod traits;

#[cfg(any(feature = "crypto-ring", feature = "crypto-aws-lc-rs"))]
mod common;
pub mod providers;

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod conformance;

/// Test signers the built-in providers do not offer. Not part of the supported API.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support;

/// Deterministic providers for fuzz targets. Gated behind `cfg(fuzzing)`; not part of the
/// supported API.
#[cfg(all(
    any(fuzzing, test),
    any(feature = "crypto-ring", feature = "crypto-aws-lc-rs")
))]
#[doc(hidden)]
pub mod fuzzing;

pub use algorithm::*;
pub use erased_stack::on_erased_stack;
pub use error::CryptoError;
pub use hkdf::{hkdf_expand, hkdf_expand_label, hkdf_extract};
#[cfg(feature = "openssl")]
pub use openssl_ctr::openssl_aes_ctr;
pub use provider::default_provider;
pub use rsa_pkcs1::{rsa_pkcs1_hash, verify_rsa_pkcs1_without_digest_parameters};
pub use secret::{SecretVec, scrub_stack};
#[doc(hidden)]
pub use secret::{record_stack_erasure, set_record_stack_erasure};
pub use traits::*;

/// Compares equal-length byte strings without data-dependent early exit.
#[must_use]
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    use subtle::ConstantTimeEq;

    left.len() == right.len() && bool::from(left.ct_eq(right))
}

const _: () = {
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    fn assert_dyn_compatible(
        _provider: &dyn RTCCryptoProvider,
        _crypto: &dyn RTCCrypto,
        _random: &dyn RTCRandom,
        _mac: &dyn Mac,
        _stream: &dyn StreamCipher,
        _aead: &dyn AeadCipher,
        _cbc: &dyn CbcCipher,
        _mask: &dyn HeaderMask,
        _exchange: &dyn ActiveKeyExchange,
        _signing_key: &dyn SigningKey,
    ) {
    }
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_is_redacted() {
        let secret = SecretVec::new(vec![1, 2, 3, 4]);
        let debug = format!("{secret:?}");
        assert!(debug.contains("REDACTED"));
        assert!(debug.contains("len: 4"));
        assert!(!debug.contains("1, 2, 3, 4"));
    }

    #[test]
    fn secret_into_bytes_is_explicit() {
        let secret = SecretVec::new(vec![1, 2, 3]);
        assert_eq!(secret.into_bytes(), vec![1, 2, 3]);
    }

    #[test]
    fn errors_have_provider_neutral_text() {
        assert_eq!(
            CryptoError::AuthenticationFailed.to_string(),
            "authentication failed"
        );
        assert_eq!(
            CryptoError::InvalidSignature.to_string(),
            "signature verification failed"
        );
    }

    #[test]
    fn constant_time_equality_checks_length_and_content() {
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"diff"));
        assert!(!constant_time_eq(b"same", b"same-longer"));
    }
}
