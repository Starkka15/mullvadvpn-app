// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// This file incorporates work covered by the following copyright and
// permission notice:
//
//   Copyright (c) Mullvad VPN AB. All rights reserved.
//
// SPDX-License-Identifier: MPL-2.0

//! ChaCha20-Poly1305 AEAD backend, selected at compile time by the
//! `aws-lc-rs` and `ring` Cargo features. `aws-lc-rs` is the default
//! and takes precedence when both are enabled. At least one feature
//! must be enabled.
//!
//! Enabling both backends compiles and links `ring` for nothing.
//! Disable default features if you plan on using ring.

#[cfg(not(any(feature = "ring", feature = "aws-lc-rs", feature = "rustcrypto")))]
compile_error!(
    "gotatun requires at least one of the `ring`, `aws-lc-rs` or `rustcrypto` Cargo features to be enabled"
);

#[cfg(feature = "aws-lc-rs")]
pub use aws_lc_rs::{aead, error};

#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
pub use ring::{aead, error};

// Windows 10 Mobile port: neither `ring` nor `aws-lc-rs` builds for 32-bit ARM Windows
// (their assembly is written for other assemblers), so the `rustcrypto` feature provides the
// small part of their AEAD interface that this crate uses on top of the pure Rust
// `chacha20poly1305` crate, which is a dependency already.
#[cfg(all(
    feature = "rustcrypto",
    not(any(feature = "ring", feature = "aws-lc-rs"))
))]
pub use rustcrypto::{aead, error};

#[cfg(all(
    feature = "rustcrypto",
    not(any(feature = "ring", feature = "aws-lc-rs"))
))]
mod rustcrypto {
    pub mod error {
        /// An error with no further detail, like `ring::error::Unspecified`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct Unspecified;

        impl std::fmt::Display for Unspecified {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unspecified cryptography error")
            }
        }

        impl std::error::Error for Unspecified {}
    }

    pub mod aead {
        use super::error::Unspecified;
        use ::aead::{AeadInPlace, KeyInit};
        use chacha20poly1305::ChaCha20Poly1305;

        const TAG_LEN: usize = 16;

        /// An AEAD algorithm. Only ChaCha20-Poly1305 exists here.
        pub struct Algorithm(());

        pub static CHACHA20_POLY1305: Algorithm = Algorithm(());

        pub struct UnboundKey(ChaCha20Poly1305);

        impl UnboundKey {
            pub fn new(_algorithm: &'static Algorithm, key: &[u8]) -> Result<Self, Unspecified> {
                ChaCha20Poly1305::new_from_slice(key)
                    .map(Self)
                    .map_err(|_| Unspecified)
            }
        }

        pub struct LessSafeKey(ChaCha20Poly1305);

        pub struct Nonce([u8; 12]);

        impl Nonce {
            pub fn assume_unique_for_key(nonce: [u8; 12]) -> Self {
                Self(nonce)
            }
        }

        pub struct Aad<A>(A);

        impl<A: AsRef<[u8]>> From<A> for Aad<A> {
            fn from(aad: A) -> Self {
                Self(aad)
            }
        }

        pub struct Tag([u8; TAG_LEN]);

        impl AsRef<[u8]> for Tag {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl LessSafeKey {
            pub fn new(key: UnboundKey) -> Self {
                Self(key.0)
            }

            /// Encrypts `in_out` in place and returns the tag.
            pub fn seal_in_place_separate_tag<A: AsRef<[u8]>>(
                &self,
                nonce: Nonce,
                aad: Aad<A>,
                in_out: &mut [u8],
            ) -> Result<Tag, Unspecified> {
                self.0
                    .encrypt_in_place_detached(&nonce.0.into(), aad.0.as_ref(), in_out)
                    .map(|tag| Tag(tag.into()))
                    .map_err(|_| Unspecified)
            }

            /// Checks and decrypts `in_out` (ciphertext followed by its tag) in place and
            /// returns the plaintext part of it.
            pub fn open_in_place<'a, A: AsRef<[u8]>>(
                &self,
                nonce: Nonce,
                aad: Aad<A>,
                in_out: &'a mut [u8],
            ) -> Result<&'a mut [u8], Unspecified> {
                let text_len = in_out.len().checked_sub(TAG_LEN).ok_or(Unspecified)?;
                let (text, tag) = in_out.split_at_mut(text_len);
                self.0
                    .decrypt_in_place_detached(
                        &nonce.0.into(),
                        aad.0.as_ref(),
                        text,
                        ::aead::generic_array::GenericArray::from_slice(tag),
                    )
                    .map_err(|_| Unspecified)?;
                Ok(text)
            }
        }
    }
}
