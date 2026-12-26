//! # TN governed data protocol
//!
//! TN carries encrypted data and its use contract in one signed envelope.
//! The Rust core owns policy selection, group encryption, governance AAD,
//! row hashing, signing, verification, selected opening, mutation, and release.
//!
//! Start with [`governed`]: supply a [`DeviceKey`], group cipher material,
//! and a contract; receive a verified object ready for transport or retention.
//! The reader exposes governance before application admission and selected
//! business plaintext. Mutable objects retain their policies; each release
//! binds a signed version to its causal inputs.
//!

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![warn(rust_2018_idioms)]
#![warn(clippy::pedantic)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::module_name_repetitions)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::missing_errors_doc)]
// Library code must not use `.unwrap()` — every fallible operation either
// returns a Result (via `?`) or uses `.expect("<documented invariant>")`.
// `cfg_attr(not(test))` keeps test modules (which freely use `.unwrap()`)
// out of scope.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod agents_policy;
pub mod canonical;
pub mod chain;
pub mod cipher;
pub mod config;
pub mod envelope;
pub mod error;
pub mod governed;
#[cfg(feature = "fs")]
pub mod identity;
pub mod indexing;
pub mod panic_guard;
pub mod pathutil;
pub mod providers;
#[cfg(feature = "fs")]
pub mod runtime;
pub mod sealed_object;
pub mod signing;
pub mod storage;
pub mod trust;

pub use error::{Error, Result};
pub use panic_guard::catch_panic;
pub use sealed_object::{GroupBlock, SealedValid};
pub use signing::{DeviceKey, PublicationSigner};
