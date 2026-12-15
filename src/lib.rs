//! AuthAction JWT verification SDK for Rust.
//!
//! # Quick start
//!
//! ```rust,no_run
//! use authaction::Verifier;
//!
//! #[tokio::main]
//! async fn main() {
//!     let verifier = Verifier::new("myapp.eu.authaction.com", "https://api.myapp.com");
//!
//!     match verifier.verify_token("your.jwt.token").await {
//!         Ok(claims) => println!("sub: {}", claims.sub),
//!         Err(e)     => eprintln!("invalid: {e}"),
//!     }
//! }
//! ```

pub mod error;
pub mod hosted_mcp;
pub mod verifier;

#[cfg(feature = "login-bridge")]
pub mod login_bridge;

#[cfg(feature = "actix")]
pub mod actix;

pub use error::AuthActionError;
pub use verifier::{Claims, Verifier};
