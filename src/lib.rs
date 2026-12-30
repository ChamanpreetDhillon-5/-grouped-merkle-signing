//! Four signing strategies (S1 to S4) for Bulletproofs-based confidential records.

#[cfg(feature = "bls")]
pub mod bls;
pub mod merkle;
pub mod net;
#[cfg(feature = "openssl")]
pub mod openssl;
pub mod range;
pub mod sig;
pub mod strategy;
pub mod stack;
