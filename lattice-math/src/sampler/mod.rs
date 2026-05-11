//! Samplers — uniform / ternary / centered-binomial (Gaussian approximation).
//!
//! ⚠️ σ ≈ √(η/2) for CBD(η). Used as BFV error distribution.
//! - CBD(20) → σ ≈ 3.16, close to HE Standard σ=3.19.
//! - True discrete Gaussian via CDT 는 future work (FACCT 등).

pub mod cbd;
pub mod ternary;
pub mod uniform;

pub use cbd::sample_cbd_poly;
pub use ternary::sample_ternary_hw;
pub use uniform::sample_uniform_poly;
