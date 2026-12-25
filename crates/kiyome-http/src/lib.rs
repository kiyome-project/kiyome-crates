//! HTTP helpers that the products' `/v1` APIs share: pure functions over bytes and text, without a
//! web framework.
//!
//! - [`indent`]: the body of a `?pretty` answer.
//! - [`negotiate`] and [`Coding`]: compressed answers.
//! - [`gojson`]: request bodies as Go's JSON decoder reads them, with its error texts.

mod coding;
pub mod gojson;
mod indent;

pub use coding::{Coding, negotiate};
pub use indent::indent;
