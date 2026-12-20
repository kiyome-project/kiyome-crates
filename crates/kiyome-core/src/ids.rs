//! Injected ID generation (ARC-7).

use std::fmt::Debug;

use uuid::Uuid;

/// Generates unique identifiers.
pub trait IdGen: Send + Sync + Debug {
    /// Returns a new identifier.
    fn generate(&self) -> Uuid;
}

/// Random (version 4) UUIDs.
#[derive(Debug, Clone, Copy, Default)]
pub struct RandomIdGen;

impl IdGen for RandomIdGen {
    fn generate(&self) -> Uuid {
        Uuid::new_v4()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_ids_are_v4_and_unique() {
        let ids = RandomIdGen;
        let a = ids.generate();
        let b = ids.generate();
        assert_ne!(a, b);
        assert_eq!(a.get_version_num(), 4);
    }
}
