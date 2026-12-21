//! The dispatch table: the product's type bytes and ALPN names (M4-Q2).
//!
//! This crate names no byte of its own; unsu passes Consul's (`rpc.md` §1, ADR-0015).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

/// What a first byte (or ALPN name) leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<R> {
    /// Hand the connection to the handler with this route.
    Serve(R),
    /// TLS upgrade, then dispatch again on the inner byte.
    Tls,
    /// Close the connection; the reason goes into the report.
    Refuse(&'static str),
}

/// First bytes and ALPN names to actions, built by the product.
#[derive(Debug, Clone)]
pub struct DispatchTable<R> {
    outer: BTreeMap<u8, Action<R>>,
    inner: BTreeMap<u8, Action<R>>,
    native_tls: Option<u8>,
    alpn: Vec<(Vec<u8>, Action<R>)>,
    plain_allowed: BTreeSet<u8>,
}

impl<R: Copy + Debug + Send + Sync + 'static> Default for DispatchTable<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: Copy + Debug + Send + Sync + 'static> DispatchTable<R> {
    /// An empty table: every byte is unknown.
    #[must_use]
    pub fn new() -> Self {
        Self {
            outer: BTreeMap::new(),
            inner: BTreeMap::new(),
            native_tls: None,
            alpn: Vec::new(),
            plain_allowed: BTreeSet::new(),
        }
    }

    /// The action for first byte `b` on the raw connection.
    #[must_use]
    pub fn byte(mut self, b: u8, action: Action<R>) -> Self {
        self.outer.insert(b, action);
        self
    }

    /// The action for inner byte `b` after a [`Action::Tls`] upgrade. An inner `Tls` is refused
    /// as TLS-in-TLS.
    #[must_use]
    pub fn inner(mut self, b: u8, action: Action<R>) -> Self {
        self.inner.insert(b, action);
        self
    }

    /// First byte that starts native TLS. It is not consumed: it begins the `ClientHello`. It
    /// takes precedence over a [`byte`](Self::byte) or [`inner`](Self::inner) entry for the same
    /// byte: on the raw connection it starts native TLS, inside TLS it is refused as TLS-in-TLS.
    #[must_use]
    pub fn native_tls(mut self, first_byte: u8) -> Self {
        self.native_tls = Some(first_byte);
        self
    }

    /// The action for a negotiated ALPN name on native TLS. A [`Action::Refuse`] name is still
    /// negotiated, so the close carries its reason (ADR-0015). A name given again keeps its place
    /// in the offered order and takes the new action.
    #[must_use]
    pub fn alpn(mut self, name: impl Into<Vec<u8>>, action: Action<R>) -> Self {
        let name = name.into();
        match self.alpn.iter_mut().find(|(n, _)| *n == name) {
            Some(row) => row.1 = action,
            None => self.alpn.push((name, action)),
        }
        self
    }

    /// A plain byte still served when TLS is required.
    #[must_use]
    pub fn plain_allowed_when_tls_required(mut self, b: u8) -> Self {
        self.plain_allowed.insert(b);
        self
    }

    pub(crate) fn outer(&self, b: u8) -> Option<Action<R>> {
        self.outer.get(&b).copied()
    }

    pub(crate) fn inner_action(&self, b: u8) -> Option<Action<R>> {
        self.inner.get(&b).copied()
    }

    pub(crate) fn alpn_action(&self, name: &[u8]) -> Option<Action<R>> {
        self.alpn.iter().find(|(n, _)| n == name).map(|(_, a)| *a)
    }

    pub(crate) fn alpn_names(&self) -> Vec<Vec<u8>> {
        self.alpn.iter().map(|(n, _)| n.clone()).collect()
    }

    pub(crate) fn is_native_tls(&self, b: u8) -> bool {
        self.native_tls == Some(b)
    }

    pub(crate) fn plain_allowed(&self, b: u8) -> bool {
        self.plain_allowed.contains(&b)
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, DispatchTable};

    // req: ARC-6
    #[test]
    fn alpn_name_given_twice_is_offered_once() {
        let t = DispatchTable::new()
            .alpn("a", Action::Serve(1))
            .alpn("b", Action::Serve(2))
            .alpn("a", Action::Serve(3));
        assert_eq!(t.alpn_names(), [b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(t.alpn_action(b"a"), Some(Action::Serve(3)));
    }
}
