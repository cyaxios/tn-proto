use crate::governed::GovernedObject;
use crate::runtime::ObjectRegisters;
use crate::Result;
use std::sync::Arc;

#[derive(Clone)]
/// Detached metadata and exact signed publication available to a register.
pub struct RegisterEvent {
    /// Publication action: create or release.
    pub action: String,
    /// Exact signed publication, including its original wire bytes.
    pub publication: GovernedObject,
    /// Operation recorded for this publication.
    pub purpose: String,
    /// Resolved destination or audience for release.
    pub destination: String,
    /// Content references of every carried contract.
    pub policy_refs: Vec<String>,
}
/// Record a completed signed publication; failures remain on the working object.
pub trait RegisterProvider: Send + Sync {
    /// Record the exact completed publication with its action and contract references.
    fn record(&self, event: &RegisterEvent) -> Result<()>;
}

/// Native signed log or an external observer of signed publications.
#[derive(Clone)]
pub enum RegisterTarget {
    /// TN signs and appends entries to the configured files.
    Files(ObjectRegisters),
    /// A plugin receives the signed publication and metadata only.
    Provider(Arc<dyn RegisterProvider>),
}
