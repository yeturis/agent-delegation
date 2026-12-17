//! Task-scoped delegation grants for agent tool calls.
//!
//! This crate is an authorization evidence and boundary layer. It is not an
//! identity provider and does not replace the host's existing policy system.

mod crypto;
mod grant;
mod policy;
mod state;

pub use crypto::{HostSigner, HostVerifier};
pub use grant::{
    ApprovalEvidence, AuthorityGrant, CanonicalInvocation, GrantRequest, Identity, Receipt,
};
pub use policy::{CommandPolicyAdapter, PolicyAdapter};
pub use state::{BoundaryService, DenialReason, PersistenceError, StoredState};

/// A successful boundary decision, including signed audit evidence.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Decision {
    pub allowed: bool,
    pub receipt: Receipt,
}
