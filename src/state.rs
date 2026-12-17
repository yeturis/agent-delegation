use crate::crypto::sha256_hex;
use crate::{
    ApprovalEvidence, AuthorityGrant, CanonicalInvocation, Decision, HostSigner, HostVerifier,
    Identity, PolicyAdapter, Receipt,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredState {
    pub version: u32,
    pub revocation_epoch: u64,
    pub grants: HashMap<String, AuthorityGrant>,
    pub approvals: HashMap<String, ApprovalEvidence>,
    #[serde(default)]
    pub consumed: HashSet<String>,
    #[serde(default)]
    pub receipts: Vec<Receipt>,
    #[serde(default)]
    pub revoked_grants: HashSet<String>,
}

impl Default for StoredState {
    fn default() -> Self {
        Self {
            version: 1,
            revocation_epoch: 0,
            grants: HashMap::new(),
            approvals: HashMap::new(),
            consumed: HashSet::new(),
            receipts: Vec::new(),
            revoked_grants: HashSet::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenialReason {
    UnknownGrant,
    MissingApproval,
    InvalidApproval,
    InvalidBinding,
    IdentityMismatch,
    ArgumentMutation,
    Expired,
    NotYetValid,
    Revoked,
    AlreadyConsumed,
    ParentMissing,
    ParentAttenuationViolation,
    PolicyDenied,
    InvalidState,
}

impl fmt::Display for DenialReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnknownGrant => "unknown grant",
            Self::MissingApproval => "missing approval",
            Self::InvalidApproval => "invalid approval",
            Self::InvalidBinding => "invalid grant binding",
            Self::IdentityMismatch => "principal or agent mismatch",
            Self::ArgumentMutation => "tool, server, resource, or arguments changed",
            Self::Expired => "grant expired",
            Self::NotYetValid => "grant is not yet valid",
            Self::Revoked => "grant revoked",
            Self::AlreadyConsumed => "single-use grant already consumed",
            Self::ParentMissing => "parent grant missing",
            Self::ParentAttenuationViolation => "child grant exceeds parent authority",
            Self::PolicyDenied => "optional policy adapter denied authorization",
            Self::InvalidState => "invalid persisted state",
        })
    }
}

impl std::error::Error for DenialReason {}

#[derive(Debug)]
pub enum PersistenceError {
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "state I/O failed: {error}"),
            Self::Json(error) => write!(formatter, "state JSON failed: {error}"),
        }
    }
}

impl std::error::Error for PersistenceError {}

pub struct BoundaryService {
    path: PathBuf,
    state: StoredState,
    signer: HostSigner,
    policy: Option<Box<dyn PolicyAdapter>>,
}

impl BoundaryService {
    pub fn open(path: impl Into<PathBuf>, signer: HostSigner) -> Result<Self, PersistenceError> {
        let path = path.into();
        let state = if path.exists() {
            let bytes = fs::read(&path).map_err(PersistenceError::Io)?;
            serde_json::from_slice(&bytes).map_err(PersistenceError::Json)?
        } else {
            StoredState::default()
        };
        Ok(Self {
            path,
            state,
            signer,
            policy: None,
        })
    }

    pub fn with_policy(mut self, policy: Box<dyn PolicyAdapter>) -> Self {
        self.policy = Some(policy);
        self
    }

    pub fn state(&self) -> &StoredState {
        &self.state
    }

    pub fn approve(
        &mut self,
        grant: AuthorityGrant,
        now: u64,
    ) -> Result<ApprovalEvidence, DenialReason> {
        let _lock = StateLock::acquire(&self.path).map_err(|_| DenialReason::InvalidState)?;
        self.reload().map_err(|_| DenialReason::InvalidState)?;
        self.validate_grant_for_storage(&grant, now)?;
        if self.state.grants.contains_key(&grant.grant_id) {
            return Err(DenialReason::InvalidState);
        }
        let payload = grant
            .approval_payload()
            .map_err(|_| DenialReason::InvalidBinding)?;
        let evidence = ApprovalEvidence {
            grant_id: grant.grant_id.clone(),
            approver: grant.approver.clone(),
            payload_hash: sha256_hex(&payload),
            host_public_key: self.signer.public_hex(),
            signature: self.signer.sign(&payload),
        };
        self.state.grants.insert(grant.grant_id.clone(), grant);
        self.state
            .approvals
            .insert(evidence.grant_id.clone(), evidence.clone());
        self.save_and_fail_closed()
            .map_err(|_| DenialReason::InvalidState)?;
        Ok(evidence)
    }

    pub fn authorize(
        &mut self,
        grant_id: &str,
        principal: &Identity,
        agent: &Identity,
        invocation: &CanonicalInvocation,
        now: u64,
    ) -> Result<Decision, DenialReason> {
        let _lock = StateLock::acquire(&self.path).map_err(|_| DenialReason::InvalidState)?;
        self.reload().map_err(|_| DenialReason::InvalidState)?;
        let grant = self
            .state
            .grants
            .get(grant_id)
            .cloned()
            .ok_or(DenialReason::UnknownGrant)?;
        let approval = self
            .state
            .approvals
            .get(grant_id)
            .cloned()
            .ok_or(DenialReason::MissingApproval)?;
        let ancestors =
            self.verify_authority(&grant, &approval, principal, agent, invocation, now)?;

        if let Some(policy) = &self.policy
            && !policy.authorize(&grant, &approval, principal, agent, invocation)
        {
            return Err(DenialReason::PolicyDenied);
        }

        let mut consume = ancestors;
        if grant.single_use {
            consume.push(grant_id.to_owned());
        }
        if consume.iter().any(|id| self.state.consumed.contains(id)) {
            return Err(DenialReason::AlreadyConsumed);
        }
        self.state.consumed.extend(consume);
        let invocation_hash = invocation
            .binding_hash()
            .map_err(|_| DenialReason::InvalidBinding)?;
        let mut receipt = Receipt {
            grant_id: grant.grant_id,
            decision: "allow".to_owned(),
            principal: principal.clone(),
            agent: agent.clone(),
            invocation_hash,
            checked_at: now,
            host_public_key: self.signer.public_hex(),
            signature: String::new(),
        };
        receipt.signature = self.signer.sign(
            &receipt
                .signing_payload()
                .map_err(|_| DenialReason::InvalidState)?,
        );
        self.state.receipts.push(receipt.clone());
        self.save_and_fail_closed()
            .map_err(|_| DenialReason::InvalidState)?;
        Ok(Decision {
            allowed: true,
            receipt,
        })
    }

    pub fn revoke_grant(&mut self, grant_id: &str) -> Result<(), DenialReason> {
        let _lock = StateLock::acquire(&self.path).map_err(|_| DenialReason::InvalidState)?;
        self.reload().map_err(|_| DenialReason::InvalidState)?;
        if !self.state.grants.contains_key(grant_id) {
            return Err(DenialReason::UnknownGrant);
        }
        self.state.revoked_grants.insert(grant_id.to_owned());
        self.save_and_fail_closed()
            .map_err(|_| DenialReason::InvalidState)
    }

    pub fn advance_revocation_epoch(&mut self, epoch: u64) -> Result<(), DenialReason> {
        let _lock = StateLock::acquire(&self.path).map_err(|_| DenialReason::InvalidState)?;
        self.reload().map_err(|_| DenialReason::InvalidState)?;
        if epoch < self.state.revocation_epoch {
            return Err(DenialReason::InvalidState);
        }
        self.state.revocation_epoch = epoch;
        self.save_and_fail_closed()
            .map_err(|_| DenialReason::InvalidState)
    }

    fn verify_authority(
        &self,
        grant: &AuthorityGrant,
        approval: &ApprovalEvidence,
        principal: &Identity,
        agent: &Identity,
        invocation: &CanonicalInvocation,
        now: u64,
    ) -> Result<Vec<String>, DenialReason> {
        if !grant.validate_binding() {
            return Err(DenialReason::InvalidBinding);
        }
        if principal != &grant.principal || agent != &grant.agent {
            return Err(DenialReason::IdentityMismatch);
        }
        if invocation != &grant.invocation
            || invocation
                .binding_hash()
                .map_err(|_| DenialReason::InvalidBinding)?
                != grant.argument_hash
        {
            return Err(DenialReason::ArgumentMutation);
        }
        if now < grant.issued_at {
            return Err(DenialReason::NotYetValid);
        }
        if now >= grant.expires_at {
            return Err(DenialReason::Expired);
        }
        if grant.revocation_epoch != self.state.revocation_epoch
            || self.state.revoked_grants.contains(&grant.grant_id)
        {
            return Err(DenialReason::Revoked);
        }
        let ancestors = self.parent_chain(grant, now)?;
        if grant.single_use && self.state.consumed.contains(&grant.grant_id) {
            return Err(DenialReason::AlreadyConsumed);
        }
        self.verify_approval(grant, approval)?;
        Ok(ancestors)
    }

    fn verify_approval(
        &self,
        grant: &AuthorityGrant,
        approval: &ApprovalEvidence,
    ) -> Result<(), DenialReason> {
        if approval.grant_id != grant.grant_id
            || approval.approver != grant.approver
            || approval.host_public_key != self.signer.public_hex()
        {
            return Err(DenialReason::InvalidApproval);
        }
        let payload = grant
            .approval_payload()
            .map_err(|_| DenialReason::InvalidApproval)?;
        if approval.payload_hash != sha256_hex(&payload) {
            return Err(DenialReason::InvalidApproval);
        }
        let verifier = HostVerifier::from_hex(&approval.host_public_key)
            .map_err(|_| DenialReason::InvalidApproval)?;
        verifier
            .verify(&payload, &approval.signature)
            .map_err(|_| DenialReason::InvalidApproval)
    }

    fn validate_grant_for_storage(
        &self,
        grant: &AuthorityGrant,
        now: u64,
    ) -> Result<(), DenialReason> {
        if !grant.validate_binding()
            || grant.grant_id.trim().is_empty()
            || grant.expires_at <= grant.issued_at
            || now >= grant.expires_at
            || grant.revocation_epoch != self.state.revocation_epoch
        {
            return Err(DenialReason::InvalidState);
        }
        if let Some(parent_id) = &grant.parent_grant_id {
            let parent = self
                .state
                .grants
                .get(parent_id)
                .ok_or(DenialReason::ParentMissing)?;
            let parent_approval = self
                .state
                .approvals
                .get(parent_id)
                .ok_or(DenialReason::MissingApproval)?;
            self.verify_approval(parent, parent_approval)?;
            if !is_attenuation(parent, grant, now) {
                return Err(DenialReason::ParentAttenuationViolation);
            }
            self.parent_chain(grant, now)?;
        }
        Ok(())
    }

    fn save_and_fail_closed(&self) -> Result<(), PersistenceError> {
        let serialized = serde_json::to_vec_pretty(&self.state).map_err(PersistenceError::Json)?;
        save_atomic(&self.path, &serialized)
    }

    fn reload(&mut self) -> Result<(), PersistenceError> {
        if self.path.exists() {
            let bytes = fs::read(&self.path).map_err(PersistenceError::Io)?;
            self.state = serde_json::from_slice(&bytes).map_err(PersistenceError::Json)?;
        }
        Ok(())
    }

    fn parent_chain(&self, grant: &AuthorityGrant, now: u64) -> Result<Vec<String>, DenialReason> {
        let mut seen = HashSet::from([grant.grant_id.clone()]);
        let mut current = grant;
        let mut single_use = Vec::new();
        while let Some(parent_id) = &current.parent_grant_id {
            if !seen.insert(parent_id.clone()) {
                return Err(DenialReason::InvalidState);
            }
            let parent = self
                .state
                .grants
                .get(parent_id)
                .ok_or(DenialReason::ParentMissing)?;
            if !is_attenuation(parent, current, now) {
                return Err(DenialReason::ParentAttenuationViolation);
            }
            if self.state.revoked_grants.contains(parent_id)
                || parent.revocation_epoch != self.state.revocation_epoch
            {
                return Err(DenialReason::Revoked);
            }
            if parent.single_use && self.state.consumed.contains(parent_id) {
                return Err(DenialReason::AlreadyConsumed);
            }
            let approval = self
                .state
                .approvals
                .get(parent_id)
                .ok_or(DenialReason::MissingApproval)?;
            self.verify_approval(parent, approval)?;
            if parent.single_use {
                single_use.push(parent_id.clone());
            }
            current = parent;
        }
        Ok(single_use)
    }
}

struct StateLock(PathBuf);

impl StateLock {
    fn acquire(path: &Path) -> Result<Self, PersistenceError> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(PersistenceError::Io)?;
        }
        let mut lock = path.as_os_str().to_os_string();
        lock.push(".lock");
        let lock = PathBuf::from(lock);
        fs::create_dir(&lock).map_err(PersistenceError::Io)?;
        Ok(Self(lock))
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

fn is_attenuation(parent: &AuthorityGrant, child: &AuthorityGrant, now: u64) -> bool {
    parent.principal == child.principal
        && parent.agent == child.agent
        && parent.invocation == child.invocation
        && parent.argument_hash == child.argument_hash
        && parent.expires_at > now
        && child.issued_at >= parent.issued_at
        && child.expires_at <= parent.expires_at
        && child.revocation_epoch >= parent.revocation_epoch
        && (!parent.single_use || child.single_use)
}

fn save_atomic(path: &Path, bytes: &[u8]) -> Result<(), PersistenceError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(PersistenceError::Io)?;
    }
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, bytes).map_err(PersistenceError::Io)?;
    replace_atomic(&temporary, path)
}

#[cfg(not(windows))]
fn replace_atomic(from: &Path, to: &Path) -> Result<(), PersistenceError> {
    fs::rename(from, to).map_err(PersistenceError::Io)
}

#[cfg(windows)]
fn replace_atomic(from: &Path, to: &Path) -> Result<(), PersistenceError> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    }
    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }
    let from = wide(from);
    let to = wide(to);
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 1 | 8) } == 0 {
        return Err(PersistenceError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}
