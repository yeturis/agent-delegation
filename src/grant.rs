use crate::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub issuer: String,
    pub id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalInvocation {
    pub server: String,
    pub tool: String,
    pub resource: String,
    pub arguments: Value,
}

impl CanonicalInvocation {
    pub fn canonical_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&serde_json::json!({
            "arguments": self.arguments,
            "resource": self.resource,
            "server": self.server,
            "tool": self.tool,
        }))
    }

    pub fn binding_hash(&self) -> Result<String, serde_json::Error> {
        Ok(sha256_hex(&self.canonical_json()?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityGrant {
    pub grant_id: String,
    pub parent_grant_id: Option<String>,
    pub principal: Identity,
    pub agent: Identity,
    pub approver: Identity,
    pub invocation: CanonicalInvocation,
    pub argument_hash: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revocation_epoch: u64,
    pub single_use: bool,
}

impl AuthorityGrant {
    pub fn approval_payload(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&serde_json::json!({
            "kind": "agent-delegation/approval/v1",
            "grant": self,
        }))
    }

    pub fn validate_binding(&self) -> bool {
        self.invocation
            .binding_hash()
            .is_ok_and(|hash| hash == self.argument_hash)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalEvidence {
    pub grant_id: String,
    pub approver: Identity,
    pub payload_hash: String,
    pub host_public_key: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub grant_id: String,
    pub decision: String,
    pub principal: Identity,
    pub agent: Identity,
    pub invocation_hash: String,
    pub checked_at: u64,
    pub host_public_key: String,
    pub signature: String,
}

impl Receipt {
    pub fn signing_payload(&self) -> Result<Vec<u8>, serde_json::Error> {
        let unsigned = serde_json::json!({
            "agent": self.agent,
            "checked_at": self.checked_at,
            "decision": self.decision,
            "grant_id": self.grant_id,
            "host_public_key": self.host_public_key,
            "invocation_hash": self.invocation_hash,
            "kind": "agent-delegation/receipt/v1",
            "principal": self.principal,
        });
        serde_json::to_vec(&unsigned)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    pub grant_id: String,
    pub parent_grant_id: Option<String>,
    pub principal: Identity,
    pub agent: Identity,
    pub approver: Identity,
    pub invocation: CanonicalInvocation,
    pub lifetime_seconds: u64,
    pub revocation_epoch: u64,
    pub single_use: bool,
}

impl GrantRequest {
    pub fn into_grant(self, now: u64) -> Result<AuthorityGrant, &'static str> {
        let expires_at = now
            .checked_add(self.lifetime_seconds)
            .ok_or("grant lifetime overflow")?;
        if self.lifetime_seconds == 0 {
            return Err("grant lifetime must be positive");
        }
        let argument_hash = self
            .invocation
            .binding_hash()
            .map_err(|_| "cannot hash invocation")?;
        if self.grant_id.trim().is_empty() {
            return Err("grant_id must not be empty");
        }
        Ok(AuthorityGrant {
            grant_id: self.grant_id,
            parent_grant_id: self.parent_grant_id,
            principal: self.principal,
            agent: self.agent,
            approver: self.approver,
            invocation: self.invocation,
            argument_hash,
            issued_at: now,
            expires_at,
            revocation_epoch: self.revocation_epoch,
            single_use: self.single_use,
        })
    }
}
