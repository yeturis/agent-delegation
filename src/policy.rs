use crate::{ApprovalEvidence, AuthorityGrant, CanonicalInvocation, Identity};
use std::io::Write;
use std::process::{Command, Stdio};

/// Optional policy integration. The boundary denies when an adapter errors or
/// returns false.
pub trait PolicyAdapter: Send + Sync {
    fn authorize(
        &self,
        grant: &AuthorityGrant,
        approval: &ApprovalEvidence,
        principal: &Identity,
        agent: &Identity,
        invocation: &CanonicalInvocation,
    ) -> bool;
}

#[derive(Clone, Debug)]
pub struct CommandPolicyAdapter {
    program: String,
    args: Vec<String>,
}

impl CommandPolicyAdapter {
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
        }
    }
}

impl PolicyAdapter for CommandPolicyAdapter {
    fn authorize(
        &self,
        grant: &AuthorityGrant,
        approval: &ApprovalEvidence,
        principal: &Identity,
        agent: &Identity,
        invocation: &CanonicalInvocation,
    ) -> bool {
        let input = match serde_json::to_vec(&serde_json::json!({
            "agent": agent,
            "approval": approval,
            "grant": grant,
            "invocation": invocation,
            "principal": principal,
        })) {
            Ok(input) => input,
            Err(_) => return false,
        };
        let Ok(mut child) = Command::new(&self.program)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            return false;
        };
        if stdin.write_all(&input).is_err() {
            let _ = child.kill();
            return false;
        }
        drop(stdin);
        let Ok(output) = child.wait_with_output() else {
            return false;
        };
        if !output.status.success() {
            return false;
        }
        serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .ok()
            .and_then(|value| value.get("allowed").and_then(serde_json::Value::as_bool))
            == Some(true)
    }
}
