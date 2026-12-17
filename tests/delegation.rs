use agent_delegation::{
    BoundaryService, CanonicalInvocation, DenialReason, GrantRequest, HostSigner, Identity,
    StoredState,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_PATH: AtomicU64 = AtomicU64::new(0);
const NOW: u64 = 1_700_000_000;

struct TestState {
    path: PathBuf,
}

impl TestState {
    fn new(name: &str) -> Self {
        let id = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-state")
            .join(format!("{name}-{}-{id}.json", std::process::id()));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create test directory");
        }
        let _ = fs::remove_file(&path);
        Self { path }
    }

    fn service(&self) -> BoundaryService {
        BoundaryService::open(&self.path, signer()).expect("open boundary service")
    }
}

impl Drop for TestState {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_file(self.path.with_extension("json.tmp"));
    }
}

fn signer() -> HostSigner {
    HostSigner::from_bytes(&[7; 32]).expect("valid test key")
}

fn identity(id: &str) -> Identity {
    Identity {
        issuer: "test-host".to_owned(),
        id: id.to_owned(),
    }
}

fn invocation() -> CanonicalInvocation {
    CanonicalInvocation {
        server: "storage".to_owned(),
        tool: "read_object".to_owned(),
        resource: "project://alpha/report.csv".to_owned(),
        arguments: serde_json::json!({"version": 3, "columns": ["date", "total"]}),
    }
}

fn request(id: &str) -> GrantRequest {
    GrantRequest {
        grant_id: id.to_owned(),
        parent_grant_id: None,
        principal: identity("user:42"),
        agent: identity("agent:research"),
        approver: identity("approver:security"),
        invocation: invocation(),
        lifetime_seconds: 60,
        revocation_epoch: 0,
        single_use: false,
    }
}

fn approve(test: &TestState, id: &str, single_use: bool) -> agent_delegation::AuthorityGrant {
    let mut input = request(id);
    input.single_use = single_use;
    let grant = input.into_grant(NOW).expect("make grant");
    test.service().approve(grant.clone(), NOW).expect("approve");
    grant
}

fn state(path: &Path) -> StoredState {
    serde_json::from_slice(&fs::read(path).expect("read state")).expect("parse state")
}

fn write_state(path: &Path, state: &StoredState) {
    fs::write(
        path,
        serde_json::to_vec_pretty(state).expect("encode state"),
    )
    .expect("write state");
}

#[test]
fn canonical_binding_is_independent_of_object_key_order() {
    let first = invocation();
    let second = CanonicalInvocation {
        arguments: serde_json::json!({"columns": ["date", "total"], "version": 3}),
        ..first.clone()
    };
    assert_eq!(
        first.binding_hash().expect("first hash"),
        second.binding_hash().expect("second hash")
    );
}

#[test]
fn expired_grant_is_denied() {
    let test = TestState::new("expiry");
    let grant = approve(&test, "expiry", false);
    let result = test.service().authorize(
        &grant.grant_id,
        &grant.principal,
        &grant.agent,
        &grant.invocation,
        NOW + 60,
    );
    assert_eq!(result.unwrap_err(), DenialReason::Expired);
}

#[test]
fn grant_and_epoch_revocation_are_denied() {
    let test = TestState::new("revocation");
    let grant = approve(&test, "revocation", false);
    let mut service = test.service();
    service.revoke_grant("revocation").expect("revoke grant");
    assert_eq!(
        service
            .authorize(
                &grant.grant_id,
                &grant.principal,
                &grant.agent,
                &grant.invocation,
                NOW + 1,
            )
            .unwrap_err(),
        DenialReason::Revoked
    );

    service.advance_revocation_epoch(1).expect("advance epoch");
    let mut new_service = test.service();
    let newer = GrantRequest {
        revocation_epoch: 1,
        grant_id: "epoch-new".to_owned(),
        ..request("epoch-new")
    }
    .into_grant(NOW + 1)
    .expect("new grant");
    new_service
        .approve(newer.clone(), NOW + 1)
        .expect("approve");
    assert!(
        new_service
            .authorize(
                &newer.grant_id,
                &newer.principal,
                &newer.agent,
                &newer.invocation,
                NOW + 2,
            )
            .expect("new epoch allowed")
            .allowed
    );
}

#[test]
fn changed_argument_is_denied() {
    let test = TestState::new("mutation");
    let grant = approve(&test, "mutation", false);
    let changed = CanonicalInvocation {
        arguments: serde_json::json!({"version": 4}),
        ..grant.invocation.clone()
    };
    assert_eq!(
        test.service()
            .authorize(
                &grant.grant_id,
                &grant.principal,
                &grant.agent,
                &changed,
                NOW + 1,
            )
            .unwrap_err(),
        DenialReason::ArgumentMutation
    );
}

#[test]
fn single_use_grant_is_consumed_once_with_signed_receipt() {
    let test = TestState::new("consume");
    let grant = approve(&test, "consume", true);
    let first = test
        .service()
        .authorize(
            &grant.grant_id,
            &grant.principal,
            &grant.agent,
            &grant.invocation,
            NOW + 1,
        )
        .expect("first use");
    assert!(!first.receipt.signature.is_empty());
    assert_eq!(first.receipt.decision, "allow");
    assert_eq!(
        test.service()
            .authorize(
                &grant.grant_id,
                &grant.principal,
                &grant.agent,
                &grant.invocation,
                NOW + 2,
            )
            .unwrap_err(),
        DenialReason::AlreadyConsumed
    );
}

#[test]
fn repeated_non_single_use_grant_is_allowed() {
    let test = TestState::new("repeat");
    let grant = approve(&test, "repeat", false);
    for checked_at in [NOW + 1, NOW + 2] {
        test.service()
            .authorize(
                &grant.grant_id,
                &grant.principal,
                &grant.agent,
                &grant.invocation,
                checked_at,
            )
            .expect("repeat use");
    }
}

#[test]
fn child_cannot_exceed_parent_lifetime_or_single_use_constraint() {
    let test = TestState::new("attenuation");
    let parent = approve(&test, "parent", true);
    let mut child_request = request("child");
    child_request.parent_grant_id = Some(parent.grant_id.clone());
    child_request.single_use = true;
    child_request.lifetime_seconds = 61;
    let too_long = child_request.into_grant(NOW).expect("grant");
    assert_eq!(
        test.service().approve(too_long, NOW).unwrap_err(),
        DenialReason::ParentAttenuationViolation
    );

    let mut downgrade_request = request("child-downgrade");
    downgrade_request.parent_grant_id = Some(parent.grant_id.clone());
    downgrade_request.single_use = false;
    let downgraded = downgrade_request.into_grant(NOW).expect("grant");
    assert_eq!(
        test.service().approve(downgraded, NOW).unwrap_err(),
        DenialReason::ParentAttenuationViolation
    );

    let mut valid_request = request("child-valid");
    valid_request.parent_grant_id = Some(parent.grant_id);
    valid_request.single_use = true;
    valid_request.lifetime_seconds = 30;
    let child = valid_request.into_grant(NOW).expect("grant");
    let mut service = test.service();
    service
        .approve(child.clone(), NOW)
        .expect("attenuated child");
    service
        .authorize(
            &child.grant_id,
            &child.principal,
            &child.agent,
            &child.invocation,
            NOW + 1,
        )
        .expect("authorize child");
}

#[test]
fn missing_approval_fails_closed() {
    let test = TestState::new("missing-approval");
    let grant = approve(&test, "missing-approval", false);
    let mut persisted = state(&test.path);
    persisted.approvals.remove(&grant.grant_id);
    write_state(&test.path, &persisted);
    assert_eq!(
        test.service()
            .authorize(
                &grant.grant_id,
                &grant.principal,
                &grant.agent,
                &grant.invocation,
                NOW + 1,
            )
            .unwrap_err(),
        DenialReason::MissingApproval
    );
}

#[test]
fn invalid_approval_signature_fails_closed() {
    let test = TestState::new("invalid-approval");
    let grant = approve(&test, "invalid-approval", false);
    let mut persisted = state(&test.path);
    persisted
        .approvals
        .get_mut(&grant.grant_id)
        .expect("approval")
        .signature = "00".repeat(64);
    write_state(&test.path, &persisted);
    assert_eq!(
        test.service()
            .authorize(
                &grant.grant_id,
                &grant.principal,
                &grant.agent,
                &grant.invocation,
                NOW + 1,
            )
            .unwrap_err(),
        DenialReason::InvalidApproval
    );
}

#[test]
fn mismatched_identity_and_invalid_binding_are_denied() {
    let test = TestState::new("identity-binding");
    let grant = approve(&test, "identity-binding", false);
    assert_eq!(
        test.service()
            .authorize(
                &grant.grant_id,
                &identity("user:other"),
                &grant.agent,
                &grant.invocation,
                NOW + 1,
            )
            .unwrap_err(),
        DenialReason::IdentityMismatch
    );

    let mut persisted = state(&test.path);
    persisted
        .grants
        .get_mut(&grant.grant_id)
        .expect("grant")
        .argument_hash = "wrong".to_owned();
    write_state(&test.path, &persisted);
    assert_eq!(
        test.service()
            .authorize(
                &grant.grant_id,
                &grant.principal,
                &grant.agent,
                &grant.invocation,
                NOW + 1,
            )
            .unwrap_err(),
        DenialReason::InvalidBinding
    );
}

#[test]
fn two_open_services_cannot_consume_the_same_single_use_grant() {
    let test = TestState::new("concurrent");
    let grant = approve(&test, "concurrent", true);
    let mut first = test.service();
    let mut second = test.service();
    first
        .authorize(
            &grant.grant_id,
            &grant.principal,
            &grant.agent,
            &grant.invocation,
            NOW + 1,
        )
        .unwrap();
    assert_eq!(
        second
            .authorize(
                &grant.grant_id,
                &grant.principal,
                &grant.agent,
                &grant.invocation,
                NOW + 2
            )
            .unwrap_err(),
        DenialReason::AlreadyConsumed
    );
}

#[test]
fn revoked_parent_denies_child_and_single_use_parent_blocks_siblings() {
    let test = TestState::new("parent-chain");
    let parent = approve(&test, "parent-chain", true);
    let mut child_request = request("child-one");
    child_request.parent_grant_id = Some(parent.grant_id.clone());
    child_request.single_use = true;
    let child = child_request.into_grant(NOW).unwrap();
    let mut service = test.service();
    service.approve(child.clone(), NOW).unwrap();
    service
        .authorize(
            &child.grant_id,
            &child.principal,
            &child.agent,
            &child.invocation,
            NOW + 1,
        )
        .unwrap();
    let mut sibling_request = request("child-two");
    sibling_request.parent_grant_id = Some(parent.grant_id.clone());
    sibling_request.single_use = true;
    let sibling = sibling_request.into_grant(NOW).unwrap();
    assert_eq!(
        service.approve(sibling, NOW).unwrap_err(),
        DenialReason::AlreadyConsumed
    );
    service.revoke_grant(&parent.grant_id).unwrap();
    assert_eq!(
        service
            .authorize(
                &child.grant_id,
                &child.principal,
                &child.agent,
                &child.invocation,
                NOW + 2
            )
            .unwrap_err(),
        DenialReason::Revoked
    );
}
