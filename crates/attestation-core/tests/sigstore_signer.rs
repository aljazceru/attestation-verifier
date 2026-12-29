//! The signer check must fail when the leaf certificate names no OIDC issuer
//! or no source repository at all, not only when it names a wrong one.

use attestation_core::sigstore::{
    appraise_signer, Finding, Policy, Signer, GITHUB_OIDC_ISSUER, INTOTO_PAYLOAD_TYPE,
    INTOTO_STATEMENT_TYPE,
};

const REPO: &str = "example-org/example-repo";

fn policy() -> Policy<'static> {
    Policy {
        issuer: GITHUB_OIDC_ISSUER,
        repository: REPO,
        workflow: None,
        reference: None,
        require_tag: true,
        payload_type: INTOTO_PAYLOAD_TYPE,
        statement_type: INTOTO_STATEMENT_TYPE,
        predicate_type: None,
        subject_sha256: None,
    }
}

fn good_signer() -> Signer {
    Signer {
        issuers: vec![GITHUB_OIDC_ISSUER.to_string()],
        repositories: vec![REPO.to_string()],
        workflow_ref: "refs/tags/v1.0.0".to_string(),
        workflow_sha: None,
        workflow_name: None,
        workflow_trigger: None,
        identities: vec![format!(
            "https://github.com/{REPO}/.github/workflows/release.yml@refs/tags/v1.0.0"
        )],
    }
}

#[test]
fn sigstore_accepts_a_signer_that_names_issuer_and_repository() {
    assert_eq!(
        appraise_signer(&good_signer(), &policy()),
        Vec::<Finding>::new()
    );
}

#[test]
fn sigstore_rejects_a_signer_with_no_issuer() {
    let mut signer = good_signer();
    signer.issuers.clear();
    assert!(appraise_signer(&signer, &policy()).contains(&Finding::IssuerMismatch));
}

#[test]
fn sigstore_rejects_a_signer_with_no_repository() {
    let mut signer = good_signer();
    signer.repositories.clear();
    assert!(appraise_signer(&signer, &policy()).contains(&Finding::RepositoryMismatch));
}
