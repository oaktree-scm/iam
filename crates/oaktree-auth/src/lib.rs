pub mod accounts;
pub mod apps;
pub mod audit;
pub mod clock;
pub mod dpop;
pub mod engine;
mod keys;
pub mod oidc;
pub mod permissions;
pub mod permit;
pub mod rate_limit;
pub mod secret_scan;
pub mod standing;
pub mod token;

pub use accounts::{
    Account, AccountKey, AccountKind, DeviceLoginStarted, KeyProof, active_account, add_account_key,
    approve_device_login, check_proof, check_sign_in, consume_once, find_device_login,
    finish_device_login, list_accounts, load_account, save_account, start_device_login,
    sweep_expired,
};
pub use apps::{
    APPS, App, Installation, LONGEST_INSTALLATION_TOKEN, delete_app, delete_installation,
    list_installations, load_app, load_installation, prove_installation, save_app,
    save_installation,
};
pub use audit::{
    AuditEntry, AuditRecord, AuditSeal, AuditVerification, DenialLog, audit_permit, read_audit,
    seal_audit_logs, verify_audit_log, write_audit,
};
pub use clock::{Ttl, unix_seconds};
pub use dpop::{DpopProof, ProofKey, ProofKeyRequest};
pub use engine::{
    AgentSpec, AuthEngine, Binding, Caller, Delegation, IssuedToken, NewToken, Presented,
    TOKEN_RECORDS, TokenRecord, account_key_name, require_signature,
};
pub use keys::{add_key_set, change_root_key, open_key_ring, refresh_key_ring};
pub use oidc::{
    FederationPolicy, Issuer, WorkloadClaims, WorkloadIdentity, delete_policy, issue_workload_jwt,
    link_account, linked_account, list_policies, load_issuer, load_policy, save_issuer, save_policy,
    verify_external_jwt,
};
pub use permissions::*;
pub use permit::{
    AccountScope, Directory, Grant, Granted, Identity, OrgName, OrgRef, Permit, PlatformScope,
    RepoName, RepoRef, Scope, TokenScope,
};
pub use rate_limit::{GcraConfig, GcraRateLimiter, RateDecision};
pub use secret_scan::{FoundSecret, SecretSearch};
pub use standing::StandingOrder;
pub use token::{
    AgentPassport, CapabilityToken, JobIdentity, Narrow, Narrowing, Subject, TOKEN_PREFIX,
    TokenClaims, random_id,
};

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error(transparent)]
    Api(#[from] oaktree_api::ApiError),
    #[error(transparent)]
    Storage(#[from] oaktree_storage::StorageError),
    #[error(transparent)]
    Crypto(#[from] oaktree_crypto::CryptoError),
    #[error(transparent)]
    Core(#[from] oaktree_core::CoreError),
    #[error("could not read stored data: {0}")]
    Json(#[from] serde_json::Error),
    #[error("sign in first: no token was sent")]
    MissingToken,
    #[error("the token is malformed or was not issued here")]
    MalformedToken,
    #[error("the token has expired; sign in again")]
    TokenExpired,
    #[error("the token was revoked; sign in again")]
    TokenRevoked,
    #[error("the proof of key possession was rejected: {0}")]
    DpopInvalid(String),
    #[error("the identity token was rejected: {0}")]
    OidcInvalid(String),
    #[error("nothing was saved, because {0}")]
    SecretLeakBlocked(String),
    #[error("no active account named '{0}'")]
    InvalidPrincipal(String),
    #[error("cannot create that token: {0}")]
    InvalidAttenuation(String),
    #[error("you need '{required}' on {scope}")]
    PermissionDenied { required: String, scope: String },
    #[error("{0} does not exist, or you can't see it")]
    NotVisible(String),
    #[error("'{0}' is outside the paths you may change")]
    PathScopeViolation(String),
    #[error("could not confirm that this was signed by '{0}'")]
    ImpersonationBlocked(String),
    #[error("not allowed: {0}")]
    Blocked(String),
    #[error("{0}")]
    Refused(String),
    #[error("too many requests; try again in {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },
    #[error("too many failed sign-ins from this address; wait a moment")]
    Quarantined,
    #[error("the audit log was altered at entry {seq}: {reason}")]
    AuditTampered { seq: u64, reason: String },
}
