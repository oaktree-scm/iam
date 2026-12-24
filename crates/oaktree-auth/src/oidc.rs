use crate::AuthError;
use crate::accounts::consume_once;
use crate::clock::{Ttl, unix_seconds};
use crate::engine::{AuthEngine, IssuedToken, NewToken};
use crate::permissions::Permissions;
use crate::token::{Narrowing, Subject, random_id};
use globset::Glob;
use oaktree_core::RepoPath;
use oaktree_crypto::{HashDomain, JwkSet, JwtSigner, hash_chunks, verify_jwt};
use oaktree_storage::{StorageError, Transaction};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const POLICIES: &str = "sys.oidc_policies";
const ISSUERS: &str = "sys.oidc_issuers";
const IDENTITIES: &str = "sys.sso_identities";
const LONGEST_WORKLOAD_TOKEN: Ttl = Ttl::minutes(60);
const CLOCK_LEEWAY_SECONDS: i64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WorkloadClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub jti: String,
    pub org: String,
    pub repo: String,
    pub repo_id: String,
    #[serde(rename = "ref")]
    pub target_ref: String,
    pub changeset: String,
    pub environment: Option<String>,
    pub job: String,
    pub trusted: bool,
}

pub struct WorkloadIdentity {
    pub issuer: String,
    pub audience: String,
    pub org: String,
    pub repo: String,
    pub repo_id: String,
    pub target_ref: String,
    pub changeset: String,
    pub environment: Option<String>,
    pub job: String,
    pub trusted: bool,
}

pub fn issue_workload_jwt(
    signer: &JwtSigner,
    who: WorkloadIdentity,
    ttl: Ttl,
    now_ns: i64,
) -> Result<String, AuthError> {
    let now = unix_seconds(now_ns);
    let place = match &who.environment {
        Some(environment) => format!("environment:{environment}"),
        None => format!("ref:{}", who.target_ref),
    };
    let claims = WorkloadClaims {
        iss: who.issuer,
        sub: format!("repo:{}/{}:{place}", who.org, who.repo),
        aud: who.audience,
        iat: now,
        nbf: now,
        exp: now + i64::from(ttl.min(LONGEST_WORKLOAD_TOKEN).as_seconds()),
        jti: random_id()?,
        org: who.org,
        repo: who.repo,
        repo_id: who.repo_id,
        target_ref: who.target_ref,
        changeset: who.changeset,
        environment: who.environment,
        job: who.job,
        trusted: who.trusted,
    };
    Ok(signer.sign(&claims)?)
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Issuer {
    pub url: String,
    pub keys: JwkSet,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub fetched_at_ns: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FederationPolicy {
    pub id: String,
    pub org_id: String,
    pub issuer: String,
    pub audience: String,
    pub subject_pattern: String,
    #[serde(default)]
    pub required_claims: BTreeMap<String, String>,
    pub repo_id: Option<String>,
    pub permissions: Permissions,
    #[serde(default)]
    pub write_paths: Vec<RepoPath>,
    pub longest_token: Ttl,
}

fn issuer_key(url: &str) -> String {
    hash_chunks(HashDomain::Token, &[url.trim_end_matches('/').as_bytes()]).to_hex()
}

fn identity_key(connection: &str, subject: &str) -> String {
    hash_chunks(HashDomain::Token, &[connection.as_bytes(), &[0], subject.as_bytes()]).to_hex()
}

pub fn save_issuer(tx: &mut Transaction, issuer: &Issuer) -> Result<(), StorageError> {
    tx.put(ISSUERS, &issuer_key(&issuer.url), issuer)
}

pub fn load_issuer(tx: &mut Transaction, url: &str) -> Result<Option<Issuer>, StorageError> {
    tx.get(ISSUERS, &issuer_key(url))
}

pub fn save_policy(tx: &mut Transaction, policy: &FederationPolicy) -> Result<(), AuthError> {
    subject_matcher(&policy.subject_pattern)?;
    Ok(tx.put(POLICIES, &policy.id, policy)?)
}

pub fn load_policy(tx: &mut Transaction, id: &str) -> Result<FederationPolicy, AuthError> {
    tx.get(POLICIES, id)?
        .ok_or_else(|| AuthError::NotVisible(format!("federation policy {id}")))
}

pub fn delete_policy(tx: &mut Transaction, id: &str) -> Result<(), StorageError> {
    tx.delete(POLICIES, id)
}

pub fn list_policies(
    tx: &mut Transaction,
    org_id: &str,
) -> Result<Vec<FederationPolicy>, StorageError> {
    let all: Vec<(String, FederationPolicy)> = tx.list(POLICIES, "", None, usize::MAX)?;
    Ok(all
        .into_iter()
        .map(|(_, policy)| policy)
        .filter(|policy| policy.org_id == org_id)
        .collect())
}

pub fn linked_account(
    tx: &mut Transaction,
    connection: &str,
    subject: &str,
) -> Result<Option<String>, StorageError> {
    tx.get(IDENTITIES, &identity_key(connection, subject))
}

pub fn link_account(
    tx: &mut Transaction,
    connection: &str,
    subject: &str,
    account: &str,
) -> Result<(), StorageError> {
    tx.put(IDENTITIES, &identity_key(connection, subject), &account)
}

fn subject_matcher(pattern: &str) -> Result<globset::GlobMatcher, AuthError> {
    Glob::new(pattern)
        .map(|glob| glob.compile_matcher())
        .map_err(|e| AuthError::Refused(format!("invalid subject pattern: {e}")))
}

fn invalid(reason: &str) -> AuthError {
    AuthError::OidcInvalid(reason.to_string())
}

pub fn verify_external_jwt(
    tx: &mut Transaction,
    issuer_url: &str,
    audience: &str,
    jwt: &str,
    now_ns: i64,
) -> Result<Map<String, Value>, AuthError> {
    let issuer = load_issuer(tx, issuer_url)?.ok_or_else(|| invalid("the issuer is not known"))?;
    let claims: Map<String, Value> =
        verify_jwt(jwt, &issuer.keys).map_err(|_| invalid("the signature is wrong"))?;
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let seconds = |name: &str| claims.get(name).and_then(Value::as_i64);
    let now = unix_seconds(now_ns);
    if text("iss").map(|iss| iss.trim_end_matches('/')) != Some(issuer.url.trim_end_matches('/')) {
        return Err(invalid("it was issued by someone else"));
    }
    let for_us = match claims.get("aud") {
        Some(Value::String(only)) => only == audience,
        Some(Value::Array(many)) => many.iter().any(|a| a.as_str() == Some(audience)),
        _ => false,
    };
    if !for_us {
        return Err(invalid("it is meant for a different audience"));
    }
    let expires = seconds("exp").ok_or_else(|| invalid("it never expires"))?;
    if now > expires.saturating_add(CLOCK_LEEWAY_SECONDS) {
        return Err(invalid("it has expired"));
    }
    if seconds("nbf").or(seconds("iat")).is_some_and(|at| at > now + CLOCK_LEEWAY_SECONDS) {
        return Err(invalid("it is not valid yet"));
    }
    if text("sub").is_none_or(str::is_empty) {
        return Err(invalid("it names nobody"));
    }
    let once = match text("jti") {
        Some(id) => format!("{}/{id}", issuer.url),
        None => jwt.to_string(),
    };
    let forget_after = Ttl::hours(1).after(expires.saturating_mul(1_000_000_000));
    consume_once(tx, "external-jwt", &once, forget_after)?;
    Ok(claims)
}

impl AuthEngine {
    pub fn issue_for_workload(
        &self,
        tx: &mut Transaction,
        policy: FederationPolicy,
        claims: &Map<String, Value>,
        ttl: Ttl,
        now_ns: i64,
    ) -> Result<IssuedToken, AuthError> {
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("it names nobody"))?;
        if !subject_matcher(&policy.subject_pattern)?.is_match(subject) {
            return Err(invalid("its subject is not covered by the policy"));
        }
        for (name, wanted) in &policy.required_claims {
            let matches = match claims.get(name) {
                Some(Value::String(found)) => found == wanted,
                Some(other) => other.to_string().eq(wanted),
                None => false,
            };
            if !matches {
                return Err(invalid(&format!("claim '{name}' does not match the policy")));
            }
        }
        let name: String = subject
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' })
            .take(96)
            .collect();
        self.issue(
            tx,
            None,
            NewToken {
                actor: format!("workload:{}/{name}", policy.id),
                subject: Subject::Federated {
                    policy_id: policy.id,
                    name: subject.to_string(),
                },
                agent: None,
                limits: Narrowing {
                    org_id: Some(policy.org_id),
                    repo_id: policy.repo_id,
                    permissions: policy.permissions,
                    write_paths: policy.write_paths,
                },
                via_installation: None,
                bound_key_id: None,
                ttl: ttl.min(policy.longest_token),
                revocable_by: Vec::new(),
            },
            now_ns,
        )
    }
}
