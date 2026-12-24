use crate::AuthError;
use crate::permissions::Permissions;
use crate::permit::Identity;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oaktree_core::{ContributorRole, RepoPath};
use oaktree_crypto::{
    HashDomain, HybridPublicKey, HybridSignature, KeyRing, KeySet, constant_time_eq, fill_random, hash_domain,
    keyed_mac_chunks,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const TOKEN_PREFIX: &str = "oak1_";
const TOKEN_DOMAIN: &[u8] = b"oaktree.capability.token.v2";
const LARGEST_TOKEN: usize = 65_536;
const HEADER_BYTES: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Subject {
    Account { id: String },
    Fleet { org_id: String, slug: String },
    Installation { id: String },
    Federated { policy_id: String, name: String },
    Runner { id: String },
    Job(JobIdentity),
    Anonymous { peer: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JobIdentity {
    pub repo_id: String,
    pub run: u64,
    pub job: String,
    pub trusted: bool,
}

impl JobIdentity {
    pub fn key(&self) -> String {
        format!("job:{}/{}/{}", self.repo_id, self.run, self.job)
    }
}

impl Subject {
    pub fn key(&self) -> String {
        match self {
            Self::Account { id } => format!("account:{id}"),
            Self::Fleet { org_id, slug } => format!("fleet:{org_id}/{slug}"),
            Self::Installation { id } => format!("installation:{id}"),
            Self::Federated { policy_id, .. } => format!("federation:{policy_id}"),
            Self::Runner { id } => format!("runner:{id}"),
            Self::Job(job) => job.key(),
            Self::Anonymous { peer } => format!("anonymous:{peer}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentPassport {
    pub parent: String,
    pub depth: u8,
    pub max_depth: u8,
    pub role: ContributorRole,
    pub model_id: Option<String>,
    pub harness_id: Option<String>,
    pub signing_key: Option<HybridPublicKey>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Narrowing {
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub permissions: Permissions,
    #[serde(default)]
    pub write_paths: Vec<RepoPath>,
}

impl Narrowing {
    pub fn unrestricted(permissions: Permissions) -> Self {
        Self {
            permissions,
            ..Self::default()
        }
    }

    pub fn narrow(&self, wanted: Self) -> Result<Self, AuthError> {
        if !self.permissions.contains(wanted.permissions) {
            return Err(AuthError::InvalidAttenuation(format!(
                "these permissions are not yours to give: {}",
                wanted.permissions.without(self.permissions)
            )));
        }
        Ok(Self {
            org_id: narrow_id("organization", self.org_id.as_ref(), wanted.org_id)?,
            repo_id: narrow_id("repository", self.repo_id.as_ref(), wanted.repo_id)?,
            permissions: wanted.permissions,
            write_paths: narrow_paths(&self.write_paths, wanted.write_paths)?,
        })
    }

    pub fn overlap(&self, other: &Self) -> Result<Self, AuthError> {
        let write_paths = overlap_paths(&self.write_paths, &other.write_paths)?;
        Ok(Self {
            org_id: narrow_id("organization", self.org_id.as_ref(), other.org_id.clone())?,
            repo_id: narrow_id("repository", self.repo_id.as_ref(), other.repo_id.clone())?,
            permissions: self.permissions.intersect(other.permissions),
            write_paths,
        })
    }
}

fn narrow_id(
    what: &str,
    held: Option<&String>,
    wanted: Option<String>,
) -> Result<Option<String>, AuthError> {
    match (held, wanted) {
        (Some(held), Some(wanted)) if *held != wanted => Err(AuthError::InvalidAttenuation(
            format!("this token is limited to a different {what}"),
        )),
        (Some(held), _) => Ok(Some(held.clone())),
        (None, wanted) => Ok(wanted),
    }
}

fn narrow_paths(held: &[RepoPath], wanted: Vec<RepoPath>) -> Result<Vec<RepoPath>, AuthError> {
    if held.is_empty() {
        return Ok(wanted);
    }
    if wanted.is_empty() {
        return Ok(held.to_vec());
    }
    match wanted
        .iter()
        .find(|path| !held.iter().any(|prefix| path.matches_prefix(prefix)))
    {
        Some(outside) => Err(AuthError::PathScopeViolation(outside.to_string())),
        None => Ok(wanted),
    }
}

fn overlap_paths(left: &[RepoPath], right: &[RepoPath]) -> Result<Vec<RepoPath>, AuthError> {
    if left.is_empty() || right.is_empty() {
        return Ok([left, right].concat());
    }
    let mut shared: Vec<RepoPath> = left
        .iter()
        .flat_map(|a| {
            right.iter().filter_map(move |b| {
                if a.matches_prefix(b) {
                    Some(a.clone())
                } else {
                    b.matches_prefix(a).then(|| b.clone())
                }
            })
        })
        .collect();
    shared.sort();
    shared.dedup();
    if shared.is_empty() {
        return Err(AuthError::PathScopeViolation(
            "the two path limits have nothing in common".to_string(),
        ));
    }
    Ok(shared)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenClaims {
    pub token_id: String,
    pub subject: Subject,
    pub actor: String,
    pub agent: Option<AgentPassport>,
    pub limits: Narrowing,
    pub via_installation: Option<String>,
    #[serde(with = "oaktree_crypto::encoding::key_id::optional")]
    pub bound_key_id: Option<[u8; 16]>,
    pub issued_at_ns: i64,
    pub expires_at_ns: i64,
    pub ancestors: Vec<String>,
    pub epochs: BTreeMap<String, u64>,
}

impl TokenClaims {
    pub fn identity(&self) -> Identity<'_> {
        Identity {
            subject: &self.subject,
            agent: self.agent.as_ref(),
            via_installation: self.via_installation.as_deref(),
        }
    }
}

pub fn random_id() -> Result<String, AuthError> {
    let mut raw = [0u8; 16];
    fill_random(&mut raw)?;
    Ok(hex::encode(raw))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityToken {
    pub claims: TokenClaims,
    pub signature: HybridSignature,
}

pub struct SealedToken<'a> {
    pub mac: [u8; 32],
    body: &'a str,
}

impl CapabilityToken {
    pub(crate) fn unsigned(claims: TokenClaims) -> Self {
        Self {
            claims,
            signature: HybridSignature {
                key_id: [0; 16],
                ed25519_sig: Vec::new(),
                ml_dsa_65_sig: Vec::new(),
            },
        }
    }

    pub fn seal(
        claims: TokenClaims,
        keys: &KeySet,
    ) -> Result<String, AuthError> {
        let signature = keys.signer.sign(TOKEN_DOMAIN, &serde_json::to_vec(&claims)?);
        let expires = claims.expires_at_ns.to_le_bytes();
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&Self { claims, signature })?);
        let mut header = [0u8; HEADER_BYTES];
        header[..8].copy_from_slice(&expires);
        header[8..].copy_from_slice(&keyed_mac_chunks(&gate_key(keys), &[&expires, body.as_bytes()]));
        let header = URL_SAFE_NO_PAD.encode(header);
        Ok(format!("{TOKEN_PREFIX}{header}.{body}"))
    }

    pub fn unseal<'a>(
        wire: &'a str,
        keys: &KeyRing,
        now_ns: i64,
    ) -> Result<SealedToken<'a>, AuthError> {
        let (header, body) = split_wire(wire)?;
        let header: [u8; HEADER_BYTES] = URL_SAFE_NO_PAD
            .decode(header)
            .ok()
            .and_then(|raw| raw.try_into().ok())
            .ok_or(AuthError::MalformedToken)?;
        let (expires, presented) = header
            .split_first_chunk::<8>()
            .ok_or(AuthError::MalformedToken)?;
        let mac = keys
            .trusted()
            .map(|set| keyed_mac_chunks(&gate_key(&set), &[expires, body.as_bytes()]))
            .find(|mac| constant_time_eq(presented, mac))
            .ok_or(AuthError::MalformedToken)?;
        if now_ns > i64::from_le_bytes(*expires) {
            return Err(AuthError::TokenExpired);
        }
        Ok(SealedToken { mac, body })
    }

    pub fn decode_unverified(wire: &str) -> Result<Self, AuthError> {
        let (_, body) = split_wire(wire)?;
        decode_body(body)
    }

    pub fn verify_signature(&self, keys: &KeyRing) -> Result<(), AuthError> {
        let payload = serde_json::to_vec(&self.claims)?;
        Ok(keys.verify(TOKEN_DOMAIN, &payload, &self.signature)?)
    }
}

impl SealedToken<'_> {
    pub fn open(&self, keys: &KeyRing) -> Result<CapabilityToken, AuthError> {
        let token = decode_body(self.body)?;
        token.verify_signature(keys)?;
        Ok(token)
    }
}

fn gate_key(keys: &KeySet) -> [u8; 32] {
    *hash_domain(HashDomain::Token, &keys.signer.export_seed_bytes()).as_bytes()
}

fn split_wire(wire: &str) -> Result<(&str, &str), AuthError> {
    wire.strip_prefix(TOKEN_PREFIX)
        .filter(|rest| rest.len() <= LARGEST_TOKEN)
        .and_then(|rest| rest.split_once('.'))
        .ok_or(AuthError::MalformedToken)
}

fn decode_body(body: &str) -> Result<CapabilityToken, AuthError> {
    let raw = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| AuthError::MalformedToken)?;
    serde_json::from_slice(&raw).map_err(|_| AuthError::MalformedToken)
}
