use crate::AuthError;
use crate::accounts::{Account, AccountKey, KeyProof, active_account, check_proof, load_account};
use crate::audit::DenialLog;
use crate::clock::Ttl;
use crate::dpop::{DpopVerifier, ProofKeyRequest, answer};
use crate::permissions::{Action, Permissions};
use crate::permit::{Directory, Grant, Granted, Permit};
use crate::rate_limit::{GcraConfig, GcraRateLimiter, RateDecision};
use crate::token::{
    AgentPassport, CapabilityToken, JobIdentity, Narrow, Narrowing, Subject, random_id,
};
use oaktree_api::runners::{RUNNER_SIGN_IN, Runner};
use oaktree_core::{Changeset, validate_identifier};
use oaktree_crypto::{HybridPublicKey, KeyRing, SealedEnvelope};
use oaktree_storage::{MvccCatalog, StorageError, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
pub use oaktree_api::tokens::*;

const EPOCHS: &str = "sys.epochs";
pub const REVOKED: &str = "sys.revoked_tokens";
pub const TOKEN_RECORDS: &str = "sys.tokens";
const AGENT_KEYS: &str = "sys.agent_keys";
const LONGEST_LINEAGE: usize = 16;
const TOKEN_CACHE_SHARDS: usize = 64;
const TOKENS_PER_SHARD: usize = 1024;

pub struct Presented<'a> {
    pub peer: &'a str,
    pub bearer: Option<&'a str>,
    pub has_authorization_header: bool,
    pub proof: Option<&'a str>,
    pub method: &'a str,
    pub path: &'a str,
}

#[derive(Clone)]
pub struct Caller {
    pub token: Arc<CapabilityToken>,
    pub peer: String,
}

pub struct NewToken {
    pub subject: Subject,
    pub actor: String,
    pub agent: Option<AgentPassport>,
    pub limits: Narrowing,
    pub via_installation: Option<String>,
    pub bound_key_id: Option<[u8; 16]>,
    pub ttl: Ttl,
    pub revocable_by: Vec<String>,
}

pub enum Binding {
    AsBefore,
    To([u8; 16]),
    Loose,
}

pub struct Delegation {
    pub agent: Option<AgentSpec>,
    pub limits: Narrowing,
    pub ttl: Ttl,
    pub binding: Binding,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentKey {
    public_key: HybridPublicKey,
    sponsor: String,
    expires_at_ns: i64,
}

struct AuthorKey {
    public_key: HybridPublicKey,
    sponsor: String,
}

struct TokenCache {
    shards: Vec<Mutex<HashMap<[u8; 32], Arc<CapabilityToken>>>>,
}

impl TokenCache {
    fn new() -> Self {
        Self {
            shards: (0..TOKEN_CACHE_SHARDS).map(|_| Mutex::default()).collect(),
        }
    }

    fn shard(
        &self,
        mac: &[u8; 32],
    ) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Arc<CapabilityToken>>> {
        self.shards[usize::from(mac[0]) % TOKEN_CACHE_SHARDS]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn get(&self, mac: &[u8; 32]) -> Option<Arc<CapabilityToken>> {
        self.shard(mac).get(mac).cloned()
    }

    fn insert(&self, mac: [u8; 32], token: Arc<CapabilityToken>, now_ns: i64) {
        let mut shard = self.shard(&mac);
        if shard.len() >= TOKENS_PER_SHARD {
            shard.retain(|_, held| held.claims.expires_at_ns > now_ns);
        }
        if shard.len() >= TOKENS_PER_SHARD
            && let Some(any) = shard.keys().next().copied()
        {
            shard.remove(&any);
        }
        shard.insert(mac, token);
    }
}

pub struct AuthEngine {
    catalog: Arc<MvccCatalog>,
    keys: Arc<KeyRing>,
    directory: Arc<dyn Directory>,
    limiter: GcraRateLimiter,
    proofs: DpopVerifier,
    cache: TokenCache,
    denials: DenialLog,
}

pub fn require_signature(changeset: &Changeset, is_required: bool) -> Result<(), AuthError> {
    if is_required && changeset.signature.is_none() {
        return Err(AuthError::Refused(format!(
            "this repository only accepts signed changes, and one by '{}' is unsigned",
            changeset.author
        )));
    }
    Ok(())
}

impl AuthEngine {
    pub fn new(
        catalog: Arc<MvccCatalog>,
        keys: Arc<KeyRing>,
        directory: Arc<dyn Directory>,
        rates: GcraConfig,
    ) -> Self {
        Self {
            catalog,
            keys,
            directory,
            limiter: GcraRateLimiter::new(rates),
            proofs: DpopVerifier::default(),
            cache: TokenCache::new(),
            denials: DenialLog::default(),
        }
    }

    pub fn keys(&self) -> &Arc<KeyRing> {
        &self.keys
    }

    pub fn directory(&self) -> &Arc<dyn Directory> {
        &self.directory
    }

    pub fn rate_limiter(&self) -> &GcraRateLimiter {
        &self.limiter
    }

    pub fn denials(&self) -> &DenialLog {
        &self.denials
    }

    pub fn admit(
        &self,
        presented: &Presented<'_>,
        open: bool,
        now_ns: i64,
    ) -> Result<Caller, AuthError> {
        if presented.bearer.is_none() && !presented.has_authorization_header && open {
            return self.admit_anonymous(presented.peer, now_ns);
        }
        self.authenticate(presented, now_ns)
    }

    pub fn authenticate(
        &self,
        presented: &Presented<'_>,
        now_ns: i64,
    ) -> Result<Caller, AuthError> {
        if self.limiter.is_quarantined(presented.peer, now_ns) {
            return Err(AuthError::Quarantined);
        }
        self.charge(presented.peer, 1, now_ns)?;
        self.check_credentials(presented, now_ns).inspect_err(|e| {
            self.limiter.record_auth_strike(presented.peer, now_ns);
            self.denials
                .note(presented.peer, "authenticate", &e.to_string());
        })
    }

    pub fn admit_anonymous(&self, peer: &str, now_ns: i64) -> Result<Caller, AuthError> {
        if self.limiter.is_quarantined(peer, now_ns) {
            return Err(AuthError::Quarantined);
        }
        self.charge(peer, 1, now_ns)?;
        let claims = TokenClaims {
            token_id: "anonymous".to_string(),
            subject: Subject::Anonymous {
                peer: peer.to_string(),
            },
            actor: "anonymous".to_string(),
            agent: None,
            limits: Narrowing::unrestricted(
                Permissions::READ_REPO.union(Permissions::READ_ARTIFACTS),
            ),
            via_installation: None,
            bound_key_id: None,
            issued_at_ns: now_ns,
            expires_at_ns: Ttl::minutes(5).after(now_ns),
            ancestors: Vec::new(),
            epochs: BTreeMap::new(),
        };
        Ok(Caller {
            token: Arc::new(CapabilityToken::unsigned(claims)),
            peer: peer.to_string(),
        })
    }

    fn check_credentials(
        &self,
        presented: &Presented<'_>,
        now_ns: i64,
    ) -> Result<Caller, AuthError> {
        let wire = presented.bearer.ok_or(AuthError::MissingToken)?;
        let token = self.verify_token(wire, now_ns)?;
        self.proofs.verify_proof(&self.keys, &token, presented, wire, now_ns)?;
        Ok(Caller {
            token,
            peer: presented.peer.to_string(),
        })
    }

    pub fn verify_token(
        &self,
        wire: &str,
        now_ns: i64,
    ) -> Result<Arc<CapabilityToken>, AuthError> {
        let sealed = CapabilityToken::unseal(wire, &self.keys, now_ns)?;
        let token = match self.cache.get(&sealed.mac) {
            Some(known) => known,
            None => {
                let opened = Arc::new(sealed.open(&self.keys)?);
                self.cache.insert(sealed.mac, Arc::clone(&opened), now_ns);
                opened
            }
        };
        self.catalog.look(|tx| self.check_current(tx, &token, now_ns))?;
        Ok(token)
    }

    pub fn check_current(
        &self,
        tx: &mut Transaction,
        token: &CapabilityToken,
        now_ns: i64,
    ) -> Result<(), AuthError> {
        let claims = &token.claims;
        if now_ns > claims.expires_at_ns {
            return Err(AuthError::TokenExpired);
        }
        for id in claims.ancestors.iter().chain([&claims.token_id]) {
            if tx.get::<i64>(REVOKED, id)?.is_some() {
                return Err(AuthError::TokenRevoked);
            }
        }
        for (name, epoch) in &claims.epochs {
            if current_epoch(tx, name)? != *epoch {
                return Err(AuthError::TokenRevoked);
            }
        }
        if let Subject::Account { id } = &claims.subject {
            active_account(tx, id)?;
        }
        Ok(())
    }

    pub fn charge(&self, who: &str, cost: u64, now_ns: i64) -> Result<(), AuthError> {
        match self.limiter.check_cost(who, cost, now_ns) {
            RateDecision::Allowed => Ok(()),
            RateDecision::Limited { retry_after_ms } => {
                Err(AuthError::RateLimited { retry_after_ms })
            }
        }
    }

    pub fn authorize_route<A: Action, S: Granted>(
        &self,
        tx: &mut Transaction,
        caller: &Caller,
        name: S::Name<'_>,
        now_ns: i64,
    ) -> Result<Permit<A, S>, AuthError> {
        if !matches!(caller.token.claims.subject, Subject::Anonymous { .. }) {
            let sponsor = caller.token.claims.subject.key();
            self.charge(&sponsor, A::COST, now_ns)?;
        }
        self.authorize::<A, S>(tx, caller, name, now_ns)
    }

    pub fn authorize<A: Action, S: Granted>(
        &self,
        tx: &mut Transaction,
        caller: &Caller,
        name: S::Name<'_>,
        now_ns: i64,
    ) -> Result<Permit<A, S>, AuthError> {
        let claims = &caller.token.claims;
        self.check_current(tx, &caller.token, now_ns)?;
        let anonymous = matches!(claims.subject, Subject::Anonymous { .. });
        if anonymous && !S::OPEN_TO_ANYONE {
            return Err(AuthError::MissingToken);
        }
        let deny = |reason: &str| {
            self.denials.note(&claims.actor, &A::NEEDS.to_string(), reason);
        };
        let grant = S::grant(self.directory.as_ref(), tx, &claims.into(), name)
            .inspect_err(|e| deny(&e.to_string()))?;
        let refused = |grant: &Grant<S>| match grant.target.org_id() {
            Some(_) => AuthError::NotVisible(S::describe(name)),
            None => AuthError::PermissionDenied {
                required: A::NEEDS.to_string(),
                scope: S::describe(name),
            },
        };
        let outside = |held: &Option<String>, target: Option<&str>| {
            held.as_deref().is_some_and(|held| target != Some(held))
        };
        if S::CONFINED
            && (outside(&claims.limits.org_id, grant.target.org_id())
                || outside(&claims.limits.repo_id, grant.target.repo_id()))
        {
            deny("outside the token's limits");
            return Err(refused(&grant));
        }
        if grant.permissions.is_empty() {
            deny("nothing granted");
            return Err(refused(&grant));
        }
        let held = grant.permissions.intersect(claims.limits.permissions);
        if !held.contains(A::NEEDS) {
            deny("permission missing");
            if anonymous {
                return Err(AuthError::MissingToken);
            }
            return Err(AuthError::PermissionDenied {
                required: A::NEEDS.to_string(),
                scope: S::describe(name),
            });
        }
        let is_person = claims.agent.is_none()
            && claims.via_installation.is_none()
            && match &claims.subject {
                Subject::Account { id } => load_account(tx, id)?.is_some_and(|a| a.is_person()),
                _ => false,
            };
        Ok(Permit::new(Arc::clone(&caller.token), grant, is_person))
    }

    pub fn issue(
        &self,
        tx: &mut Transaction,
        parent: Option<&CapabilityToken>,
        wanted: NewToken,
        now_ns: i64,
    ) -> Result<IssuedToken, AuthError> {
        let mut ancestors = Vec::new();
        let mut epochs = BTreeMap::new();
        let mut expires_at_ns = wanted.ttl.after(now_ns);
        if let Some(parent) = parent {
            ancestors.clone_from(&parent.claims.ancestors);
            ancestors.push(parent.claims.token_id.clone());
            epochs.clone_from(&parent.claims.epochs);
            expires_at_ns = expires_at_ns.min(parent.claims.expires_at_ns);
        }
        if ancestors.len() > LONGEST_LINEAGE {
            return Err(AuthError::InvalidAttenuation(
                "this token has been passed on too many times".to_string(),
            ));
        }
        for name in [wanted.subject.key(), wanted.actor.clone()]
            .into_iter()
            .chain(wanted.revocable_by)
        {
            let epoch = current_epoch(tx, &name)?;
            epochs.entry(name).or_insert(epoch);
        }
        if let Some(agent) = &wanted.agent
            && let Some(key) = &agent.signing_key
        {
            tx.put(
                AGENT_KEYS,
                &agent_key_name(&wanted.actor, &key.key_id),
                &AgentKey {
                    public_key: key.clone(),
                    sponsor: wanted.subject.key(),
                    expires_at_ns,
                },
            )?;
        }
        let claims = TokenClaims {
            token_id: random_id()?,
            subject: wanted.subject,
            actor: wanted.actor,
            agent: wanted.agent,
            limits: wanted.limits,
            via_installation: wanted.via_installation,
            bound_key_id: wanted.bound_key_id,
            issued_at_ns: now_ns,
            expires_at_ns,
            ancestors,
            epochs,
        };
        let record = TokenRecord {
            token_id: claims.token_id.clone(),
            actor: claims.actor.clone(),
            permissions: claims.limits.permissions,
            ancestors: claims.ancestors.clone(),
            issued_at_ns: now_ns,
            expires_at_ns,
        };
        let place = format!("{}/{}", claims.subject.key(), claims.token_id);
        tx.put(TOKEN_RECORDS, &place, &record)?;
        Ok(IssuedToken {
            token_id: claims.token_id.clone(),
            actor: claims.actor.clone(),
            expires_at_ns,
            token: CapabilityToken::seal(claims, &self.keys.current())?,
        })
    }

    pub fn open_issued(&self, issued: &IssuedToken) -> Result<CapabilityToken, AuthError> {
        CapabilityToken::decode_unverified(&issued.token)
    }

    pub fn proof_key(
        &self,
        token: &CapabilityToken,
        request: &ProofKeyRequest,
    ) -> Result<SealedEnvelope, AuthError> {
        answer(request, token, &self.keys)
    }

    pub fn issue_for_account(
        &self,
        tx: &mut Transaction,
        account: &Account,
        key: &AccountKey,
        wanted: Option<Narrowing>,
        ttl: Ttl,
        now_ns: i64,
    ) -> Result<IssuedToken, AuthError> {
        let limits = match wanted {
            Some(wanted) => key.limits.narrow(wanted)?,
            None => key.limits.clone(),
        };
        self.issue(
            tx,
            None,
            NewToken {
                subject: Subject::Account {
                    id: account.id.clone(),
                },
                actor: account.id.clone(),
                agent: None,
                limits,
                via_installation: None,
                bound_key_id: Some(key.public_key.key_id),
                ttl,
                revocable_by: vec![account_key_name(&account.id, &key.public_key.key_id)],
            },
            now_ns,
        )
    }

    pub fn issue_for_runner(
        &self,
        tx: &mut Transaction,
        runner: &Runner,
        proof: &KeyProof,
        ttl: Ttl,
        now_ns: i64,
    ) -> Result<IssuedToken, AuthError> {
        check_proof(proof, tx, RUNNER_SIGN_IN, &runner.public_key, now_ns)?;
        let subject = Subject::Runner {
            id: runner.id.clone(),
        };
        self.issue(
            tx,
            None,
            NewToken {
                actor: subject.key(),
                subject,
                agent: None,
                limits: Narrowing {
                    org_id: runner.org_id.clone(),
                    ..Narrowing::unrestricted(Permissions::RUNNER)
                },
                via_installation: None,
                bound_key_id: Some(runner.public_key.key_id),
                ttl,
                revocable_by: Vec::new(),
            },
            now_ns,
        )
    }

    pub fn issue_for_job(
        &self,
        tx: &mut Transaction,
        org_id: &str,
        repo_id: &str,
        job: JobIdentity,
        ttl: Ttl,
        now_ns: i64,
    ) -> Result<IssuedToken, AuthError> {
        let permissions = Permissions::READ_REPO
            .union(Permissions::READ_ARTIFACTS)
            .union(Permissions::WRITE_ARTIFACTS)
            .union(Permissions::UPLOAD);
        self.issue(
            tx,
            None,
            NewToken {
                actor: job.key(),
                subject: Subject::Job(job),
                agent: None,
                limits: Narrowing {
                    org_id: Some(org_id.to_string()),
                    repo_id: Some(repo_id.to_string()),
                    permissions,
                    write_paths: Vec::new(),
                },
                via_installation: None,
                bound_key_id: None,
                ttl,
                revocable_by: Vec::new(),
            },
            now_ns,
        )
    }

    pub fn delegate(
        &self,
        tx: &mut Transaction,
        parent: &CapabilityToken,
        wanted: Delegation,
        now_ns: i64,
    ) -> Result<IssuedToken, AuthError> {
        let held = &parent.claims;
        let limits = held.limits.narrow(Narrowing {
            permissions: wanted
                .limits
                .permissions
                .without(Permissions::PLATFORM.union(Permissions::ACCOUNT)),
            ..wanted.limits
        })?;
        let (actor, agent) = match wanted.agent {
            None => (held.actor.clone(), held.agent.clone()),
            Some(spec) => {
                let (actor, passport) = next_agent(held, spec)?;
                (actor, Some(passport))
            }
        };
        self.issue(
            tx,
            Some(parent),
            NewToken {
                subject: held.subject.clone(),
                actor,
                agent,
                limits,
                via_installation: held.via_installation.clone(),
                bound_key_id: match wanted.binding {
                    Binding::AsBefore => held.bound_key_id,
                    Binding::To(key_id) => Some(key_id),
                    Binding::Loose => None,
                },
                ttl: wanted.ttl,
                revocable_by: Vec::new(),
            },
            now_ns,
        )
    }

    pub fn revoke_token(
        &self,
        tx: &mut Transaction,
        token_id: &str,
        now_ns: i64,
    ) -> Result<(), AuthError> {
        Ok(tx.put(REVOKED, token_id, &now_ns)?)
    }

    pub fn revoke_all(&self, tx: &mut Transaction, name: &str) -> Result<u64, AuthError> {
        let next = current_epoch(tx, name)? + 1;
        tx.put(EPOCHS, name, &next)?;
        Ok(next)
    }

    pub fn verify_authorship(
        &self,
        tx: &mut Transaction,
        submitter: &str,
        changeset: &Changeset,
        signature_required: bool,
        now_ns: i64,
    ) -> Result<Option<HybridPublicKey>, AuthError> {
        changeset.validate_hygiene()?;
        let author = &changeset.author;
        if let Some(ours) = self.keys.public_key_by_id(&changeset.author_key_id) {
            changeset
                .verify_signature(&ours)
                .map_err(|_| AuthError::ImpersonationBlocked(author.clone()))?;
            return Ok(Some(ours));
        }
        let key = if changeset.signature.is_some() {
            let key = self.author_key(tx, author, &changeset.author_key_id, now_ns)?;
            changeset
                .verify_signature(&key.public_key)
                .map_err(|_| AuthError::ImpersonationBlocked(author.clone()))?;
            Some(key.public_key)
        } else {
            require_signature(changeset, signature_required)?;
            if author != submitter {
                return Err(AuthError::ImpersonationBlocked(author.clone()));
            }
            None
        };
        for contributor in changeset.decode_contributors()? {
            let name = &contributor.contribution.contributor_id;
            let blocked = || AuthError::ImpersonationBlocked(name.clone());
            let key = self.author_key(tx, name, &contributor.signature.key_id, now_ns)?;
            if contributor.contribution.root_sponsor != key.sponsor {
                return Err(blocked());
            }
            changeset
                .verify_contributor_entry(&contributor, &key.public_key)
                .map_err(|_| blocked())?;
        }
        Ok(key)
    }

    pub fn signing_key_of(
        &self,
        tx: &mut Transaction,
        author: &str,
        key_id: &[u8; 16],
        now_ns: i64,
    ) -> Result<HybridPublicKey, AuthError> {
        Ok(self.author_key(tx, author, key_id, now_ns)?.public_key)
    }

    fn author_key(
        &self,
        tx: &mut Transaction,
        author: &str,
        key_id: &[u8; 16],
        now_ns: i64,
    ) -> Result<AuthorKey, AuthError> {
        if let Some(account) = load_account(tx, author)? {
            return account
                .key(key_id)
                .filter(|key| !account.disabled && key.is_usable(now_ns))
                .map(|key| AuthorKey {
                    public_key: key.public_key.clone(),
                    sponsor: format!("account:{}", account.id),
                })
                .ok_or_else(|| AuthError::ImpersonationBlocked(author.to_string()));
        }
        tx.get::<AgentKey>(AGENT_KEYS, &agent_key_name(author, key_id))?
            .filter(|key| now_ns <= key.expires_at_ns)
            .map(|key| AuthorKey {
                public_key: key.public_key,
                sponsor: key.sponsor,
            })
            .ok_or_else(|| AuthError::ImpersonationBlocked(author.to_string()))
    }
}

pub fn account_key_name(account: &str, key_id: &[u8; 16]) -> String {
    format!("key:{account}/{}", hex::encode(key_id))
}

fn agent_key_name(actor: &str, key_id: &[u8; 16]) -> String {
    format!("{actor}/{}", hex::encode(key_id))
}

fn current_epoch(tx: &mut Transaction, name: &str) -> Result<u64, StorageError> {
    Ok(tx.get(EPOCHS, name)?.unwrap_or(0))
}

fn next_agent(
    held: &TokenClaims,
    spec: AgentSpec,
) -> Result<(String, AgentPassport), AuthError> {
    let name = validate_identifier(&spec.name, 64)?;
    if name.contains(['/', ':']) {
        return Err(AuthError::InvalidAttenuation(
            "an agent name can't contain '/' or ':'".to_string(),
        ));
    }
    let (base, depth, ceiling) = match &held.agent {
        Some(agent) => (
            held.actor.clone(),
            agent.depth.saturating_add(1),
            agent.max_depth.min(spec.max_depth.saturating_add(agent.depth)),
        ),
        None => {
            let base = match &held.subject {
                Subject::Account { id } => format!("agent:{id}"),
                other => format!("agent:{}", other.key()),
            };
            (base, 1, spec.max_depth.max(1))
        }
    };
    if depth > ceiling || usize::from(depth) > LONGEST_LINEAGE {
        return Err(AuthError::InvalidAttenuation(format!(
            "this agent may not create agents {depth} levels deep"
        )));
    }
    Ok((
        format!("{base}/{name}"),
        AgentPassport {
            parent: held.actor.clone(),
            depth,
            max_depth: ceiling,
            role: spec.role,
            model_id: spec.model_id,
            harness_id: spec.harness_id,
            signing_key: spec.signing_key,
        },
    ))
}
