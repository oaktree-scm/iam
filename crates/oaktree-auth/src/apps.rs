use crate::AuthError;
use crate::accounts::{KeyProof, check_proof};
use crate::clock::Ttl;
use crate::engine::{AuthEngine, IssuedToken, NewToken};
use crate::permissions::Permissions;
use crate::token::{CapabilityToken, Narrow, Narrowing, Subject};
use oaktree_crypto::HybridKeypair;
use oaktree_storage::{StorageError, Transaction};
pub use oaktree_api::apps::*;

pub const APPS: &str = "sys.apps";
const INSTALLATIONS: &str = "sys.installations";
const INSTALLED_IN: &str = "sys.installations_by_org";
const APP_DOMAIN: &[u8] = b"oaktree.app.installation.v2";
pub const LONGEST_INSTALLATION_TOKEN: Ttl = Ttl::minutes(60);

pub fn load_app(tx: &mut Transaction, id: &str) -> Result<App, AuthError> {
    tx.get(APPS, id)?
        .ok_or_else(|| AuthError::NotVisible(format!("app {id}")))
}

pub fn save_app(tx: &mut Transaction, app: &App) -> Result<(), StorageError> {
    tx.put(APPS, &app.id, app)
}

pub fn delete_app(tx: &mut Transaction, id: &str) -> Result<(), StorageError> {
    tx.delete(APPS, id)
}

pub fn delete_installation(tx: &mut Transaction, held: &Installation) -> Result<(), StorageError> {
    tx.delete(INSTALLED_IN, &format!("{}/{}", held.org_id, held.id))?;
    tx.delete(INSTALLATIONS, &held.id)
}

pub fn load_installation(tx: &mut Transaction, id: &str) -> Result<Installation, AuthError> {
    tx.get(INSTALLATIONS, id)?
        .ok_or_else(|| AuthError::NotVisible(format!("installation {id}")))
}

pub fn save_installation(
    tx: &mut Transaction,
    installation: &Installation,
) -> Result<(), StorageError> {
    let listing = format!("{}/{}", installation.org_id, installation.id);
    tx.put(INSTALLED_IN, &listing, &installation.id)?;
    tx.put(INSTALLATIONS, &installation.id, installation)
}

pub fn list_installations(
    tx: &mut Transaction,
    org_id: &str,
) -> Result<Vec<Installation>, AuthError> {
    let ids: Vec<(String, String)> = tx.list(INSTALLED_IN, &format!("{org_id}/"), None, 1000)?;
    ids.iter().map(|(_, id)| load_installation(tx, id)).collect()
}

pub fn prove_installation(
    app_key: &HybridKeypair,
    installation_id: &str,
    now_ns: i64,
) -> Result<KeyProof, AuthError> {
    Ok(KeyProof::sign(APP_DOMAIN, installation_id, app_key, now_ns)?)
}

fn check_app(
    tx: &mut Transaction,
    proof: &KeyProof,
    now_ns: i64,
) -> Result<(App, Installation), AuthError> {
    let refused = || AuthError::ImpersonationBlocked(proof.subject.clone());
    let installation: Installation = tx
        .get(INSTALLATIONS, &proof.subject)?
        .filter(|i: &Installation| !i.suspended)
        .ok_or_else(refused)?;
    let app = load_app(tx, &installation.app_id)?;
    let key = app
        .public_keys
        .iter()
        .find(|key| key.key_id == proof.signature.key_id)
        .ok_or_else(refused)?;
    check_proof(proof, tx, APP_DOMAIN, key, now_ns)?;
    Ok((app, installation))
}

fn limits_of(installation: &Installation, repo_id: Option<String>) -> Result<Narrowing, AuthError> {
    let only = match (&installation.repo_ids, repo_id) {
        (_, Some(wanted)) if installation.covers_repo(&wanted) => Some(wanted),
        (_, Some(_)) => {
            return Err(AuthError::Refused(
                "the app is not installed on that repository".to_string(),
            ));
        }
        (Some(ids), None) if ids.len() == 1 => ids.first().cloned(),
        (_, None) => None,
    };
    Ok(Narrowing {
        org_id: Some(installation.org_id.clone()),
        repo_id: only,
        permissions: installation.permissions,
        write_paths: installation.write_paths.clone(),
    })
}

impl AuthEngine {
    pub fn issue_for_installation(
        &self,
        tx: &mut Transaction,
        proof: &KeyProof,
        repo_id: Option<String>,
        ttl: Ttl,
        now_ns: i64,
    ) -> Result<IssuedToken, AuthError> {
        let (app, installation) = check_app(tx, proof, now_ns)?;
        let subject = Subject::Installation {
            id: installation.id.clone(),
        };
        self.issue(
            tx,
            None,
            NewToken {
                actor: format!("app:{}/{}", app.id, installation.id),
                subject,
                agent: None,
                limits: limits_of(&installation, repo_id)?,
                via_installation: None,
                bound_key_id: Some(proof.signature.key_id),
                ttl: ttl.min(LONGEST_INSTALLATION_TOKEN),
                revocable_by: vec![format!("app:{}", app.id)],
            },
            now_ns,
        )
    }

    pub fn issue_app_on_behalf(
        &self,
        tx: &mut Transaction,
        user: &CapabilityToken,
        proof: &KeyProof,
        repo_id: Option<String>,
        ttl: Ttl,
        now_ns: i64,
    ) -> Result<IssuedToken, AuthError> {
        let (app, installation) = check_app(tx, proof, now_ns)?;
        let shared = Narrowing {
            permissions: installation
                .permissions
                .without(Permissions::ACCOUNT.union(Permissions::PLATFORM)),
            ..limits_of(&installation, repo_id)?
        };
        self.issue(
            tx,
            Some(user),
            NewToken {
                subject: user.claims.subject.clone(),
                actor: user.claims.actor.clone(),
                agent: user.claims.agent.clone(),
                limits: user.claims.limits.overlap(&shared)?,
                via_installation: Some(installation.id.clone()),
                bound_key_id: Some(proof.signature.key_id),
                ttl: ttl.min(LONGEST_INSTALLATION_TOKEN),
                revocable_by: vec![
                    format!("installation:{}", installation.id),
                    format!("app:{}", app.id),
                ],
            },
            now_ns,
        )
    }
}
