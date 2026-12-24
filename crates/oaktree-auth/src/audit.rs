use crate::AuthError;
use crate::permissions::Action;
use crate::permit::{Permit, Scope};
use oaktree_crypto::{
    HashDomain, HybridSignature, KeyRing, ObjectId, hash_chunks,
};
use oaktree_storage::{MvccCatalog, StorageError, Transaction};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

const AUDIT_LOG: &str = "log.audit";
const AUDIT_SEALS: &str = "log.audit_seals";
const AUDIT_OWNERS: &str = "log.audit_unsealed";
const SEAL_DOMAIN: &[u8] = b"oaktree.audit.seal.v1";
const PAGE: usize = 1000;
const MOST_PENDING_DENIALS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditRecord {
    pub timestamp_ns: i64,
    pub actor: String,
    pub sponsor: String,
    pub token_id: String,
    pub action: String,
    pub allowed: bool,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AuditEntry {
    pub seq: u64,
    #[serde(flatten)]
    pub record: AuditRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AuditSeal {
    pub first_seq: u64,
    pub last_seq: u64,
    pub previous: ObjectId,
    pub digest: ObjectId,
    pub sealed_at_ns: i64,
    pub signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AuditVerification {
    pub sealed_entries: u64,
    pub unsealed_entries: u64,
    pub seals: u64,
    pub digest: ObjectId,
}

fn stream(owner: &str) -> String {
    format!("{AUDIT_LOG}\0{owner}")
}

pub fn write_audit(
    tx: &mut Transaction,
    owner: &str,
    record: &AuditRecord,
) -> Result<(), StorageError> {
    tx.append(stream(owner), serde_json::to_vec(record)?);
    tx.write_raw(format!("{AUDIT_OWNERS}\0{owner}"), Some(b"true".to_vec()));
    Ok(())
}

pub fn audit_permit<A: Action, S: Scope>(
    tx: &mut Transaction,
    permit: &Permit<A, S>,
    action: &str,
    detail: serde_json::Value,
    now_ns: i64,
) -> Result<(), StorageError> {
    write_audit(
        tx,
        permit.target().audit_owner(),
        &AuditRecord {
            timestamp_ns: now_ns,
            actor: permit.actor().to_string(),
            sponsor: permit.sponsor(),
            token_id: permit.token().claims.token_id.clone(),
            action: action.to_string(),
            allowed: true,
            detail,
        },
    )
}

pub fn read_audit(
    tx: &mut Transaction,
    owner: &str,
    after: u64,
    limit: usize,
) -> Result<Vec<AuditEntry>, StorageError> {
    tx.read_stream(&stream(owner), after, limit)?
        .into_iter()
        .map(|(seq, bytes)| {
            Ok(AuditEntry {
                seq,
                record: serde_json::from_slice(&bytes)?,
            })
        })
        .collect()
}

fn chain(previous: &ObjectId, entries: &[(u64, Vec<u8>)]) -> ObjectId {
    entries.iter().fold(*previous, |digest, (seq, bytes)| {
        hash_chunks(
            HashDomain::Audit,
            &[digest.as_bytes(), &seq.to_le_bytes(), bytes],
        )
    })
}

fn seal_message(owner: &str, seal: &AuditSeal) -> Vec<u8> {
    let mut message = owner.as_bytes().to_vec();
    message.push(0);
    message.extend_from_slice(&seal.first_seq.to_le_bytes());
    message.extend_from_slice(&seal.last_seq.to_le_bytes());
    message.extend_from_slice(seal.previous.as_bytes());
    message.extend_from_slice(seal.digest.as_bytes());
    message.extend_from_slice(&seal.sealed_at_ns.to_le_bytes());
    message
}

pub fn seal_audit_logs(
    catalog: &MvccCatalog,
    keys: &KeyRing,
    now_ns: i64,
) -> Result<usize, AuthError> {
    let waiting: Vec<(String, bool)> = catalog.list_domain_json(AUDIT_OWNERS, "")?;
    for (owner, _) in &waiting {
        while seal_page(catalog, keys, owner, now_ns)? == PAGE {}
    }
    Ok(waiting.len())
}

fn seal_page(
    catalog: &MvccCatalog,
    keys: &KeyRing,
    owner: &str,
    now_ns: i64,
) -> Result<usize, AuthError> {
    let (count, _) = catalog.transact(|tx| -> Result<usize, AuthError> {
        let marker = format!("{AUDIT_OWNERS}\0{owner}");
        tx.read_raw(&marker)?;
        let last: Option<AuditSeal> = tx.get(&format!("{AUDIT_SEALS}.latest"), owner)?;
        let (after, previous) = last.map_or((0, ObjectId::ZERO), |s| (s.last_seq, s.digest));
        let entries = tx.read_stream(&stream(owner), after, PAGE)?;
        if entries.len() < PAGE {
            tx.write_raw(marker, None);
        }
        let Some((last_seq, _)) = entries.last() else {
            return Ok(0);
        };
        let mut seal = AuditSeal {
            first_seq: after + 1,
            last_seq: *last_seq,
            previous,
            digest: chain(&previous, &entries),
            sealed_at_ns: now_ns,
            signature: HybridSignature {
                key_id: [0; 16],
                ed25519_sig: Vec::new(),
                ml_dsa_65_sig: Vec::new(),
            },
        };
        seal.signature = keys.sign(SEAL_DOMAIN, &seal_message(owner, &seal));
        tx.append(
            format!("{AUDIT_SEALS}\0{owner}"),
            serde_json::to_vec(&seal)?,
        );
        tx.put(&format!("{AUDIT_SEALS}.latest"), owner, &seal)?;
        Ok(entries.len())
    })?;
    Ok(count)
}

pub fn verify_audit_log(
    catalog: &MvccCatalog,
    keys: &KeyRing,
    owner: &str,
) -> Result<AuditVerification, AuthError> {
    catalog.look(|tx| verify_in(tx, keys, owner))
}

fn verify_in(
    tx: &mut Transaction,
    keys: &KeyRing,
    owner: &str,
) -> Result<AuditVerification, AuthError> {
    let mut report = AuditVerification {
        sealed_entries: 0,
        unsealed_entries: 0,
        seals: 0,
        digest: ObjectId::ZERO,
    };
    let tampered = |seq: u64, reason: &str| AuthError::AuditTampered {
        seq,
        reason: reason.to_string(),
    };
    loop {
        let seals = tx.read_stream(&format!("{AUDIT_SEALS}\0{owner}"), report.seals, PAGE)?;
        if seals.is_empty() {
            break;
        }
        for (seq, raw) in seals {
            let seal: AuditSeal = serde_json::from_slice(&raw)?;
            if seq != report.seals + 1
                || seal.previous != report.digest
                || seal.first_seq != report.sealed_entries + 1
                || seal.last_seq < seal.first_seq
            {
                return Err(tampered(seal.first_seq, "a seal is missing or out of order"));
            }
            keys.verify(SEAL_DOMAIN, &seal_message(owner, &seal), &seal.signature)
                .map_err(|_| tampered(seal.first_seq, "a seal's signature is wrong"))?;
            let expected = usize::try_from(seal.last_seq - seal.first_seq + 1)
                .map_err(|_| tampered(seal.first_seq, "a seal covers an impossible range"))?;
            let entries =
                tx.read_stream(&stream(owner), seal.first_seq - 1, expected.min(PAGE))?;
            if entries.len() != expected || chain(&seal.previous, &entries) != seal.digest {
                return Err(tampered(seal.first_seq, "entries were changed or removed"));
            }
            report.seals += 1;
            report.sealed_entries = seal.last_seq;
            report.digest = seal.digest;
        }
    }
    let mut after = report.sealed_entries;
    loop {
        let page = tx.read_stream(&stream(owner), after, PAGE)?;
        let Some((last, _)) = page.last() else {
            return Ok(report);
        };
        after = *last;
        report.unsealed_entries += page.len() as u64;
    }
}

#[derive(PartialEq, Eq, Hash)]
struct Denial {
    actor: String,
    action: String,
    reason: String,
}

#[derive(Default)]
pub struct DenialLog {
    pending: Mutex<HashMap<Denial, u64>>,
}

impl DenialLog {
    pub fn note(&self, actor: &str, action: &str, reason: &str) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let denial = Denial {
            actor: actor.to_string(),
            action: action.to_string(),
            reason: reason.to_string(),
        };
        if pending.len() < MOST_PENDING_DENIALS || pending.contains_key(&denial) {
            *pending.entry(denial).or_default() += 1;
        }
    }

    pub fn flush(&self, catalog: &MvccCatalog, now_ns: i64) -> Result<usize, StorageError> {
        let pending = std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
        if pending.is_empty() {
            return Ok(0);
        }
        catalog.transact(|tx| -> Result<(), StorageError> {
            for (denial, count) in &pending {
                write_audit(
                    tx,
                    "platform",
                    &AuditRecord {
                        timestamp_ns: now_ns,
                        actor: denial.actor.clone(),
                        sponsor: String::new(),
                        token_id: String::new(),
                        action: denial.action.clone(),
                        allowed: false,
                        detail: serde_json::json!({ "reason": denial.reason, "count": count }),
                    },
                )?;
            }
            Ok(())
        })?;
        Ok(pending.len())
    }
}
