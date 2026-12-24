use crate::AuthError;
use oaktree_crypto::{CryptoError, KeyRing, KeySet, RootKey, SealedKeySet};
use oaktree_storage::{MvccCatalog, Transaction};
use std::sync::Arc;

const KEYRING: &str = "sys.keyring";

fn place(id: u64) -> String {
    format!("{id:012}")
}

fn stored_sets(tx: &mut Transaction) -> Result<Vec<SealedKeySet>, AuthError> {
    let all: Vec<(String, SealedKeySet)> = tx.list(KEYRING, "", None, usize::MAX)?;
    Ok(all.into_iter().map(|(_, set)| set).collect())
}

fn open_all(sets: &[SealedKeySet], root: &RootKey) -> Result<Vec<Arc<KeySet>>, AuthError> {
    sets.iter()
        .map(|set| Ok(Arc::new(set.open(root)?)))
        .collect()
}

pub fn open_key_ring(
    catalog: &MvccCatalog,
    root: &RootKey,
    now_ns: i64,
) -> Result<KeyRing, AuthError> {
    let (sets, _) = catalog.transact(|tx| -> Result<_, AuthError> {
        let mut sets = stored_sets(tx)?;
        if sets.is_empty() {
            let first = KeySet::generate(1, now_ns)?.seal(root)?;
            tx.put(KEYRING, &place(first.id), &first)?;
            sets.push(first);
        }
        Ok(sets)
    })?;
    let opened = open_all(&sets, root).map_err(|error| match error {
        AuthError::Crypto(CryptoError::AeadFailure) => AuthError::Refused(
            "the root key does not match this installation's stored keys".to_string(),
        ),
        other => other,
    })?;
    Ok(KeyRing::new(opened)?)
}

pub fn refresh_key_ring(
    catalog: &MvccCatalog,
    root: &RootKey,
    ring: &KeyRing,
) -> Result<bool, AuthError> {
    let sets = catalog.look(stored_sets)?;
    let mut stored: Vec<_> = sets.iter().map(|set| (set.id, set.distrusted)).collect();
    stored.sort_unstable_by(|a, b| b.cmp(a));
    if ring.sets().iter().map(|set| (set.id, set.distrusted)).eq(stored) {
        return Ok(false);
    }
    ring.replace(open_all(&sets, root)?)?;
    Ok(true)
}

pub fn add_key_set(
    tx: &mut Transaction,
    root: &RootKey,
    distrust_older: bool,
    now_ns: i64,
) -> Result<SealedKeySet, AuthError> {
    let mut sets = stored_sets(tx)?;
    let next = sets.iter().map(|set| set.id).max().unwrap_or(0) + 1;
    let added = KeySet::generate(next, now_ns)?.seal(root)?;
    tx.put(KEYRING, &place(added.id), &added)?;
    if distrust_older {
        for set in &mut sets {
            set.distrusted = true;
            tx.put(KEYRING, &place(set.id), set)?;
        }
    }
    Ok(added)
}

pub fn change_root_key(
    tx: &mut Transaction,
    old: &RootKey,
    new: &RootKey,
) -> Result<usize, AuthError> {
    let sets = stored_sets(tx)?;
    for set in &sets {
        tx.put(KEYRING, &place(set.id), &set.open(old)?.seal(new)?)?;
    }
    Ok(sets.len())
}
