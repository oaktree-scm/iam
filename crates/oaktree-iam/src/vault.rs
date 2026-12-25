use crate::{Iam, IamError};
use oaktree_api::secrets::SecretInfo;
use oaktree_crypto::{
    CryptoError, KeyRing, SealedEnvelope, aead_open_dek, aead_seal_dek, fill_random,
};
use oaktree_storage::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

pub const SECRETS: &str = "repo.secrets";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSecret {
    pub info: SecretInfo,
    wrapped_key: SealedEnvelope,
    nonce: [u8; 12],
    #[serde(with = "oaktree_crypto::encoding")]
    sealed: Vec<u8>,
}

fn context(owner: &str, name: &str, what: &str) -> Vec<u8> {
    format!("oaktree.secret.v3:{what}:{owner}:{name}").into_bytes()
}

pub fn rewrap_secrets(
    tx: &mut Transaction,
    keys: &KeyRing,
    after: Option<&str>,
    limit: usize,
) -> Result<(usize, Option<String>), IamError> {
    let current = keys.current();
    let recipient = current.vault.public_key();
    let page: Vec<(String, StoredSecret)> = tx.list(SECRETS, "", after, limit)?;
    let next = (page.len() == limit)
        .then(|| page.last().map(|(key, _)| key.clone()))
        .flatten();
    let mut changed = 0;
    for (place, mut secret) in page {
        if secret.wrapped_key.recipient_key_id == recipient.key_id {
            continue;
        }
        let Some((owner, _)) = place.split_once('/') else {
            continue;
        };
        let key = secret.unwrap_key(keys, owner)?;
        secret.wrapped_key =
            recipient.seal(&context(owner, &secret.info.name, "key"), key.as_slice())?;
        tx.put(SECRETS, &place, &secret)?;
        changed += 1;
    }
    Ok((changed, next))
}

pub fn store_own_secret(
    iam: &Iam,
    tx: &mut Transaction,
    owner: &str,
    name: &str,
    value: &str,
    now_ns: i64,
) -> Result<(), IamError> {
    let info = SecretInfo {
        name: name.to_string(),
        environment: None,
        branches: Vec::new(),
        repo_ids: None,
        hosts: BTreeSet::new(),
        set_by: "oaktree".to_string(),
        set_at_ns: now_ns,
    };
    let stored = StoredSecret::seal(iam.keys(), owner, info, value.as_bytes())?;
    Ok(tx.put(SECRETS, &format!("{owner}/{name}"), &stored)?)
}

pub fn open_own_secret(
    iam: &Iam,
    tx: &mut Transaction,
    owner: &str,
    name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, IamError> {
    match tx.get::<StoredSecret>(SECRETS, &format!("{owner}/{name}"))? {
        Some(held) => Ok(Some(held.open(iam.keys(), owner)?)),
        None => Ok(None),
    }
}

impl StoredSecret {
    pub fn seal(
        keys: &KeyRing,
        owner: &str,
        info: SecretInfo,
        value: &[u8],
    ) -> Result<Self, IamError> {
        let mut key = Zeroizing::new([0u8; 32]);
        fill_random(&mut *key)?;
        let (nonce, sealed) = aead_seal_dek(&key, &context(owner, &info.name, "value"), value)?;
        let wrapped_key = keys
            .current()
            .vault
            .public_key()
            .seal(&context(owner, &info.name, "key"), key.as_slice())?;
        Ok(Self {
            info,
            wrapped_key,
            nonce,
            sealed,
        })
    }

    fn unwrap_key(
        &self,
        keys: &KeyRing,
        owner: &str,
    ) -> Result<Zeroizing<[u8; 32]>, IamError> {
        let set = keys
            .vault_by_id(&self.wrapped_key.recipient_key_id)
            .ok_or(CryptoError::KeyIdMismatch)?;
        let aad = context(owner, &self.info.name, "key");
        let raw = Zeroizing::new(set.vault.open(&aad, &self.wrapped_key)?);
        let key: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        Ok(Zeroizing::new(key))
    }

    pub fn open(&self, keys: &KeyRing, owner: &str) -> Result<Zeroizing<Vec<u8>>, IamError> {
        let key = self.unwrap_key(keys, owner)?;
        let aad = context(owner, &self.info.name, "value");
        Ok(Zeroizing::new(aead_open_dek(&key, &self.nonce, &aad, &self.sealed)?))
    }
}
