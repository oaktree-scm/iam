use crate::AuthError;
use crate::clock::Ttl;
use crate::engine::{REVOKED, TOKEN_RECORDS, TokenRecord};
use crate::permissions::Permissions;
use crate::token::Narrowing;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oaktree_crypto::{HashDomain, HybridPublicKey, fill_random, hash_chunks, hash_domain};
use oaktree_storage::{MvccCatalog, StorageError, Transaction};
use serde::{Deserialize, Serialize};
pub use oaktree_api::accounts::*;

const ACCOUNTS: &str = "sys.accounts";
const CONSUMED: &str = "sys.consumed";
const DEVICE_LOGINS: &str = "sys.device_logins";
const USER_CODES: &str = "sys.device_codes";
const LARGEST_CLOCK_SKEW_NS: i64 = 60_000_000_000;
const DEVICE_LOGIN_LIFETIME: Ttl = Ttl::minutes(10);

pub fn load_account(tx: &mut Transaction, id: &str) -> Result<Option<Account>, StorageError> {
    tx.get_known(ACCOUNTS, id)
}

pub fn active_account(tx: &mut Transaction, id: &str) -> Result<Account, AuthError> {
    load_account(tx, id)?
        .filter(|account| !account.disabled)
        .ok_or_else(|| AuthError::InvalidPrincipal(id.to_string()))
}

pub fn save_account(tx: &mut Transaction, account: &Account) -> Result<(), StorageError> {
    tx.put(ACCOUNTS, &account.id, account)
}

pub fn list_accounts(
    tx: &mut Transaction,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<Account>, StorageError> {
    let page: Vec<(String, Account)> = tx.list(ACCOUNTS, "", after, limit)?;
    Ok(page.into_iter().map(|(_, account)| account).collect())
}

pub fn consume_once(
    tx: &mut Transaction,
    purpose: &str,
    id: &str,
    expires_at_ns: i64,
) -> Result<(), AuthError> {
    let digest = hash_chunks(HashDomain::Token, &[purpose.as_bytes(), &[0], id.as_bytes()]);
    let key = digest.to_hex();
    if tx.get::<i64>(CONSUMED, &key)?.is_some() {
        return Err(AuthError::Refused("this proof was already used".to_string()));
    }
    Ok(tx.put(CONSUMED, &key, &expires_at_ns)?)
}

pub fn sweep_expired(catalog: &MvccCatalog, now_ns: i64) -> Result<usize, StorageError> {
    let proofs = catalog.sweep(CONSUMED, |_, expires: &i64| *expires < now_ns)?;
    let logins = catalog.sweep_with(
        DEVICE_LOGINS,
        |_, login: &DeviceLogin| login.expires_at_ns < now_ns,
        |tx, login| tx.delete(USER_CODES, &login.user_code),
    )?;
    let long_ago = |at: i64| Ttl::LONGEST.after(at) < now_ns;
    let tokens = catalog.sweep(TOKEN_RECORDS, |_, held: &TokenRecord| held.expires_at_ns < now_ns)?;
    let revoked = catalog.sweep(REVOKED, |_, at: &i64| long_ago(*at))?;
    Ok(proofs + logins + tokens + revoked)
}

pub fn add_account_key(account: &mut Account, key: AccountKey) -> Result<(), AuthError> {
    if account.key(&key.public_key.key_id).is_some() {
        return Err(AuthError::Refused("this key was already added".to_string()));
    }
    if account.keys.iter().filter(|k| k.removed_at_ns.is_none()).count() >= MOST_KEYS_PER_ACCOUNT {
        return Err(AuthError::Refused(format!(
            "an account can have at most {MOST_KEYS_PER_ACCOUNT} keys"
        )));
    }
    account.keys.push(key);
    Ok(())
}

pub fn check_proof(
    proof: &KeyProof,
    tx: &mut Transaction,
    purpose: &[u8],
    key: &HybridPublicKey,
    now_ns: i64,
) -> Result<(), AuthError> {
    if now_ns.abs_diff(proof.timestamp_ns) > LARGEST_CLOCK_SKEW_NS as u64 {
        return Err(AuthError::Refused(
            "the proof is too old, or this machine's clock is wrong".to_string(),
        ));
    }
    let message = proof_message(&proof.subject, proof.timestamp_ns, &proof.nonce);
    key.verify(purpose, &message, &proof.signature)
        .map_err(|_| AuthError::ImpersonationBlocked(proof.subject.clone()))?;
    let purpose = String::from_utf8_lossy(purpose);
    let nonce_id = format!("{}/{}", proof.subject, proof.nonce);
    consume_once(tx, &purpose, &nonce_id, now_ns + 2 * LARGEST_CLOCK_SKEW_NS)
}

pub fn check_sign_in(
    tx: &mut Transaction,
    proof: &KeyProof,
    now_ns: i64,
) -> Result<(Account, AccountKey), AuthError> {
    let refused = || AuthError::ImpersonationBlocked(proof.subject.clone());
    let account = load_account(tx, &proof.subject)?
        .filter(|account| !account.disabled)
        .ok_or_else(refused)?;
    let key = account
        .key(&proof.signature.key_id)
        .filter(|key| key.is_usable(now_ns))
        .cloned()
        .ok_or_else(refused)?;
    check_proof(proof, tx, SIGN_IN_DOMAIN, &key.public_key, now_ns)?;
    Ok((account, key))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceLogin {
    pub user_code: String,
    pub label: String,
    pub public_key: HybridPublicKey,
    pub wanted: Permissions,
    pub expires_at_ns: i64,
    pub approved_account: Option<String>,
}

fn user_code() -> Result<String, AuthError> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 10];
    fill_random(&mut raw)?;
    let symbols: Vec<char> = raw
        .iter()
        .map(|byte| char::from(ALPHABET[usize::from(byte % 32)]))
        .collect();
    let (left, right) = symbols.split_at(5);
    Ok(format!(
        "{}-{}",
        left.iter().collect::<String>(),
        right.iter().collect::<String>()
    ))
}

fn device_key(device_code: &str) -> String {
    hash_domain(HashDomain::Token, device_code.as_bytes()).to_hex()
}

pub fn start_device_login(
    tx: &mut Transaction,
    public_key: HybridPublicKey,
    label: String,
    wanted: Permissions,
    now_ns: i64,
) -> Result<DeviceLoginStarted, AuthError> {
    let mut raw = [0u8; 32];
    fill_random(&mut raw)?;
    let device_code = URL_SAFE_NO_PAD.encode(raw);
    let login = DeviceLogin {
        user_code: user_code()?,
        label,
        public_key,
        wanted,
        expires_at_ns: DEVICE_LOGIN_LIFETIME.after(now_ns),
        approved_account: None,
    };
    tx.put(USER_CODES, &login.user_code, &device_key(&device_code))?;
    tx.put(DEVICE_LOGINS, &device_key(&device_code), &login)?;
    Ok(DeviceLoginStarted {
        device_code,
        user_code: login.user_code,
        expires_at_ns: login.expires_at_ns,
        poll_every_seconds: 2,
    })
}

pub fn find_device_login(
    tx: &mut Transaction,
    user_code: &str,
    now_ns: i64,
) -> Result<(String, DeviceLogin), AuthError> {
    let code = user_code.trim().to_ascii_uppercase();
    let unknown = || AuthError::Refused("that code is wrong or has expired".to_string());
    let key: String = tx.get(USER_CODES, &code)?.ok_or_else(unknown)?;
    let login = tx
        .get::<DeviceLogin>(DEVICE_LOGINS, &key)?
        .filter(|login| now_ns <= login.expires_at_ns && login.approved_account.is_none())
        .ok_or_else(unknown)?;
    Ok((key, login))
}

pub fn approve_device_login(
    tx: &mut Transaction,
    user_code: &str,
    account: &mut Account,
    limits: &Narrowing,
    expires_at_ns: Option<i64>,
    now_ns: i64,
) -> Result<(), AuthError> {
    let (key, mut login) = find_device_login(tx, user_code, now_ns)?;
    add_account_key(account, AccountKey {
        public_key: login.public_key.clone(),
        label: login.label.clone(),
        limits: Narrowing {
            permissions: limits.permissions.intersect(login.wanted),
            ..limits.clone()
        },
        added_at_ns: now_ns,
        expires_at_ns,
        removed_at_ns: None,
    })?;
    save_account(tx, account)?;
    login.approved_account = Some(account.id.clone());
    Ok(tx.put(DEVICE_LOGINS, &key, &login)?)
}

pub fn finish_device_login(
    tx: &mut Transaction,
    device_code: &str,
    now_ns: i64,
) -> Result<Option<String>, AuthError> {
    let key = device_key(device_code);
    let login = tx
        .get::<DeviceLogin>(DEVICE_LOGINS, &key)?
        .filter(|login| now_ns <= login.expires_at_ns)
        .ok_or_else(|| AuthError::Refused("this sign-in has expired; start again".to_string()))?;
    let Some(account) = login.approved_account else {
        return Ok(None);
    };
    tx.delete(DEVICE_LOGINS, &key)?;
    tx.delete(USER_CODES, &login.user_code)?;
    Ok(Some(account))
}
