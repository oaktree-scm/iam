use std::collections::HashMap;
use std::sync::Mutex;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oaktree_crypto::{
    CryptoError, HashDomain, HybridKemKeypair, HybridKemPublicKey, HybridKeypair, HybridPublicKey,
    HybridSignature, KeyRing, ObjectId, SealedEnvelope, constant_time_eq, fill_random,
    hash_chunks, hash_domain, keyed_mac_chunks,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;
use crate::AuthError;
use crate::engine::Presented;
use crate::token::CapabilityToken;

pub const DPOP_SIGN_DOMAIN: &[u8] = b"oaktree.auth.dpop.v1";
const PROOF_KEY_DOMAIN: &[u8] = b"oaktree.auth.proof_key.v1";
const QUICK_PREFIX: &str = "k1.";
const QUICK_BYTES: usize = 56;
const DPOP_SHARDS: usize = 64;
const FIRST_SWEEP: usize = 512;
const DEFAULT_MAX_SKEW_NS: i64 = 60_000_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpopProof {
    pub http_method: String,
    pub uri_path: String,
    pub timestamp_ns: i64,
    pub nonce: [u8; 16],
    pub token_wire_digest: ObjectId,
    pub public_key: HybridPublicKey,
    pub signature: HybridSignature,
}

impl DpopProof {
    pub fn create(
        signer: &HybridKeypair,
        http_method: &str,
        uri_path: &str,
        token_wire: &str,
        timestamp_ns: i64,
    ) -> Result<Self, AuthError> {
        let mut nonce = [0u8; 16];
        fill_random(&mut nonce)?;
        let method_upper = http_method.to_ascii_uppercase();
        let token_wire_digest = hash_domain(HashDomain::Token, token_wire.as_bytes());
        let transcript = dpop_transcript(
            &method_upper,
            uri_path,
            timestamp_ns,
            &nonce,
            &token_wire_digest,
        );
        let signature = signer.sign(DPOP_SIGN_DOMAIN, &transcript);
        Ok(Self {
            http_method: method_upper,
            uri_path: uri_path.to_string(),
            timestamp_ns,
            nonce,
            token_wire_digest,
            public_key: signer.public_key(),
            signature,
        })
    }

    pub fn encode_header(&self) -> Result<String, AuthError> {
        let raw = serde_json::to_vec(self)?;
        Ok(URL_SAFE_NO_PAD.encode(raw))
    }

    pub fn decode_header(header_val: &str) -> Result<Self, AuthError> {
        if header_val.len() > 65_536 {
            return Err(AuthError::MalformedToken);
        }
        let raw = URL_SAFE_NO_PAD
            .decode(header_val.trim())
            .map_err(|_| AuthError::MalformedToken)?;
        serde_json::from_slice(&raw).map_err(|_| AuthError::MalformedToken)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct ProofKey(#[serde(with = "oaktree_crypto::encoding")] [u8; 32]);

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProofKeyRequest {
    pub public_key: HybridPublicKey,
    pub seal_to: HybridKemPublicKey,
    pub signature: HybridSignature,
}

fn asking(token_id: &str, seal_to: &HybridKemPublicKey) -> Vec<u8> {
    let parts = [token_id.as_bytes(), &seal_to.x25519_pub, &seal_to.ml_kem_768_ek];
    hash_chunks(HashDomain::Token, &parts).as_bytes().to_vec()
}

impl ProofKeyRequest {
    pub fn sign(
        signer: &HybridKeypair,
        token_wire: &str,
        seal_to: &HybridKemPublicKey,
    ) -> Result<Self, AuthError> {
        let token = CapabilityToken::decode_unverified(token_wire)?;
        let message = asking(&token.claims.token_id, seal_to);
        Ok(Self {
            public_key: signer.public_key(),
            seal_to: seal_to.clone(),
            signature: signer.sign(PROOF_KEY_DOMAIN, &message),
        })
    }

    pub(crate) fn answer(
        &self,
        token: &CapabilityToken,
        keys: &KeyRing,
    ) -> Result<SealedEnvelope, AuthError> {
        let claims = &token.claims;
        let key_id = claims
            .bound_key_id
            .filter(|key_id| constant_time_eq(key_id, &self.public_key.key_id))
            .ok_or_else(|| AuthError::Refused("this token isn't bound to that key".to_string()))?;
        self.public_key
            .verify(PROOF_KEY_DOMAIN, &asking(&claims.token_id, &self.seal_to), &self.signature)
            .map_err(|_| AuthError::ImpersonationBlocked(claims.actor.clone()))?;
        let key = ProofKey::of(token, &key_id, keys)?;
        Ok(self.seal_to.seal(claims.token_id.as_bytes(), &key.0)?)
    }
}

impl ProofKey {
    fn of(token: &CapabilityToken, key_id: &[u8; 16], keys: &KeyRing) -> Result<Self, AuthError> {
        let issuer = keys.trusted_signer(&token.signature.key_id).ok_or(CryptoError::SignatureVerificationFailed)?;
        let seed = issuer.signer.export_seed_bytes();
        let master = hash_chunks(HashDomain::Token, &[PROOF_KEY_DOMAIN, &seed]);
        let parts: [&[u8]; 2] = [key_id, token.claims.token_id.as_bytes()];
        Ok(Self(keyed_mac_chunks(master.as_bytes(), &parts)))
    }

    pub fn open(
        token_wire: &str,
        ours: &HybridKemKeypair,
        sealed: &SealedEnvelope,
    ) -> Result<Self, AuthError> {
        let token = CapabilityToken::decode_unverified(token_wire)?;
        let key = ours.open(token.claims.token_id.as_bytes(), sealed)?;
        Ok(Self(key.try_into().map_err(|_| CryptoError::InvalidSecretKey)?))
    }

    pub fn prove(
        &self,
        http_method: &str,
        uri_path: &str,
        token_wire: &str,
        timestamp_ns: i64,
    ) -> Result<String, AuthError> {
        let mut nonce = [0u8; 16];
        fill_random(&mut nonce)?;
        let digest = hash_domain(HashDomain::Token, token_wire.as_bytes());
        let method = http_method.to_ascii_uppercase();
        let transcript = dpop_transcript(&method, uri_path, timestamp_ns, &nonce, &digest);
        let raw = [
            timestamp_ns.to_le_bytes().as_slice(),
            &nonce,
            &keyed_mac_chunks(&self.0, &[&transcript]),
        ]
        .concat();
        Ok(format!("{QUICK_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw)))
    }
}

struct QuickProof {
    timestamp_ns: i64,
    nonce: [u8; 16],
    mac: [u8; 32],
}

impl QuickProof {
    fn read(text: &str) -> Option<Self> {
        let raw: [u8; QUICK_BYTES] = URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()?;
        let (timestamp, rest) = raw.split_first_chunk::<8>()?;
        let (nonce, mac) = rest.split_first_chunk::<16>()?;
        Some(Self {
            timestamp_ns: i64::from_le_bytes(*timestamp),
            nonce: *nonce,
            mac: mac.try_into().ok()?,
        })
    }
}

type DpopNonceKey = ([u8; 16], [u8; 16]);

#[derive(Default)]
struct Seen {
    proofs: HashMap<DpopNonceKey, i64>,
    sweep_at: usize,
}

impl Seen {
    fn is_new(&mut self, key: DpopNonceKey, made_ns: i64, cutoff_ns: i64) -> bool {
        if self.proofs.len() >= self.sweep_at.max(FIRST_SWEEP) {
            self.proofs.retain(|_, made| *made >= cutoff_ns);
            self.sweep_at = self.proofs.len() * 2;
        }
        if self.proofs.get(&key).is_some_and(|made| *made >= cutoff_ns) {
            return false;
        }
        self.proofs.insert(key, made_ns);
        true
    }
}

pub struct DpopVerifier {
    max_skew_ns: i64,
    replay_shards: Vec<Mutex<Seen>>,
}

impl Default for DpopVerifier {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SKEW_NS)
    }
}

impl DpopVerifier {
    pub fn new(max_skew_ns: i64) -> Self {
        let mut replay_shards = Vec::with_capacity(DPOP_SHARDS);
        for _ in 0..DPOP_SHARDS {
            replay_shards.push(Mutex::default());
        }
        Self {
            max_skew_ns: max_skew_ns.max(1_000_000_000),
            replay_shards,
        }
    }

    pub fn verify_proof(
        &self,
        keys: &KeyRing,
        token: &CapabilityToken,
        presented: &Presented<'_>,
        token_wire: &str,
        now_ns: i64,
    ) -> Result<(), AuthError> {
        let Some(key_id) = &token.claims.bound_key_id else {
            return Ok(());
        };
        let refused = |reason: &str| AuthError::DpopInvalid(reason.to_string());
        let header = presented
            .proof
            .ok_or_else(|| refused("missing x-oak-dpop header for sender-constrained token"))?
            .trim();
        let method = presented.method.to_ascii_uppercase();
        let digest = hash_domain(HashDomain::Token, token_wire.as_bytes());
        let transcript = |timestamp_ns, nonce: &_| {
            dpop_transcript(&method, presented.path, timestamp_ns, nonce, &digest)
        };
        let (made_ns, nonce) = if let Some(quick) = header.strip_prefix(QUICK_PREFIX) {
            let proof = QuickProof::read(quick).ok_or_else(|| refused("malformed x-oak-dpop proof"))?;
            self.check_time(proof.timestamp_ns, now_ns)?;
            let transcript = transcript(proof.timestamp_ns, &proof.nonce);
            let key = ProofKey::of(token, key_id, keys)?;
            if !constant_time_eq(&keyed_mac_chunks(&key.0, &[&transcript]), &proof.mac) {
                return Err(refused("dpop proof does not match this request and token"));
            }
            (proof.timestamp_ns, proof.nonce)
        } else {
            let proof = DpopProof::decode_header(header)
                .map_err(|_| refused("malformed x-oak-dpop proof"))?;
            if !constant_time_eq(&proof.public_key.key_id, key_id) {
                return Err(refused("dpop public key does not match token cnf key_id"));
            }
            if !proof.http_method.eq_ignore_ascii_case(&method) {
                return Err(refused("dpop http method mismatch"));
            }
            if proof.uri_path != presented.path {
                return Err(refused("dpop uri path mismatch"));
            }
            if !proof.token_wire_digest.ct_eq(&digest) {
                return Err(refused("dpop bound token digest mismatch"));
            }
            self.check_time(proof.timestamp_ns, now_ns)?;
            let transcript = transcript(proof.timestamp_ns, &proof.nonce);
            proof
                .public_key
                .verify(DPOP_SIGN_DOMAIN, &transcript, &proof.signature)
                .map_err(|_| refused("dpop hybrid post-quantum signature invalid"))?;
            (proof.timestamp_ns, proof.nonce)
        };

        let shard_idx = usize::from(nonce[0]) & (DPOP_SHARDS - 1);
        let cutoff = now_ns.saturating_sub(self.max_skew_ns.saturating_mul(2));
        let mut seen = self.replay_shards[shard_idx].lock().unwrap_or_else(|e| e.into_inner());
        if !seen.is_new((*key_id, nonce), made_ns, cutoff) {
            return Err(refused("dpop replay detected"));
        }
        Ok(())
    }

    fn check_time(&self, made_ns: i64, now_ns: i64) -> Result<(), AuthError> {
        if now_ns.saturating_sub(made_ns).saturating_abs() > self.max_skew_ns {
            return Err(AuthError::DpopInvalid(
                "dpop timestamp outside clock skew window".to_string(),
            ));
        }
        Ok(())
    }
}

fn dpop_transcript(
    method: &str,
    uri_path: &str,
    timestamp_ns: i64,
    nonce: &[u8; 16],
    tok_digest: &ObjectId,
) -> Vec<u8> {
    let ts_bytes = timestamp_ns.to_le_bytes();
    let digest = hash_chunks(
        HashDomain::Token,
        &[
            method.as_bytes(),
            uri_path.as_bytes(),
            &ts_bytes,
            nonce.as_slice(),
            tok_digest.as_bytes().as_slice(),
        ],
    );
    digest.as_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proof_counts_up_to_the_last_moment_and_not_after_it() {
        let verifier = DpopVerifier::default();
        let made = 5 * DEFAULT_MAX_SKEW_NS;
        for (away, counts) in [(0, true), (DEFAULT_MAX_SKEW_NS, true), (DEFAULT_MAX_SKEW_NS + 1, false)] {
            assert_eq!(verifier.check_time(made, made + away).is_ok(), counts, "{away} later");
            assert_eq!(verifier.check_time(made, made - away).is_ok(), counts, "{away} earlier");
        }
    }

    #[test]
    fn proofs_are_remembered_while_they_count_and_forgotten_afterwards() {
        const WINDOW: i64 = 1_000;
        let mut seen = Seen::default();
        let key = |turn: i64| ([1; 16], u128::from(turn.unsigned_abs()).to_le_bytes());
        for now in 0..20_000 {
            assert!(seen.is_new(key(now), now, now - WINDOW));
            assert!(!seen.is_new(key(now), now, now - WINDOW));
            assert!(!seen.is_new(key((now - WINDOW).max(0)), now, now - WINDOW));
            assert!(seen.proofs.len() <= 3 * 1_001);
        }
    }
}
