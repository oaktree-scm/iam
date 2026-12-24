use std::collections::HashMap;
use std::sync::Mutex;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oaktree_crypto::{
    HashDomain, HybridKeypair, HybridPublicKey, HybridSignature, ObjectId, constant_time_eq,
    fill_random, hash_chunks, hash_domain,
};
use serde::{Deserialize, Serialize};
use crate::AuthError;

pub const DPOP_SIGN_DOMAIN: &[u8] = b"oaktree.auth.dpop.v1";
pub const HEADER_OAK_DPOP: &str = "x-oak-dpop";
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
        expected_key_id: &[u8; 16],
        expected_method: &str,
        expected_uri_path: &str,
        token_wire: &str,
        header_val: Option<&str>,
        now_ns: i64,
    ) -> Result<(), AuthError> {
        let Some(hdr) = header_val else {
            return Err(AuthError::DpopInvalid(
                "missing x-oak-dpop header for sender-constrained token".to_string(),
            ));
        };
        let proof = DpopProof::decode_header(hdr)
            .map_err(|_| AuthError::DpopInvalid("malformed x-oak-dpop proof".to_string()))?;

        if !constant_time_eq(&proof.public_key.key_id, expected_key_id) {
            return Err(AuthError::DpopInvalid(
                "dpop public key does not match token cnf key_id".to_string(),
            ));
        }
        if !proof.http_method.eq_ignore_ascii_case(expected_method) {
            return Err(AuthError::DpopInvalid("dpop http method mismatch".to_string()));
        }
        if proof.uri_path != expected_uri_path {
            return Err(AuthError::DpopInvalid("dpop uri path mismatch".to_string()));
        }

        let skew = now_ns.saturating_sub(proof.timestamp_ns).abs();
        if skew > self.max_skew_ns {
            return Err(AuthError::DpopInvalid(
                "dpop timestamp outside clock skew window".to_string(),
            ));
        }

        let expected_tok_digest = hash_domain(HashDomain::Token, token_wire.as_bytes());
        if !proof.token_wire_digest.ct_eq(&expected_tok_digest) {
            return Err(AuthError::DpopInvalid("dpop bound token digest mismatch".to_string()));
        }

        let transcript = dpop_transcript(
            &proof.http_method.to_ascii_uppercase(),
            &proof.uri_path,
            proof.timestamp_ns,
            &proof.nonce,
            &proof.token_wire_digest,
        );
        proof
            .public_key
            .verify(DPOP_SIGN_DOMAIN, &transcript, &proof.signature)
            .map_err(|_| {
                AuthError::DpopInvalid("dpop hybrid post-quantum signature invalid".to_string())
            })?;

        let shard_idx = usize::from(proof.nonce[0]) & (DPOP_SHARDS - 1);
        let cutoff = now_ns.saturating_sub(self.max_skew_ns.saturating_mul(2));
        let mut seen = self.replay_shards[shard_idx].lock().unwrap_or_else(|e| e.into_inner());
        if !seen.is_new((proof.public_key.key_id, proof.nonce), proof.timestamp_ns, cutoff) {
            return Err(AuthError::DpopInvalid("dpop replay detected".to_string()));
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
