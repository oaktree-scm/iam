use crate::clock::Ttl;
use crate::engine::Caller;
use crate::token::{CapabilityToken, TokenClaims};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

const AUTOMATIC: &str = "automatic";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandingOrder(TokenClaims);

impl StandingOrder {
    pub fn by(caller: &Caller, lasts: Ttl, now_ns: i64) -> Self {
        Self(TokenClaims {
            expires_at_ns: lasts.after(now_ns),
            ..caller.token.claims.clone()
        })
    }

    pub fn automatic(caller: &Caller, name: &str, now_ns: i64) -> Self {
        let Self(claims) = Self::by(caller, Ttl::LONGEST, now_ns);
        Self(TokenClaims {
            token_id: AUTOMATIC.to_string(),
            actor: format!("{}/{name}", claims.actor),
            ancestors: Vec::new(),
            ..claims
        })
    }

    pub fn actor(&self) -> &str {
        &self.0.actor
    }

    pub fn caller(&self) -> Caller {
        Caller {
            token: Arc::new(CapabilityToken::unsigned(self.0.clone())),
            peer: AUTOMATIC.to_string(),
        }
    }
}
