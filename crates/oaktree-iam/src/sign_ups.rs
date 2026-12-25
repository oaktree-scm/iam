use crate::{Iam, IamError};
use oaktree_auth::AuthError;
use oaktree_storage::Transaction;

const SIGN_UPS: &str = "sys.sign_ups";
const NANOS_PER_DAY: i64 = 86_400_000_000_000;

pub fn day_of(who: &str, now_ns: i64) -> String {
    format!("{who}/{}", now_ns.div_euclid(NANOS_PER_DAY))
}

pub fn is_past(place: &str, now_ns: i64) -> bool {
    let day = place.rsplit_once('/').and_then(|(_, day)| day.parse::<i64>().ok());
    day.is_none_or(|day| day < now_ns.div_euclid(NANOS_PER_DAY))
}

pub fn used_up() -> AuthError {
    AuthError::RateLimited {
        retry_after_ms: 3_600_000,
    }
}

impl Iam {
    pub(crate) fn count_sign_up(
        &self,
        tx: &mut Transaction,
        peer: &str,
        now_ns: i64,
    ) -> Result<(), IamError> {
        let today = day_of(peer, now_ns);
        let before: u32 = tx.get(SIGN_UPS, &today)?.unwrap_or(0);
        if before >= self.settings().sign_ups_per_address_per_day {
            return Err(used_up().into());
        }
        Ok(tx.put(SIGN_UPS, &today, &(before + 1))?)
    }

    pub fn forget_old_sign_ups(&self, now_ns: i64) -> Result<usize, IamError> {
        Ok(self.catalog().sweep(SIGN_UPS, |place, _: &u32| is_past(place, now_ns))?)
    }
}
