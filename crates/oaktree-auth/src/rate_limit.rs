use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use oaktree_crypto::{HashDomain, hash_domain};
use serde::{Deserialize, Serialize};

const NUM_SHARDS: usize = 256;
const STRIKE_FORGIVEN_EVERY_NS: u64 = 2_000_000_000;
pub const DEFAULT_MAX_RATE_CELLS: usize = 65_536;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct GcraConfig {
    pub requests_per_second: u64,
    pub burst_capacity: u64,
    pub max_auth_strikes: u64,
    pub quarantine_duration_ns: i64,
}

impl Default for GcraConfig {
    fn default() -> Self {
        Self {
            requests_per_second: 5_000,
            burst_capacity: 1_000,
            max_auth_strikes: 64,
            quarantine_duration_ns: 30_000_000_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    Allowed,
    Limited { retry_after_ms: u64 },
}

#[derive(Clone, Copy)]
struct SubjectCell {
    tat_ns: u64,
    strikes: u64,
    last_strike_ns: u64,
    quarantine_until_ns: u64,
}

impl SubjectCell {
    fn new(now: u64) -> Self {
        Self {
            tat_ns: now,
            strikes: 0,
            last_strike_ns: now,
            quarantine_until_ns: 0,
        }
    }
}

struct RateShard {
    cells: HashMap<[u8; 16], SubjectCell>,
}

pub struct GcraRateLimiter {
    config: GcraConfig,
    emission_interval_ns: u64,
    delay_tolerance_ns: u64,
    max_cells: usize,
    max_per_shard: usize,
    shards: Vec<Mutex<RateShard>>,
}

impl GcraRateLimiter {
    pub fn new(config: GcraConfig) -> Self {
        Self::with_max_cells(config, DEFAULT_MAX_RATE_CELLS)
    }

    pub fn with_max_cells(config: GcraConfig, max_cells: usize) -> Self {
        let capped_max = max_cells.max(NUM_SHARDS);
        let max_per_shard = (capped_max / NUM_SHARDS).max(1);
        let rps = config.requests_per_second.max(1);
        let emission_interval_ns = (1_000_000_000u64 / rps).max(1);
        let delay_tolerance_ns = emission_interval_ns.saturating_mul(config.burst_capacity.max(1));
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(Mutex::new(RateShard {
                cells: HashMap::new(),
            }));
        }
        Self {
            config,
            emission_interval_ns,
            delay_tolerance_ns,
            max_cells: max_per_shard * NUM_SHARDS,
            max_per_shard,
            shards,
        }
    }

    pub fn max_cells(&self) -> usize {
        self.max_cells
    }

    pub fn is_quarantined(&self, subject: &str, now_ns: i64) -> bool {
        let now = now_ns.max(0) as u64;
        let key = normalize_subject_key(subject);
        let shard = self.shard_for(&key).lock().unwrap_or_else(|e| e.into_inner());
        shard
            .cells
            .get(&key)
            .is_some_and(|c| c.quarantine_until_ns > now)
    }

    pub fn record_auth_strike(&self, subject: &str, now_ns: i64) {
        self.record_strikes(subject, 1, now_ns);
    }

    fn record_strikes(&self, subject: &str, count_delta: u64, now_ns: i64) {
        let now = now_ns.max(0) as u64;
        let key = normalize_subject_key(subject);
        let mut shard = self.shard_for(&key).lock().unwrap_or_else(|e| e.into_inner());
        let cell = self.ensure_cell(&mut shard, key, now);
        let forgiven = now.saturating_sub(cell.last_strike_ns) / STRIKE_FORGIVEN_EVERY_NS;
        cell.strikes = cell.strikes.saturating_sub(forgiven).saturating_add(count_delta);
        cell.last_strike_ns = now;
        if cell.strikes >= self.config.max_auth_strikes {
            let until = now.saturating_add(self.config.quarantine_duration_ns.max(0) as u64);
            cell.quarantine_until_ns = cell.quarantine_until_ns.max(until);
        }
    }

    pub fn check(&self, subject: &str, now_ns: i64) -> RateDecision {
        self.check_cost(subject, 1, now_ns)
    }

    pub fn check_cost(&self, subject: &str, cost_units: u64, now_ns: i64) -> RateDecision {
        let now = now_ns.max(0) as u64;
        let units = cost_units.max(1);
        let key = normalize_subject_key(subject);
        let mut shard = self.shard_for(&key).lock().unwrap_or_else(|e| e.into_inner());
        let cell = self.ensure_cell(&mut shard, key, now);

        let base = cell.tat_ns.max(now);
        let increment = self.emission_interval_ns.saturating_mul(units);
        let new_tat = base.saturating_add(increment);
        let allow_at = new_tat.saturating_sub(self.delay_tolerance_ns.max(increment));

        if allow_at > now {
            let wait_ns = allow_at - now;
            let retry_after_ms = (wait_ns / 1_000_000).max(1);
            return RateDecision::Limited { retry_after_ms };
        }

        cell.tat_ns = new_tat;
        RateDecision::Allowed
    }

    fn shard_for(&self, key: &[u8; 16]) -> &Mutex<RateShard> {
        let idx = (usize::from(key[4]) ^ (usize::from(key[5]) << 3) ^ usize::from(key[7]))
            & (NUM_SHARDS - 1);
        &self.shards[idx]
    }

    fn ensure_cell<'a>(
        &self,
        shard: &'a mut RateShard,
        key: [u8; 16],
        now: u64,
    ) -> &'a mut SubjectCell {
        if !shard.cells.contains_key(&key) && shard.cells.len() >= self.max_per_shard {
            let least_missed = shard.cells.iter().min_by_key(|(_, cell)| {
                let shut_out = cell.quarantine_until_ns > now;
                (shut_out, if shut_out { cell.quarantine_until_ns } else { cell.tat_ns })
            });
            if let Some(evicted) = least_missed.map(|(key, _)| *key) {
                shard.cells.remove(&evicted);
            }
        }
        shard.cells.entry(key).or_insert_with(|| SubjectCell::new(now))
    }
}

pub fn normalize_subject_key(subject: &str) -> [u8; 16] {
    if let Ok(ip) = subject.parse::<IpAddr>() {
        return pack_ip_key(ip);
    }
    if let Ok(sa) = subject.parse::<SocketAddr>() {
        return pack_ip_key(sa.ip());
    }
    let digest = hash_domain(HashDomain::Token, subject.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    out[0] |= 0x80;
    out
}

fn pack_ip_key(ip: IpAddr) -> [u8; 16] {
    let mut out = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => {
            out[0] = 0x04;
            out[4..8].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                out[0] = 0x04;
                out[4..8].copy_from_slice(&mapped_v4.octets());
            } else {
                out[0] = 0x06;
                out[4..12].copy_from_slice(&v6.octets()[..8]);
            }
        }
    }
    out
}
