pub use oaktree_api::clock::*;

pub fn unix_seconds(now_ns: i64) -> i64 {
    now_ns.max(0) / NANOS_PER_SECOND
}
