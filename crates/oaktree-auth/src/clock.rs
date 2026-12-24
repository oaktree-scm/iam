use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};
use std::borrow::Cow;

const NANOS_PER_SECOND: i64 = 1_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Ttl(u32);

impl Ttl {
    pub const LONGEST: Self = Self(366 * 86_400);

    pub const fn seconds(seconds: u32) -> Self {
        Self(seconds)
    }

    pub const fn minutes(minutes: u32) -> Self {
        Self(minutes * 60)
    }

    pub const fn hours(hours: u32) -> Self {
        Self(hours * 3600)
    }

    pub const fn days(days: u32) -> Self {
        Self(days * 86_400)
    }

    pub fn as_seconds(self) -> u32 {
        self.0
    }

    pub fn after(self, now_ns: i64) -> i64 {
        now_ns.saturating_add(i64::from(self.0) * NANOS_PER_SECOND)
    }
}

impl<'de> Deserialize<'de> for Ttl {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let seconds = u64::deserialize(input)?;
        u32::try_from(seconds)
            .ok()
            .map(Self)
            .filter(|ttl| ttl.0 > 0 && *ttl <= Self::LONGEST)
            .ok_or_else(|| {
                D::Error::custom(format!(
                    "a lifetime must be between 1 and {} seconds, not {seconds}",
                    Self::LONGEST.0
                ))
            })
    }
}

impl JsonSchema for Ttl {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("Seconds")
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "integer", "minimum": 1, "maximum": Self::LONGEST.0 })
    }
}

pub fn unix_seconds(now_ns: i64) -> i64 {
    now_ns.max(0) / NANOS_PER_SECOND
}
