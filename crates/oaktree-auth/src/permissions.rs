use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Cow;
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Permissions(u64);

macro_rules! permissions {
    ($($constant:ident = $name:literal),+ $(,)?) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        enum Bit { $($constant),+ }

        impl Permissions {
            $(pub const $constant: Self = Self(1 << Bit::$constant as u32);)+
            pub const NAMED: &'static [(&'static str, Self)] = &[$(($name, Self::$constant)),+];
        }
    };
}

permissions! {
    READ_REPO = "repo.read",
    WRITE_REPO = "repo.write",
    LAND = "repo.land",
    ADMIN_REPO = "repo.admin",
    UPLOAD = "object.upload",
    REVIEW = "review.write",
    APPROVE = "review.approve",
    ISSUES = "issue.write",
    PIPELINES = "pipeline.run",
    RUNNER = "runner.work",
    SECRETS = "secret.manage",
    RELEASES = "release.manage",
    DEPLOYMENTS = "deployment.manage",
    WEBHOOKS = "webhook.manage",
    EXPERIMENTS = "experiment.run",
    READ_ARTIFACTS = "artifact.read",
    WRITE_ARTIFACTS = "artifact.write",
    READ_ORG = "org.read",
    ADMIN_ORG = "org.admin",
    APPS = "app.manage",
    READ_AUDIT = "audit.read",
    ACCOUNT = "account.manage",
    PLATFORM = "platform.admin",
}

impl Permissions {
    pub const NONE: Self = Self(0);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn all() -> Self {
        Self::NAMED
            .iter()
            .fold(Self::NONE, |sum, (_, bit)| sum.union(*bit))
    }

    pub fn everyday() -> Self {
        Self::all().without(Self::PLATFORM)
    }

    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Self::NAMED
            .iter()
            .filter(move |(_, bit)| self.contains(*bit))
            .map(|(name, _)| *name)
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::NAMED
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, bit)| *bit)
    }
}

impl fmt::Display for Permissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.names().collect::<Vec<_>>().join(", "))
    }
}

impl fmt::Debug for Permissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Permissions({self})")
    }
}

impl Serialize for Permissions {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.collect_seq(self.names())
    }
}

impl<'de> Deserialize<'de> for Permissions {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        Vec::<String>::deserialize(input)?
            .iter()
            .try_fold(Self::NONE, |sum, name| {
                Self::parse(name)
                    .map(|bit| sum.union(bit))
                    .ok_or_else(|| D::Error::custom(format!("unknown permission '{name}'")))
            })
    }
}

impl JsonSchema for Permissions {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("Permissions")
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let names: Vec<&str> = Self::NAMED.iter().map(|(name, _)| *name).collect();
        json_schema!({ "type": "array", "items": { "type": "string", "enum": names } })
    }
}

pub trait Action: Send + Sync + 'static {
    const NEEDS: Permissions;
    const COST: u64;
}

macro_rules! actions {
    ($($action:ident needs $permission:ident costs $cost:literal),+ $(,)?) => {
        $(
            pub struct $action;
            impl Action for $action {
                const NEEDS: Permissions = Permissions::$permission;
                const COST: u64 = $cost;
            }
        )+
    };
}

actions! {
    ReadRepo needs READ_REPO costs 1,
    WriteRepo needs WRITE_REPO costs 2,
    Land needs LAND costs 5,
    AdminRepo needs ADMIN_REPO costs 2,
    Upload needs UPLOAD costs 1,
    Review needs REVIEW costs 2,
    Approve needs APPROVE costs 2,
    WriteIssues needs ISSUES costs 2,
    RunPipelines needs PIPELINES costs 3,
    WorkAsRunner needs RUNNER costs 1,
    ManageSecrets needs SECRETS costs 4,
    ManageReleases needs RELEASES costs 3,
    ManageDeployments needs DEPLOYMENTS costs 3,
    ManageWebhooks needs WEBHOOKS costs 2,
    RunExperiments needs EXPERIMENTS costs 2,
    ReadArtifacts needs READ_ARTIFACTS costs 1,
    WriteArtifacts needs WRITE_ARTIFACTS costs 3,
    ReadOrg needs READ_ORG costs 1,
    AdminOrg needs ADMIN_ORG costs 3,
    ManageApps needs APPS costs 3,
    ReadAudit needs READ_AUDIT costs 2,
    UseAccount needs READ_ORG costs 1,
    ManageAccount needs ACCOUNT costs 3,
    AdminPlatform needs PLATFORM costs 1,
    UseToken needs NONE costs 1,
}
