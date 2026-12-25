use crate::AuthError;
use crate::permissions::{Action, Permissions};
use crate::token::{AgentPassport, CapabilityToken, Subject};
use crate::token::TokenClaims;
use oaktree_core::RepoPath;
use oaktree_storage::Transaction;
use std::marker::PhantomData;
use std::sync::Arc;
pub use oaktree_api::scope::*;

#[derive(Debug, Clone)]
pub struct Grant<T> {
    pub target: T,
    pub permissions: Permissions,
    pub unreadable: Vec<RepoPath>,
    pub unwritable: Vec<RepoPath>,
}

impl<T> Grant<T> {
    pub fn open(target: T, permissions: Permissions) -> Self {
        Self {
            target,
            permissions,
            unreadable: Vec::new(),
            unwritable: Vec::new(),
        }
    }
}

pub struct Identity<'a> {
    pub subject: &'a Subject,
    pub agent: Option<&'a AgentPassport>,
    pub via_installation: Option<&'a str>,
}

impl<'a> From<&'a TokenClaims> for Identity<'a> {
    fn from(claims: &'a TokenClaims) -> Self {
        Self {
            subject: &claims.subject,
            agent: claims.agent.as_ref(),
            via_installation: claims.via_installation.as_deref(),
        }
    }
}

pub trait Directory: Send + Sync {
    fn org_grant(
        &self,
        tx: &mut Transaction,
        who: &Identity<'_>,
        org: OrgName<'_>,
    ) -> Result<Grant<OrgRef>, AuthError>;

    fn repo_grant(
        &self,
        tx: &mut Transaction,
        who: &Identity<'_>,
        repo: RepoName<'_>,
    ) -> Result<Grant<RepoRef>, AuthError>;

    fn is_platform_admin(
        &self,
        tx: &mut Transaction,
        who: &Identity<'_>,
    ) -> Result<bool, AuthError>;
}

pub trait Granted: Scope {
    fn grant(
        directory: &dyn Directory,
        tx: &mut Transaction,
        who: &Identity<'_>,
        name: Self::Name<'_>,
    ) -> Result<Grant<Self>, AuthError>;
}

impl Granted for RepoRef {
    fn grant(
        directory: &dyn Directory,
        tx: &mut Transaction,
        who: &Identity<'_>,
        name: RepoName<'_>,
    ) -> Result<Grant<Self>, AuthError> {
        directory.repo_grant(tx, who, name)
    }
}

impl Granted for OrgRef {
    fn grant(
        directory: &dyn Directory,
        tx: &mut Transaction,
        who: &Identity<'_>,
        name: OrgName<'_>,
    ) -> Result<Grant<Self>, AuthError> {
        directory.org_grant(tx, who, name)
    }
}

impl Granted for TokenScope {
    fn grant(
        _: &dyn Directory,
        _: &mut Transaction,
        _: &Identity<'_>,
        (): (),
    ) -> Result<Grant<Self>, AuthError> {
        Ok(Grant::open(Self, Permissions::everyday()))
    }
}

impl Granted for AccountScope {
    fn grant(
        _: &dyn Directory,
        _: &mut Transaction,
        who: &Identity<'_>,
        (): (),
    ) -> Result<Grant<Self>, AuthError> {
        let direct = who.agent.is_none()
            && who.via_installation.is_none()
            && matches!(who.subject, Subject::Account { .. });
        Ok(Grant::open(
            Self,
            if direct {
                Permissions::everyday()
            } else {
                Permissions::READ_ORG
            },
        ))
    }
}

impl Granted for PlatformScope {
    fn grant(
        directory: &dyn Directory,
        tx: &mut Transaction,
        who: &Identity<'_>,
        (): (),
    ) -> Result<Grant<Self>, AuthError> {
        let admin = who.agent.is_none()
            && who.via_installation.is_none()
            && directory.is_platform_admin(tx, who)?;
        Ok(Grant::open(
            Self,
            if admin {
                Permissions::all()
            } else {
                Permissions::NONE
            },
        ))
    }
}

pub struct Permit<A, S = RepoRef> {
    token: Arc<CapabilityToken>,
    grant: Grant<S>,
    is_person: bool,
    action: PhantomData<A>,
}

impl<A: Action, S: Scope> Permit<A, S> {
    pub(crate) fn new(token: Arc<CapabilityToken>, grant: Grant<S>, is_person: bool) -> Self {
        Self {
            token,
            grant,
            is_person,
            action: PhantomData,
        }
    }

    pub fn target(&self) -> &S {
        &self.grant.target
    }

    pub fn actor(&self) -> &str {
        &self.token.claims.actor
    }

    pub fn subject(&self) -> &Subject {
        &self.token.claims.subject
    }

    pub fn sponsor(&self) -> String {
        self.token.claims.subject.key()
    }

    pub fn agent(&self) -> Option<&AgentPassport> {
        self.token.claims.agent.as_ref()
    }

    pub fn is_person(&self) -> bool {
        self.is_person
    }

    pub fn token(&self) -> &CapabilityToken {
        &self.token
    }

    pub fn may(&self, permission: Permissions) -> bool {
        self.grant
            .permissions
            .intersect(self.token.claims.limits.permissions)
            .contains(permission)
    }

    pub fn permissions(&self) -> Permissions {
        self.grant
            .permissions
            .intersect(self.token.claims.limits.permissions)
    }

    pub fn unreadable_paths(&self) -> &[RepoPath] {
        &self.grant.unreadable
    }

    pub fn can_read(&self, path: &RepoPath) -> bool {
        !self
            .grant
            .unreadable
            .iter()
            .any(|closed| path.matches_prefix(closed))
    }

    pub fn check_readable(&self, path: &RepoPath) -> Result<(), AuthError> {
        if self.can_read(path) {
            Ok(())
        } else {
            Err(AuthError::NotVisible(format!("path {path}")))
        }
    }

    pub fn check_writable<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a RepoPath>,
    ) -> Result<(), AuthError> {
        let limits = &self.token.claims.limits.write_paths;
        for path in paths {
            let inside =
                limits.is_empty() || limits.iter().any(|prefix| path.matches_prefix(prefix));
            let closed = self
                .grant
                .unwritable
                .iter()
                .any(|prefix| path.matches_prefix(prefix));
            if !inside || closed {
                return Err(AuthError::PathScopeViolation(path.to_string()));
            }
        }
        Ok(())
    }
}
