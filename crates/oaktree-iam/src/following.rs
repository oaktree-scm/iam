use crate::directory::{NAMES, NameEntry, REPO_NAMES, Resources, permissions_on};
use crate::orgs::load_org;
use crate::{Iam, IamError};
use oaktree_auth::{
    Caller, CapabilityToken, OrgName, OrgRef, Permissions, Permit, ReadOrg, ReadRepo, RepoName,
    RepoRef, Scope,
};
use oaktree_storage::{Event, Transaction, event_stream};
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy)]
pub enum Followed<'a> {
    Repo(RepoName<'a>),
    Org(OrgName<'a>),
}

#[derive(Debug, Default)]
pub struct News {
    pub owner: String,
    pub events: Vec<Event>,
    pub seen: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Audience {
    RepoReader,
    OrgReader,
    OrgRepoReader,
    AdminOnly,
}

fn audience_of(kind: &str) -> Audience {
    match kind {
        "breakage.closed"
        | "breakage.opened"
        | "change.landed"
        | "deployment.changed"
        | "deployment.wave"
        | "experiment.started"
        | "experiment.stopped"
        | "image.deleted"
        | "image.pushed"
        | "issue.commented"
        | "issue.opened"
        | "issue.updated"
        | "lease.released"
        | "lease.taken"
        | "metric.worse"
        | "pipeline.invalid"
        | "queue.testing"
        | "ref.changed"
        | "release.published"
        | "release.yanked"
        | "repo.updated"
        | "review.commented"
        | "review.opened"
        | "review.queued"
        | "review.unqueued"
        | "review.updated"
        | "review.verdict"
        | "run.finished"
        | "run.started" => Audience::RepoReader,
        "fleet.changed"
        | "invitation.withdrawn"
        | "member.changed"
        | "member.invited"
        | "member.left"
        | "member.removed"
        | "org.updated"
        | "proposal.created"
        | "proposal.done"
        | "proposal.withdrawn"
        | "team.changed"
        | "team.deleted" => Audience::OrgReader,
        "repo.created" | "repo.forked" | "repo.imported" | "repo.restored" => {
            Audience::OrgRepoReader
        }
        _ => Audience::AdminOnly,
    }
}

struct RepoSight<'a> {
    resources: &'a dyn Resources,
    token: &'a CapabilityToken,
    repos: HashMap<(String, String), bool>,
    orgs: HashMap<String, Option<String>>,
}

impl<'a> RepoSight<'a> {
    fn new(resources: &'a dyn Resources, token: &'a CapabilityToken) -> Self {
        Self {
            resources,
            token,
            repos: HashMap::new(),
            orgs: HashMap::new(),
        }
    }

    fn can_see_repo(
        &mut self,
        tx: &mut Transaction,
        org_id: &str,
        repo_name: &str,
    ) -> Result<bool, IamError> {
        let key = (org_id.to_string(), repo_name.to_string());
        if let Some(allowed) = self.repos.get(&key) {
            return Ok(*allowed);
        }
        let mut allowed = false;
        if let Some(entry) = tx.get::<NameEntry>(REPO_NAMES, &format!("{org_id}/{repo_name}"))?
            && !entry.forwarded
        {
            self.resources.with(tx, &entry.id, &mut |tx, repo| {
                if repo.org_id == org_id && repo.name == repo_name {
                    allowed = permissions_on(tx, self.token, repo)?.contains(Permissions::READ_REPO);
                }
                Ok(())
            })?;
        }
        self.repos.insert(key, allowed);
        Ok(allowed)
    }

    fn open_org_id(
        &mut self,
        tx: &mut Transaction,
        slug: &str,
    ) -> Result<Option<String>, IamError> {
        if let Some(found) = self.orgs.get(slug) {
            return Ok(found.clone());
        }
        let found = match tx.get::<NameEntry>(NAMES, slug)? {
            Some(entry) if !entry.forwarded => load_org(tx, &entry.id)?
                .filter(|org| org.closed.is_none() && org.slug == slug)
                .map(|org| org.id),
            _ => None,
        };
        self.orgs.insert(slug.to_string(), found.clone());
        Ok(found)
    }

    fn can_see_source(&mut self, tx: &mut Transaction, from: &str) -> Result<bool, IamError> {
        let Some((org_slug, repo_name)) = from.split_once('/') else {
            return Ok(true);
        };
        let Some(org_id) = self.open_org_id(tx, org_slug)? else {
            return Ok(false);
        };
        self.can_see_repo(tx, &org_id, repo_name)
    }
}

fn collect_repo(
    iam: &Iam,
    tx: &Transaction,
    permit: &Permit<ReadRepo, RepoRef>,
    after: Option<u64>,
    limit: usize,
) -> Result<News, IamError> {
    let owner = permit.target().audit_owner().to_string();
    let Some(after) = after else {
        let seen = tx.last_sequence(&event_stream(&owner)?)?;
        return Ok(News {
            owner,
            events: Vec::new(),
            seen,
        });
    };
    let mut events = iam.catalog().read_events(&owner, after, limit)?;
    let seen = events.last().map_or(after, |event| event.seq);
    let is_admin = permit.may(Permissions::ADMIN_REPO);
    let whole = permit.check_full_view().is_ok();
    let current_name = permit.target().name.as_str();
    events.retain(|held| {
        if is_admin {
            return true;
        }
        if audience_of(&held.event.kind) != Audience::RepoReader {
            return false;
        }
        held.event
            .detail
            .get("repo")
            .and_then(Value::as_str)
            .is_none_or(|named| named == current_name)
    });
    if !whole {
        for held in &mut events {
            held.event.detail = Value::Null;
        }
    }
    Ok(News {
        owner,
        events,
        seen,
    })
}

fn collect_org(
    iam: &Iam,
    tx: &mut Transaction,
    permit: &Permit<ReadOrg, OrgRef>,
    after: Option<u64>,
    limit: usize,
) -> Result<News, IamError> {
    let owner = permit.target().audit_owner().to_string();
    let Some(after) = after else {
        let seen = tx.last_sequence(&event_stream(&owner)?)?;
        return Ok(News {
            owner,
            events: Vec::new(),
            seen,
        });
    };
    let raw = iam.catalog().read_events(&owner, after, limit)?;
    let seen = raw.last().map_or(after, |event| event.seq);
    let is_admin = permit.may(Permissions::ADMIN_ORG);
    let org_id = permit.target().id.as_str();
    let org_slug = permit.target().slug.as_str();
    let mut sight = RepoSight::new(iam.resources(), permit.token());
    let mut events = Vec::with_capacity(raw.len());
    for mut held in raw {
        if is_admin {
            if let Some(from) = held.event.detail.get("from").and_then(Value::as_str)
                && let Some((from_org, _)) = from.split_once('/')
                && from_org != org_slug
                && !sight.can_see_source(tx, from)?
                && let Value::Object(fields) = &mut held.event.detail
            {
                fields.remove("from");
            }
            events.push(held);
            continue;
        }
        match audience_of(&held.event.kind) {
            Audience::AdminOnly | Audience::RepoReader => {}
            Audience::OrgReader => {
                let current_slug = held
                    .event
                    .detail
                    .get("org")
                    .and_then(Value::as_str)
                    .is_none_or(|named| named == org_slug);
                if current_slug {
                    events.push(held);
                }
            }
            Audience::OrgRepoReader => {
                let Some(repo_name) = held.event.detail.get("repo").and_then(Value::as_str) else {
                    continue;
                };
                if !sight.can_see_repo(tx, org_id, repo_name)? {
                    continue;
                }
                let hide_from = match held.event.detail.get("from").and_then(Value::as_str) {
                    Some(from) => !sight.can_see_source(tx, from)?,
                    None => false,
                };
                if hide_from && let Value::Object(fields) = &mut held.event.detail {
                    fields.remove("from");
                }
                events.push(held);
            }
        }
    }
    Ok(News {
        owner,
        events,
        seen,
    })
}

impl Iam {
    pub fn news(
        &self,
        caller: &Caller,
        followed: Followed<'_>,
        after: Option<u64>,
        limit: usize,
        now_ns: i64,
    ) -> Result<News, IamError> {
        self.catalog().look(|tx| match followed {
            Followed::Repo(name) => {
                let permit =
                    self.auth().authorize::<ReadRepo, RepoRef>(tx, caller, name, now_ns)?;
                collect_repo(self, tx, &permit, after, limit)
            }
            Followed::Org(name) => {
                let permit =
                    self.auth().authorize::<ReadOrg, OrgRef>(tx, caller, name, now_ns)?;
                collect_org(self, tx, &permit, after, limit)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oaktree_api::operation::EVENTS;

    #[test]
    fn unlisted_and_sensitive_events_fail_closed_to_administrators() {
        assert_eq!(audience_of("future.unknown_event"), Audience::AdminOnly);
        for admin_only in [
            "app.set",
            "app.deleted",
            "collaborator.changed",
            "environment.set",
            "environment.removed",
            "federation.set",
            "federation.removed",
            "installation.set",
            "installation.removed",
            "org.recovered",
            "repo.deleted",
            "repo.path_rules_changed",
            "repo.policy_changed",
            "repo.transferred",
            "runner.changed",
            "runner.removed",
            "secret.set",
            "secret.deleted",
            "service_account.removed",
            "sso.set",
            "sso.removed",
            "webhook.set",
            "webhook.removed",
            "webhook.switched_off",
        ] {
            assert!(EVENTS.contains(&admin_only), "{admin_only}");
            assert_eq!(audience_of(admin_only), Audience::AdminOnly, "{admin_only}");
        }
        for repo_named in ["repo.created", "repo.restored", "repo.forked", "repo.imported"] {
            assert!(EVENTS.contains(&repo_named), "{repo_named}");
            assert_eq!(audience_of(repo_named), Audience::OrgRepoReader, "{repo_named}");
        }
    }
}
