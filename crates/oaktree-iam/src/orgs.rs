use crate::IamError;
use crate::directory::{
    check_note, check_shown_name, claim_org_name, find_org, forward_org_name, repo_id_by_name,
    repo_ids_by_name, validate_slug,
};
use crate::gate::{Cx, Page, Run, list_page};
use crate::gate::Host;
use crate::second_person::check_guard_list;
use oaktree_api::closing::AdministerOrg;
use oaktree_auth::{
    AuthEngine, IssuedToken, Narrow, Narrowing, NewToken, OrgName, Permissions, Subject,
    active_account, random_id,
};
use oaktree_core::validate_clean_text;
use oaktree_storage::Transaction;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
pub use oaktree_api::orgs::*;

const ORGS: &str = "sys.orgs";
pub const CLOSED: &str = "sys.closed_orgs";
const MEMBERS: &str = "sys.members";
const MEMBERSHIPS: &str = "sys.memberships";
const TEAMS: &str = "sys.teams";
const TEAM_MEMBERSHIPS: &str = "sys.team_memberships";
const TEAM_ROLES: &str = "sys.team_roles";
const FLEETS: &str = "sys.fleets";
const INVITATIONS: &str = "sys.invitations";
const INVITED: &str = "sys.invited";

pub fn load_org(tx: &mut Transaction, id: &str) -> Result<Option<Org>, IamError> {
    Ok(tx.get_known(ORGS, id)?)
}

pub fn save_org(tx: &mut Transaction, org: &Org) -> Result<(), IamError> {
    Ok(tx.put(ORGS, &org.id, org)?)
}

pub fn require_org(tx: &mut Transaction, id: &str) -> Result<Org, IamError> {
    load_org(tx, id)?.ok_or_else(|| IamError::NotFound("that organization".to_string()))
}

pub fn is_org_open(tx: &mut Transaction, org_id: &str) -> Result<bool, IamError> {
    Ok(load_org(tx, org_id)?.is_some_and(|org| org.closed.is_none()))
}

pub(crate) fn check_confirm_name(said: &str, name: &str) -> Result<(), IamError> {
    if said == name {
        Ok(())
    } else {
        Err(IamError::Validation(format!("to confirm, repeat the name '{name}'")))
    }
}

pub fn close_org(
    tx: &mut Transaction,
    mut org: Org,
    confirm: Option<&str>,
    now_ns: i64,
    mut live_repos: impl FnMut(&mut Transaction, &str) -> Result<Vec<String>, IamError>,
) -> Result<Org, IamError> {
    if let Some(said) = confirm {
        check_confirm_name(said, &org.slug)?;
        if org.personal {
            return Err(IamError::Conflict(
                "this goes away together with its account: oak account delete".to_string(),
            ));
        }
    }
    let left = live_repos(tx, &org.id)?;
    if !left.is_empty() {
        let names: Vec<String> = left.iter().map(|name| format!("{}/{name}", org.slug)).collect();
        return Err(IamError::Conflict(format!(
            "delete or transfer the repositories first: {}",
            names.join(", ")
        )));
    }
    org.closed = Some(Closed {
        at_ns: now_ns,
        reason: "it was deleted".to_string(),
    });
    save_org(tx, &org)?;
    disband(tx, &org.id)?;
    tx.put(CLOSED, &format!("{now_ns:020}/{}", org.id), &org.slug)?;
    Ok(org)
}

impl<S: Host> Run<S> for AdministerOrg {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Org, S::Error> {
        let mut org = find_org(cx.tx, OrgName(&self.org))?;
        if self.resume && self.suspend.is_some() {
            return Err(IamError::Validation("either suspend or resume".to_string()).into());
        }
        if self.resume {
            org.closed = None;
            let marks: Vec<(String, String)> = cx.tx.list(CLOSED, "", None, usize::MAX)?;
            for (place, _) in marks.iter().filter(|(place, _)| place.ends_with(&org.id)) {
                cx.tx.delete(CLOSED, place)?;
            }
        }
        if let Some(reason) = &self.suspend {
            validate_clean_text(reason, 500).map_err(IamError::from)?;
            org.closed = Some(Closed {
                at_ns: cx.now_ns,
                reason: reason.clone(),
            });
        }
        org.quota.most_repos = self.most_repos.or(org.quota.most_repos);
        org.quota.most_bytes_per_repo =
            self.most_bytes_per_repo.or(org.quota.most_bytes_per_repo);
        save_org(cx.tx, &org)?;
        Ok(org)
    }
}

pub fn load_member(
    tx: &mut Transaction,
    org_id: &str,
    account: &str,
) -> Result<Option<Member>, IamError> {
    Ok(tx.get_known(MEMBERS, &format!("{org_id}/{account}"))?)
}

pub fn enroll_member(
    tx: &mut Transaction,
    org_id: &str,
    member: &Member,
) -> Result<(), IamError> {
    tx.put(MEMBERS, &format!("{org_id}/{}", member.account), member)?;
    Ok(tx.put(MEMBERSHIPS, &format!("{}/{org_id}", member.account), &member.role)?)
}

fn owners(tx: &mut Transaction, org_id: &str) -> Result<usize, IamError> {
    let members: Vec<(String, Member)> =
        tx.list(MEMBERS, &format!("{org_id}/"), None, usize::MAX)?;
    Ok(members.iter().filter(|(_, m)| m.role == Role::Owner).count())
}

fn check_owner_remains(
    tx: &mut Transaction,
    org_id: &str,
    leaving: &Member,
) -> Result<(), IamError> {
    if leaving.role == Role::Owner && owners(tx, org_id)? <= 1 {
        return Err(IamError::Conflict(
            "an organization needs at least one owner; make someone else an owner first"
                .to_string(),
        ));
    }
    Ok(())
}

pub fn load_team(
    tx: &mut Transaction,
    org_id: &str,
    slug: &str,
) -> Result<Option<Team>, IamError> {
    Ok(tx.get(TEAMS, &format!("{org_id}/{slug}"))?)
}

pub fn teams_of(
    tx: &mut Transaction,
    org_id: &str,
    account: &str,
) -> Result<Vec<String>, IamError> {
    let prefix = format!("{account}/{org_id}/");
    let joined: Vec<(String, String)> = tx.list(TEAM_MEMBERSHIPS, &prefix, None, usize::MAX)?;
    Ok(joined.into_iter().map(|(_, slug)| slug).collect())
}

fn team_role_place(org_id: &str, team: &str, repo_id: &str) -> String {
    format!("{org_id}/{team}/{repo_id}")
}

pub fn team_role(
    tx: &mut Transaction,
    org_id: &str,
    team: &str,
    repo_id: &str,
) -> Result<Option<Role>, IamError> {
    Ok(tx.get(TEAM_ROLES, &team_role_place(org_id, team, repo_id))?)
}

pub fn load_fleet(
    tx: &mut Transaction,
    org_id: &str,
    slug: &str,
) -> Result<Option<Fleet>, IamError> {
    Ok(tx.get(FLEETS, &format!("{org_id}/{slug}"))?)
}

pub fn found_org(
    tx: &mut Transaction,
    slug: &str,
    display_name: String,
    owner: &str,
    personal: bool,
    now_ns: i64,
) -> Result<Org, IamError> {
    let org = Org {
        id: format!("o_{}", random_id()?),
        slug: slug.to_string(),
        display_name,
        personal,
        created_by: owner.to_string(),
        created_at_ns: now_ns,
        agent_policy: AgentPolicy::default(),
        second_person: BTreeSet::new(),
        quota: Quota::default(),
        closed: None,
    };
    claim_org_name(tx, slug, &org.id)?;
    save_org(tx, &org)?;
    enroll_member(
        tx,
        &org.id,
        &Member {
            account: owner.to_string(),
            role: Role::Owner,
            added_by: owner.to_string(),
            added_at_ns: now_ns,
        },
    )?;
    Ok(org)
}

fn account_of(subject: &Subject) -> Result<&str, IamError> {
    match subject {
        Subject::Account { id } => Ok(id),
        _ => Err(IamError::Blocked("only an account can do this".to_string())),
    }
}

impl<S: Host> Run<S> for CreateOrg {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Org, S::Error> {
        let owner = account_of(cx.permit.subject())?;
        let name = self.display_name.clone().unwrap_or_else(|| self.slug.clone());
        check_shown_name(&name)?;
        Ok(found_org(cx.tx, &self.slug, name, owner, false, cx.now_ns)?)
    }
}

pub fn memberships_of(
    tx: &mut Transaction,
    account: &str,
) -> Result<Vec<OrgMembership>, IamError> {
    Ok(memberships_from(tx, account, None, usize::MAX)?.into_iter().map(|(_, held)| held).collect())
}

fn memberships_from(
    tx: &mut Transaction,
    account: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<(String, OrgMembership)>, IamError> {
    let prefix = format!("{account}/");
    let after = after.map(|key| format!("{prefix}{key}"));
    let joined: Vec<(String, Role)> = tx.list(MEMBERSHIPS, &prefix, after.as_deref(), limit)?;
    let mut found = Vec::with_capacity(joined.len());
    for (key, role) in joined {
        let id = key[prefix.len()..].to_string();
        let org = require_org(tx, &id)?;
        found.push((id, OrgMembership { org, role }));
    }
    Ok(found)
}

pub fn disband(tx: &mut Transaction, org_id: &str) -> Result<(), IamError> {
    let whole = format!("{org_id}/");
    let teams: Vec<(String, Team)> = tx.list(TEAMS, &whole, None, usize::MAX)?;
    for (_, team) in teams {
        for account in &team.members {
            tx.delete(TEAM_MEMBERSHIPS, &format!("{account}/{org_id}/{}", team.slug))?;
        }
        for repo_id in team.repos.keys() {
            tx.delete(TEAM_ROLES, &team_role_place(org_id, &team.slug, repo_id))?;
        }
    }
    let members: Vec<(String, Member)> = tx.list(MEMBERS, &whole, None, usize::MAX)?;
    for (key, member) in members {
        tx.delete(MEMBERS, &key)?;
        tx.delete(MEMBERSHIPS, &format!("{}/{org_id}", member.account))?;
    }
    Ok(())
}

fn invite(tx: &mut Transaction, invitation: &Invitation) -> Result<(), IamError> {
    let Invitation { account, org_id, .. } = invitation;
    tx.put(INVITATIONS, &format!("{account}/{org_id}"), invitation)?;
    Ok(tx.put(INVITED, &format!("{org_id}/{account}"), invitation)?)
}

pub fn invitations_of(
    tx: &mut Transaction,
    account: &str,
) -> Result<Vec<Invitation>, IamError> {
    let open: Vec<(String, Invitation)> =
        tx.list(INVITATIONS, &format!("{account}/"), None, usize::MAX)?;
    Ok(open.into_iter().map(|(_, invitation)| invitation).collect())
}

pub fn withdraw_invitation(
    tx: &mut Transaction,
    account: &str,
    org_id: &str,
) -> Result<(), IamError> {
    tx.delete(INVITED, &format!("{org_id}/{account}"))?;
    Ok(tx.delete(INVITATIONS, &format!("{account}/{org_id}"))?)
}

impl<S: Host> Run<S> for ListOrgs {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Page<OrgMembership>, S::Error> {
        let account = account_of(cx.permit.subject())?.to_string();
        let size = Page::<Role>::size(self.limit);
        let found = memberships_from(cx.tx, &account, self.after.as_deref(), size + 1)?;
        Ok(Page::from_keyed(found, size))
    }
}

impl<S: Host> Run<S> for GetOrg {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Org, S::Error> {
        let id = cx.target().id.clone();
        Ok(require_org(cx.tx, &id)?)
    }
}

impl<S: Host> Run<S> for UpdateOrg {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Org, S::Error> {
        let id = cx.target().id.clone();
        let mut org = require_org(cx.tx, &id)?;
        if let Some(slug) = self.rename.as_ref().filter(|slug| **slug != org.slug) {
            if org.personal {
                return Err(IamError::Conflict(
                    "a personal organization keeps its account's name".to_string(),
                ).into());
            }
            claim_org_name(cx.tx, slug, &org.id)?;
            forward_org_name(cx.tx, &org.slug, &org.id)?;
            org.slug.clone_from(slug);
        }
        if let Some(name) = &self.display_name {
            check_shown_name(name)?;
            org.display_name.clone_from(name);
        }
        if let Some(changes) = &self.agent_policy {
            let policy = changes.apply(&org.agent_policy)?;
            org.agent_policy = AgentPolicy {
                ceiling: policy
                    .ceiling
                    .without(Permissions::PLATFORM.union(Permissions::ACCOUNT)),
                ..policy
            };
        }
        if let Some(names) = &self.second_person {
            check_guard_list(names)?;
            org.second_person.clone_from(names);
        }
        save_org(cx.tx, &org)?;
        cx.emit("org.updated", json!({ "org": org.slug }))?;
        Ok(org)
    }
}

impl<S: Host> Run<S> for ListMembers {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Page<Member>, S::Error> {
        let prefix = format!("{}/", cx.target().id);
        Ok(list_page(cx.tx, MEMBERS, &prefix, self.after.as_deref(), self.limit, |_| true)?)
    }
}

impl<S: Host> Run<S> for SetMember {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<MemberChange, S::Error> {
        let org = cx.target().clone();
        let account = active_account(cx.tx, &self.account)?;
        if let Some(mut member) = load_member(cx.tx, &org.id, &account.id)? {
            if self.role != Role::Owner {
                check_owner_remains(cx.tx, &org.id, &member)?;
            }
            member.role = self.role;
            enroll_member(cx.tx, &org.id, &member)?;
            cx.emit("member.changed", json!({ "account": account.id, "role": self.role }))?;
            return Ok(MemberChange::Changed(member));
        }
        let owned_here = matches!(
            &account.kind,
            oaktree_auth::AccountKind::Service { org_id } if *org_id == org.id
        );
        if owned_here {
            let member = Member {
                account: account.id,
                role: self.role,
                added_by: cx.actor().to_string(),
                added_at_ns: cx.now_ns,
            };
            enroll_member(cx.tx, &org.id, &member)?;
            return Ok(MemberChange::Changed(member));
        }
        let invitation = Invitation {
            org_id: org.id.clone(),
            org: org.slug,
            account: account.id.clone(),
            role: self.role,
            invited_by: cx.actor().to_string(),
            invited_at_ns: cx.now_ns,
        };
        invite(cx.tx, &invitation)?;
        cx.emit("member.invited", json!({ "account": account.id, "role": self.role }))?;
        Ok(MemberChange::Invited(invitation))
    }
}

impl<S: Host> Run<S> for RemoveMember {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Member, S::Error> {
        let org_id = cx.target().id.clone();
        let member = drop_member(cx.iam().auth(), cx.tx, &org_id, &self.account)?;
        cx.emit("member.removed", json!({ "account": self.account }))?;
        Ok(member)
    }
}

pub fn drop_member(
    auth: &AuthEngine,
    tx: &mut Transaction,
    org_id: &str,
    account: &str,
) -> Result<Member, IamError> {
    let member = load_member(tx, org_id, account)?
        .ok_or_else(|| IamError::NotFound(format!("member {account}")))?;
    check_owner_remains(tx, org_id, &member)?;
    for slug in teams_of(tx, org_id, account)? {
        if let Some(before) = load_team(tx, org_id, &slug)? {
            let mut team = before.clone();
            team.members.remove(account);
            save_team(auth, tx, org_id, &team, Some(&before))?;
        }
    }
    auth.revoke_all(tx, &membership_name(org_id, account))?;
    tx.delete(MEMBERS, &format!("{org_id}/{account}"))?;
    tx.delete(MEMBERSHIPS, &format!("{account}/{org_id}"))?;
    Ok(member)
}

impl<S: Host> Run<S> for LeaveOrg {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Member, S::Error> {
        cx.permit.check_person("only you can leave for yourself")?;
        let account = account_of(cx.permit.subject())?.to_string();
        let org_id = cx.target().id.clone();
        let member = drop_member(cx.iam().auth(), cx.tx, &org_id, &account)?;
        cx.emit("member.left", json!({ "account": account }))?;
        Ok(member)
    }
}

impl<S: Host> Run<S> for ListInvitations {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Page<Invitation>, S::Error> {
        let prefix = format!("{}/", account_of(cx.permit.subject())?);
        Ok(list_page(cx.tx, INVITATIONS, &prefix, self.after.as_deref(), self.limit, |_| true)?)
    }
}

impl<S: Host> Run<S> for AnswerInvitation {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Option<Member>, S::Error> {
        let account = account_of(cx.permit.subject())?.to_string();
        let mut invitation = None;
        for open in invitations_of(cx.tx, &account)? {
            let is_from = require_org(cx.tx, &open.org_id).is_ok_and(|org| org.slug == self.from);
            if is_from || open.org_id == self.from {
                invitation = Some(open);
            }
        }
        let invitation = invitation.ok_or_else(|| {
            IamError::NotFound(format!("an invitation from '{}'", self.from))
        })?;
        withdraw_invitation(cx.tx, &account, &invitation.org_id)?;
        if !self.accept {
            return Ok(None);
        }
        let member = Member {
            account,
            role: invitation.role,
            added_by: invitation.invited_by,
            added_at_ns: cx.now_ns,
        };
        enroll_member(cx.tx, &invitation.org_id, &member)?;
        Ok(Some(member))
    }
}

impl<S: Host> Run<S> for PendingInvitations {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Page<Invitation>, S::Error> {
        let prefix = format!("{}/", cx.target().id);
        Ok(list_page(cx.tx, INVITED, &prefix, self.after.as_deref(), self.limit, |_| true)?)
    }
}

impl<S: Host> Run<S> for WithdrawInvitation {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<(), S::Error> {
        let org_id = cx.target().id.clone();
        if cx.tx.version_of(INVITED, &format!("{org_id}/{}", self.account))?.is_none() {
            return Err(IamError::NotFound(format!("an invitation for '{}'", self.account)).into());
        }
        withdraw_invitation(cx.tx, &self.account, &org_id)?;
        cx.emit("invitation.withdrawn", json!({ "account": self.account }))
    }
}

fn membership_name(org_id: &str, account: &str) -> String {
    format!("member:{org_id}/{account}")
}

fn team_place_name(org_id: &str, team: &str, account: &str) -> String {
    format!("team:{org_id}/{team}/{account}")
}

fn save_team(
    auth: &AuthEngine,
    tx: &mut Transaction,
    org_id: &str,
    team: &Team,
    before: Option<&Team>,
) -> Result<(), IamError> {
    let key = |account: &str| format!("{account}/{org_id}/{}", team.slug);
    if let Some(before) = before {
        for account in before.members.difference(&team.members) {
            tx.delete(TEAM_MEMBERSHIPS, &key(account))?;
            auth.revoke_all(tx, &team_place_name(org_id, &team.slug, account))?;
        }
        for repo_id in before.repos.keys().filter(|id| !team.repos.contains_key(*id)) {
            tx.delete(TEAM_ROLES, &team_role_place(org_id, &team.slug, repo_id))?;
        }
    }
    let is_new = |account: &&String| before.is_none_or(|before| !before.members.contains(*account));
    for account in team.members.iter().filter(is_new) {
        tx.put(TEAM_MEMBERSHIPS, &key(account), &team.slug)?;
    }
    for (repo_id, role) in &team.repos {
        tx.put(TEAM_ROLES, &team_role_place(org_id, &team.slug, repo_id), role)?;
    }
    Ok(tx.put(TEAMS, &format!("{org_id}/{}", team.slug), team)?)
}

impl<S: Host> Run<S> for SetTeam {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Team, S::Error> {
        validate_slug(&self.slug)?;
        check_note(&self.description)?;
        let org = cx.target().clone();
        for account in &self.members {
            if load_member(cx.tx, &org.id, account)?.is_none() {
                return Err(IamError::Validation(format!(
                    "'{account}' is not a member of {}",
                    org.slug
                )).into());
            }
        }
        let mut repos = BTreeMap::new();
        for (name, role) in &self.repos {
            let id = repo_id_by_name(cx.tx, &org.id, name)?
                .ok_or_else(|| IamError::NotFound(format!("repository {name}")))?;
            repos.insert(id, *role);
        }
        let before = load_team(cx.tx, &org.id, &self.slug)?;
        let team = Team {
            slug: self.slug.clone(),
            description: self.description.clone(),
            members: self.members.clone(),
            repos,
        };
        save_team(cx.iam().auth(), cx.tx, &org.id, &team, before.as_ref())?;
        cx.emit("team.changed", json!({ "team": team.slug }))?;
        Ok(team)
    }
}

impl<S: Host> Run<S> for ListTeams {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Page<Team>, S::Error> {
        let prefix = format!("{}/", cx.target().id);
        Ok(list_page(cx.tx, TEAMS, &prefix, self.after.as_deref(), self.limit, |_| true)?)
    }
}

impl<S: Host> Run<S> for DeleteTeam {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Team, S::Error> {
        let org_id = cx.target().id.clone();
        let team = load_team(cx.tx, &org_id, &self.slug)?
            .ok_or_else(|| IamError::NotFound(format!("team {}", self.slug)))?;
        let empty = Team {
            members: BTreeSet::new(),
            repos: BTreeMap::new(),
            ..team.clone()
        };
        save_team(cx.iam().auth(), cx.tx, &org_id, &empty, Some(&team))?;
        cx.tx.delete(TEAMS, &format!("{org_id}/{}", self.slug))?;
        cx.emit("team.deleted", json!({ "team": self.slug }))?;
        Ok(team)
    }
}

impl<S: Host> Run<S> for SetFleet {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Fleet, S::Error> {
        validate_slug(&self.slug)?;
        let org_id = cx.target().id.clone();
        if load_team(cx.tx, &org_id, &self.team)?.is_none() {
            return Err(IamError::NotFound(format!("team {}", self.team)).into());
        }
        let repo_ids = match &self.repos {
            None => None,
            Some(names) => Some(repo_ids_by_name(cx.tx, &org_id, names)?),
        };
        let before = load_fleet(cx.tx, &org_id, &self.slug)?;
        let fleet = Fleet {
            slug: self.slug.clone(),
            team: self.team.clone(),
            repo_ids,
            write_paths: self.write_paths.clone(),
            quarantined: self.quarantine.is_some(),
            quarantine_reason: self.quarantine.clone(),
            created_at_ns: before.map_or(cx.now_ns, |f| f.created_at_ns),
        };
        let subject = Subject::Fleet {
            org_id: org_id.clone(),
            slug: fleet.slug.clone(),
        };
        cx.iam().auth().revoke_all(cx.tx, &subject.key())?;
        cx.tx.put(FLEETS, &format!("{org_id}/{}", fleet.slug), &fleet)?;
        cx.emit(
            "fleet.changed",
            json!({ "fleet": fleet.slug, "quarantined": fleet.quarantined }),
        )?;
        Ok(fleet)
    }
}

impl<S: Host> Run<S> for ListFleets {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Page<Fleet>, S::Error> {
        let prefix = format!("{}/", cx.target().id);
        Ok(list_page(cx.tx, FLEETS, &prefix, self.after.as_deref(), self.limit, |_| true)?)
    }
}

impl<S: Host> Run<S> for CreateFleetToken {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<IssuedToken, S::Error> {
        let org_id = cx.target().id.clone();
        let fleet = load_fleet(cx.tx, &org_id, &self.slug)?
            .filter(|fleet| !fleet.quarantined)
            .ok_or_else(|| IamError::NotFound(format!("active fleet {}", self.slug)))?;
        let account = account_of(cx.permit.subject())?.to_string();
        let sponsors = load_team(cx.tx, &org_id, &fleet.team)?
            .is_some_and(|team| team.members.contains(&account));
        if !cx.permit.is_person() || !(sponsors || cx.permit.may(Permissions::ADMIN_ORG)) {
            return Err(IamError::Blocked(format!(
                "only a member of team '{}' can start this fleet",
                fleet.team
            )).into());
        }
        let subject = Subject::Fleet {
            org_id: org_id.clone(),
            slug: fleet.slug.clone(),
        };
        let auth = cx.iam().auth();
        let own = cx.permit.token();
        let wanted = Narrowing {
            org_id: Some(org_id.clone()),
            repo_id: None,
            permissions: Role::Write.permissions(),
            write_paths: fleet.write_paths,
        };
        if !own.claims.limits.permissions.contains(wanted.permissions) {
            return Err(IamError::Blocked(
                "this token may do less than the fleet; start it with a token that may do as much"
                    .to_string(),
            ).into());
        }
        let mut revocable_by =
            vec![format!("account:{account}"), membership_name(&org_id, &account)];
        if sponsors {
            revocable_by.push(team_place_name(&org_id, &fleet.team, &account));
        }
        let lead = auth.issue(
            cx.tx,
            (!own.claims.ancestors.is_empty()).then_some(own),
            NewToken {
                actor: subject.key(),
                subject,
                agent: None,
                limits: own.claims.limits.narrow(wanted)?,
                via_installation: None,
                bound_key_id: self.bound_key.as_ref().map(|key| key.key_id),
                ttl: self.ttl_seconds,
                revocable_by,
            },
            cx.now_ns,
        )?;
        let lead = auth.open_issued(&lead)?;
        Ok(auth.delegate(
            cx.tx,
            &lead,
            oaktree_auth::Delegation {
                agent: Some(self.agent.clone()),
                limits: lead.claims.limits.clone(),
                ttl: self.ttl_seconds,
                binding: oaktree_auth::Binding::AsBefore,
            },
            cx.now_ns,
        )?)
    }
}
