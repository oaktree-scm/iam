use crate::{Iam, IamError};
use crate::directory::{check_shown_name, find_org, repo_id_by_name, validate_slug};
use crate::gate::{Cx, Page, PublicCx, PublicRun, Run, list_page};
use crate::gate::Host;
use crate::orgs::{
    Member, Role, check_confirm_name, close_org, drop_member, found_org, invitations_of,
    load_member, memberships_of, withdraw_invitation,
};
use oaktree_auth::{
    AdminRepo, AuthEngine, Binding, Delegation, IssuedToken, Narrow, Narrowing, OrgName,
    Permissions, ProofKeyRequest, RepoName, RepoRef, Subject, Ttl, account_key_name,
    active_account, add_account_key, approve_device_login, check_sign_in, find_device_login,
    finish_device_login, list_accounts, load_account, random_id, save_account, start_device_login,
};
use oaktree_crypto::{HybridPublicKey, SealedEnvelope};
use oaktree_storage::Transaction;
use serde::{Deserialize, Serialize};
use serde_json::json;
pub use oaktree_api::accounts::*;

const CODES: &str = "sys.enrollment_codes";
const OPERATOR: &str = "sys.operator";

pub fn own_account(tx: &mut Transaction, subject: &Subject) -> Result<Account, IamError> {
    match subject {
        Subject::Account { id } => Ok(active_account(tx, id)?),
        _ => Err(IamError::Blocked("this token doesn't belong to an account".to_string())),
    }
}

fn unmanaged_account(tx: &mut Transaction, subject: &Subject) -> Result<Account, IamError> {
    let account = own_account(tx, subject)?;
    match account.managed_by {
        Some(_) => Err(IamError::Blocked(
            "your organization manages this account; sign in through it on each machine".to_string(),
        )),
        None => Ok(account),
    }
}

pub fn open_account(
    tx: &mut Transaction,
    id: &str,
    display_name: String,
    public_key: HybridPublicKey,
    platform_admin: bool,
    now_ns: i64,
) -> Result<Account, IamError> {
    validate_slug(id)?;
    check_shown_name(&display_name)?;
    if id.starts_with("svc.") {
        return Err(IamError::Validation(
            "names starting with 'svc.' are kept for service accounts".to_string(),
        ));
    }
    if load_account(tx, id)?.is_some() {
        return Err(IamError::Conflict(format!("the name '{id}' is taken")));
    }
    found_org(tx, id, display_name.clone(), id, true, now_ns)?;
    let account = Account {
        id: id.to_string(),
        display_name,
        kind: AccountKind::Person,
        keys: vec![first_key(public_key, "first key", now_ns)],
        platform_admin,
        disabled: false,
        created_at_ns: now_ns,
        managed_by: None,
    };
    save_account(tx, &account)?;
    Ok(account)
}

pub fn close_account(
    auth: &AuthEngine,
    tx: &mut Transaction,
    subject: &Subject,
    confirm: &str,
    now_ns: i64,
    mut live_repos: impl FnMut(&mut Transaction, &str) -> Result<Vec<String>, IamError>,
) -> Result<AccountView, IamError> {
    let mut account = own_account(tx, subject)?;
    check_confirm_name(confirm, &account.id)?;
    if account.platform_admin {
        let all = list_accounts(tx, None, usize::MAX)?;
        if !all
            .iter()
            .any(|one| one.platform_admin && !one.disabled && one.id != account.id)
        {
            return Err(IamError::Conflict(
                "you are the only administrator of this server; appoint another first".to_string(),
            ));
        }
    }
    for held in memberships_of(tx, &account.id)? {
        if held.org.personal && held.org.slug == account.id {
            close_org(tx, held.org, None, now_ns, &mut live_repos)?;
        } else {
            drop_member(auth, tx, &held.org.id, &account.id)?;
        }
    }
    for invitation in invitations_of(tx, &account.id)? {
        withdraw_invitation(tx, &account.id, &invitation.org_id)?;
    }
    account.display_name.clone_from(&account.id);
    account.platform_admin = false;
    account.disabled = true;
    for key in &mut account.keys {
        key.label = "removed".to_string();
        key.removed_at_ns.get_or_insert(now_ns);
    }
    save_account(tx, &account)?;
    auth.revoke_all(tx, &format!("account:{}", account.id))?;
    Ok(account.into())
}

fn first_key(public_key: HybridPublicKey, label: &str, now_ns: i64) -> AccountKey {
    AccountKey {
        public_key,
        label: label.to_string(),
        limits: Narrowing::unrestricted(Permissions::all()),
        added_at_ns: now_ns,
        expires_at_ns: None,
        removed_at_ns: None,
    }
}

pub fn resolve_limits(
    limits: &Limits,
    tx: &mut Transaction,
    held: Permissions,
) -> Result<Narrowing, IamError> {
    let org_id = match &limits.org {
        Some(slug) => Some(find_org(tx, OrgName(slug))?.id),
        None => None,
    };
    let repo_id = match (&org_id, &limits.repo) {
        (_, None) => None,
        (Some(org_id), Some(name)) => Some(
            repo_id_by_name(tx, org_id, name)?
                .ok_or_else(|| IamError::NotFound(format!("repository {name}")))?,
        ),
        (None, Some(_)) => {
            return Err(IamError::Validation(
                "name the organization as well as the repository".to_string(),
            ));
        }
    };
    Ok(Narrowing {
        org_id,
        repo_id,
        permissions: limits.permissions.unwrap_or(held),
        write_paths: limits.write_paths.clone(),
    })
}

impl<S: Host> Run<S> for ShowAccount {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<WhoAmI, S::Error> {
        let claims = &cx.permit.token().claims;
        let account = own_account(cx.tx, &claims.subject).ok();
        let runs_it = account.as_ref().is_some_and(|account| account.platform_admin);
        let hidden = if runs_it { Permissions::NONE } else { Permissions::PLATFORM };
        Ok(WhoAmI {
            actor: claims.actor.clone(),
            sponsor: claims.subject.key(),
            is_person: cx.permit.is_person(),
            permissions: claims.limits.permissions.without(hidden),
            write_paths: claims.limits.write_paths.clone(),
            expires_at_ns: claims.expires_at_ns,
            account: account.map(Into::into),
        })
    }
}

impl<S: Host> Run<S> for GetAccount {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Profile, S::Error> {
        let account = load_account(cx.tx, &self.account)?
            .ok_or_else(|| IamError::NotFound(format!("account {}", self.account)))?;
        Ok(Profile {
            id: account.id,
            display_name: account.display_name,
            kind: account.kind,
            signing_keys: account.keys.into_iter().map(|key| key.public_key).collect(),
        })
    }
}

impl<S: Host> Run<S> for ListAccounts {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Page<AccountView>, S::Error> {
        let all = |_: &Account| true;
        let page: Page<Account> =
            list_page(cx.tx, "sys.accounts", "", self.after.as_deref(), self.limit, all)?;
        Ok(page.map(Into::into))
    }
}

impl<S: Host> Run<S> for UpdateAccount {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<AccountView, S::Error> {
        check_shown_name(&self.display_name)?;
        let mut account = own_account(cx.tx, cx.permit.subject())?;
        account.display_name.clone_from(&self.display_name);
        save_account(cx.tx, &account)?;
        Ok(account.into())
    }
}

impl<S: Host> Run<S> for AdministerAccount {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<AccountView, S::Error> {
        let mut account = load_account(cx.tx, &self.account)?
            .ok_or_else(|| IamError::NotFound(format!("account {}", self.account)))?;
        if account.id == cx.actor() {
            return Err(IamError::Conflict(
                "ask another administrator to change your own account".to_string(),
            ).into());
        }
        account.disabled = self.disabled.unwrap_or(account.disabled);
        account.platform_admin = self.platform_admin.unwrap_or(account.platform_admin);
        save_account(cx.tx, &account)?;
        cx.iam()
            .auth()
            .revoke_all(cx.tx, &format!("account:{}", account.id))?;
        Ok(account.into())
    }
}

impl<S: Host> Run<S> for AddKey {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<KeyView, S::Error> {
        check_shown_name(&self.label)?;
        let mut account = unmanaged_account(cx.tx, cx.permit.subject())?;
        let held = &cx.permit.token().claims.limits;
        let wanted = resolve_limits(&self.limits, cx.tx, held.permissions)?;
        let claims = &cx.permit.token().claims;
        let used = account.keys.iter().find(|key| Some(key.public_key.key_id) == claims.bound_key_id);
        let longest = used.map_or(Some(claims.expires_at_ns), |key| key.expires_at_ns);
        let asked = self.ttl_seconds.map(|ttl| ttl.after(cx.now_ns));
        let key = AccountKey {
            public_key: self.public_key.clone(),
            label: self.label.clone(),
            limits: held.narrow(wanted)?,
            added_at_ns: cx.now_ns,
            expires_at_ns: asked.into_iter().chain(longest).min(),
            removed_at_ns: None,
        };
        let view = KeyView::from(&key);
        add_account_key(&mut account, key)?;
        save_account(cx.tx, &account)?;
        Ok(view)
    }
}

impl<S: Host> Run<S> for RemoveKey {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<KeyView, S::Error> {
        let mut account = own_account(cx.tx, cx.permit.subject())?;
        let usable = account.keys.iter().filter(|k| k.is_usable(cx.now_ns)).count();
        let key = account
            .keys
            .iter_mut()
            .find(|k| k.public_key.key_id_hex() == self.key_id && k.removed_at_ns.is_none())
            .ok_or_else(|| IamError::NotFound(format!("key {}", self.key_id)))?;
        if usable <= 1 && key.is_usable(cx.now_ns) {
            return Err(IamError::Conflict(
                "this is your only key; add another before removing it".to_string(),
            ).into());
        }
        key.removed_at_ns = Some(cx.now_ns);
        let view = KeyView::from(&*key);
        let name = account_key_name(&account.id, &key.public_key.key_id);
        save_account(cx.tx, &account)?;
        cx.iam().auth().revoke_all(cx.tx, &name)?;
        Ok(view)
    }
}

impl<S: Host> Run<S> for ApproveDevice {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<ApprovedDevice, S::Error> {
        cx.permit.check_person("a person has to approve this")?;
        let mut account = unmanaged_account(cx.tx, cx.permit.subject())?;
        let (_, login) = find_device_login(cx.tx, &self.user_code, cx.now_ns)?;
        let held = &cx.permit.token().claims.limits;
        let wanted = resolve_limits(&self.limits, cx.tx, held.permissions)?;
        let limits = held.narrow(wanted)?;
        approve_device_login(cx.tx, &self.user_code, &mut account, &limits, None, cx.now_ns)?;
        Ok(ApprovedDevice {
            label: login.label,
            key_id: login.public_key.key_id_hex(),
            permissions: limits.permissions.intersect(login.wanted),
        })
    }
}

impl<S: Host> Run<S> for CreateToken {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<IssuedToken, S::Error> {
        let token = cx.permit.token();
        let limits = resolve_limits(&self.limits, cx.tx, token.claims.limits.permissions)?;
        Ok(cx.iam().auth().delegate(
            cx.tx,
            token,
            Delegation {
                agent: self.agent.clone(),
                limits,
                ttl: self.ttl_seconds,
                binding: match (&self.bound_key, self.loose) {
                    (Some(_), true) => {
                        return Err(IamError::Validation(
                            "a token can't be bound to a key and loose".to_string(),
                        ).into());
                    }
                    (Some(key), false) => Binding::To(key.key_id),
                    (None, true) => Binding::Loose,
                    (None, false) => Binding::AsBefore,
                },
            },
            cx.now_ns,
        )?)
    }
}

impl<S: Host> Run<S> for AskForProofKey {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<SealedEnvelope, S::Error> {
        Ok(cx.iam().auth().proof_key(
            cx.permit.token(),
            &ProofKeyRequest {
                public_key: self.public_key.clone(),
                seal_to: self.seal_to.clone(),
                signature: self.signature.clone(),
            },
        )?)
    }
}

impl<S: Host> Run<S> for ListTokens {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Page<oaktree_auth::TokenRecord>, S::Error> {
        let prefix = format!("{}/", cx.permit.sponsor());
        let now = cx.now_ns;
        Ok(list_page(
            cx.tx,
            oaktree_auth::TOKEN_RECORDS,
            &prefix,
            self.after.as_deref(),
            self.limit,
            |record: &oaktree_auth::TokenRecord| record.expires_at_ns >= now,
        )?)
    }
}

impl<S: Host> Run<S> for RevokeToken {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<oaktree_auth::TokenRecord, S::Error> {
        let place = format!("{}/{}", cx.permit.sponsor(), self.token_id);
        let record: oaktree_auth::TokenRecord = cx
            .tx
            .get(oaktree_auth::TOKEN_RECORDS, &place)?
            .ok_or_else(|| IamError::NotFound(format!("token {}", self.token_id)))?;
        let mine = &cx.permit.token().claims;
        let agent_may = mine.token_id == self.token_id
            || record.ancestors.contains(&mine.token_id);
        if (mine.agent.is_some() || mine.via_installation.is_some()) && !agent_may {
            return Err(IamError::Blocked(
                "an agent or an app can only revoke its own tokens and those it created".to_string(),
            ).into());
        }
        cx.iam()
            .auth()
            .revoke_token(cx.tx, &self.token_id, cx.now_ns)?;
        Ok(record)
    }
}

impl<S: Host> Run<S> for SignOutEverywhere {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<u64, S::Error> {
        let sponsor = cx.permit.sponsor();
        Ok(cx.iam().auth().revoke_all(cx.tx, &sponsor)?)
    }
}

impl<S: Host> Run<S> for CreateServiceAccount {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<AccountView, S::Error> {
        validate_slug(&self.name)?;
        if self.role >= Role::Maintainer {
            return Err(IamError::Validation(
                "a service account can have at most the 'write' role".to_string(),
            ).into());
        }
        let org = cx.target().clone();
        let id = format!("svc.{}.{}", org.slug, self.name);
        if load_account(cx.tx, &id)?.is_some() {
            return Err(IamError::Conflict(format!("'{id}' already exists")).into());
        }
        let mut key = first_key(self.public_key.clone(), "service key", cx.now_ns);
        if self.limits.org.as_ref().is_some_and(|other| *other != org.slug) {
            return Err(IamError::Validation(format!("it can only work in '{}'", org.slug)).into());
        }
        let own = Limits {
            org: Some(org.slug.clone()),
            ..self.limits.clone()
        };
        let role = match &self.limits.repo {
            Some(name) => {
                let place = RepoName {
                    org: &org.slug,
                    repo: name,
                };
                let permit = cx.permit_for::<AdminRepo, RepoRef>(place)?;
                S::share(cx.tx, permit.target(), &id, self.role)?;
                Role::Member
            }
            None => self.role,
        };
        key.limits = resolve_limits(&own, cx.tx, self.role.permissions())?;
        if !self.role.permissions().contains(key.limits.permissions) {
            return Err(IamError::Validation("the role does not allow that much".to_string()).into());
        }
        let display_name = self.display_name.clone().unwrap_or_else(|| id.clone());
        check_shown_name(&display_name)?;
        let account = Account {
            display_name,
            id: id.clone(),
            kind: AccountKind::Service {
                org_id: org.id.clone(),
            },
            keys: vec![key],
            platform_admin: false,
            disabled: false,
            created_at_ns: cx.now_ns,
            managed_by: None,
        };
        save_account(cx.tx, &account)?;
        crate::orgs::enroll_member(
            cx.tx,
            &org.id,
            &Member {
                account: id,
                role,
                added_by: cx.actor().to_string(),
                added_at_ns: cx.now_ns,
            },
        )?;
        Ok(account.into())
    }
}

impl<S: Host> Run<S> for RemoveServiceAccount {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<AccountView, S::Error> {
        let org_id = cx.target().id.clone();
        let unknown = || IamError::NotFound(format!("service account '{}'", self.account));
        let mut account = load_account(cx.tx, &self.account)?.ok_or_else(unknown)?;
        if !matches!(&account.kind, AccountKind::Service { org_id: owner } if *owner == org_id) {
            return Err(unknown().into());
        }
        account.disabled = true;
        save_account(cx.tx, &account)?;
        cx.iam().auth().revoke_all(cx.tx, &format!("account:{}", account.id))?;
        if load_member(cx.tx, &org_id, &account.id)?.is_some() {
            drop_member(cx.iam().auth(), cx.tx, &org_id, &account.id)?;
        }
        cx.emit("service_account.removed", json!({ "account": account.id }))?;
        Ok(account.into())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnrollmentCode {
    recovers: Option<String>,
    #[serde(default)]
    platform_admin: bool,
    expires_at_ns: i64,
}

impl<S: Host> Run<S> for InviteAccount {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<IssuedCode, S::Error> {
        if let Some(account) = &self.recovers {
            active_account(cx.tx, account)?;
        }
        Ok(issue_code(cx.tx, self.recovers.clone(), false, self.ttl_seconds, cx.now_ns)?)
    }
}

fn issue_code(
    tx: &mut Transaction,
    recovers: Option<String>,
    platform_admin: bool,
    ttl: Ttl,
    now_ns: i64,
) -> Result<IssuedCode, IamError> {
    let issued = IssuedCode {
        code: random_id()?,
        expires_at_ns: ttl.after(now_ns),
    };
    let record = EnrollmentCode {
        recovers,
        platform_admin,
        expires_at_ns: issued.expires_at_ns,
    };
    tx.put(CODES, &code_key(&issued.code), &record)?;
    Ok(issued)
}

impl Iam {
    pub fn first_operator_code(&self, now_ns: i64) -> Result<Option<IssuedCode>, IamError> {
        let (issued, _) = self.catalog().transact(|tx| -> Result<_, IamError> {
            if tx.get::<String>(OPERATOR, "first")?.is_some() {
                return Ok(None);
            }
            issue_code(tx, None, true, Ttl::days(7), now_ns).map(Some)
        })?;
        Ok(issued)
    }
}

fn code_key(code: &str) -> String {
    oaktree_crypto::hash_domain(oaktree_crypto::HashDomain::Token, code.trim().as_bytes()).to_hex()
}

fn take_code(
    tx: &mut Transaction,
    code: &str,
    now_ns: i64,
) -> Result<EnrollmentCode, IamError> {
    let key = code_key(code);
    let held = tx
        .get::<EnrollmentCode>(CODES, &key)?
        .filter(|held| now_ns <= held.expires_at_ns)
        .ok_or_else(|| IamError::Blocked("that code is wrong or has expired".to_string()))?;
    tx.delete(CODES, &key)?;
    Ok(held)
}

impl<S: Host> PublicRun<S> for Register {
    fn run(&self, cx: &mut PublicCx<'_, S>) -> Result<AccountView, S::Error> {
        let input = self;
        let admin = match &input.code {
            Some(code) => {
                let held = take_code(cx.tx, code, cx.now_ns)?;
                if held.recovers.is_some() {
                    return Err(IamError::Validation(
                        "that is a recovery code; use it to recover the account".to_string(),
                    ).into());
                }
                held.platform_admin
            }
            None if cx.iam().settings().open_sign_up => {
                cx.iam().count_sign_up(cx.tx, cx.peer, cx.now_ns)?;
                false
            }
            None => {
                return Err(IamError::Blocked(
                    "you need an invitation code to open an account here; ask whoever runs this server, \
                     and give it as 'code'"
                        .to_string(),
                ).into());
            }
        };
        if admin && cx.tx.get::<String>(OPERATOR, "first")?.is_some() {
            return Err(IamError::Blocked("this installation has an operator".to_string()).into());
        }
        if admin {
            cx.tx.put(OPERATOR, "first", &input.account)?;
        }
        let name = input.display_name.clone().unwrap_or_else(|| input.account.clone());
        let key = input.public_key.clone();
        Ok(open_account(cx.tx, &input.account, name, key, admin, cx.now_ns)?.into())
    }
}

impl<S: Host> PublicRun<S> for Recover {
    fn run(&self, cx: &mut PublicCx<'_, S>) -> Result<AccountView, S::Error> {
        let input = self;
        let id = take_code(cx.tx, &input.code, cx.now_ns)?.recovers.ok_or_else(|| {
            IamError::Validation("that code opens an account; it can't recover one".to_string())
        })?;
        let mut account = active_account(cx.tx, &id)?;
        for key in &mut account.keys {
            key.removed_at_ns.get_or_insert(cx.now_ns);
        }
        add_account_key(&mut account, first_key(input.public_key.clone(), "recovered", cx.now_ns))?;
        save_account(cx.tx, &account)?;
        cx.iam().auth().revoke_all(cx.tx, &format!("account:{id}"))?;
        Ok(account.into())
    }
}

impl<S: Host> PublicRun<S> for SignIn {
    fn run(&self, cx: &mut PublicCx<'_, S>) -> Result<IssuedToken, S::Error> {
        let input = self;
        let (account, key) = check_sign_in(cx.tx, &input.proof, cx.now_ns)?;
        let wanted = resolve_limits(&input.limits, cx.tx, key.limits.permissions)?;
        Ok(cx.iam().auth().issue_for_account(
            cx.tx,
            &account,
            &key,
            Some(wanted),
            input.ttl_seconds.min(Ttl::hours(12)),
            cx.now_ns,
        )?)
    }
}

impl<S: Host> PublicRun<S> for StartDevice {
    fn run(&self, cx: &mut PublicCx<'_, S>) -> Result<DeviceLoginStarted, S::Error> {
        let input = self;
        check_shown_name(&input.label)?;
        let key = input.public_key.clone();
        Ok(start_device_login(
            cx.tx,
            key,
            input.label.clone(),
            input.permissions,
            cx.now_ns,
        )?)
    }
}

impl<S: Host> PublicRun<S> for FinishDevice {
    fn run(&self, cx: &mut PublicCx<'_, S>) -> Result<Option<String>, S::Error> {
        let input = self;
        Ok(finish_device_login(cx.tx, &input.device_code, cx.now_ns)?)
    }
}
