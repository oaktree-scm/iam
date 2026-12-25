use crate::IamError;
use crate::gate::{Cx, Operation, Page, PublicCx, PublicRun, Run, emit_as};
use crate::gate::Host;
use crate::orgs::{Member, Role, enroll_member};
use oaktree_auth::{
    AuditEntry, AuditRecord, AuditVerification, OrgName, active_account, add_key_set, read_audit,
    verify_audit_log, write_audit,
};
use serde_json::json;
pub use oaktree_api::admin::*;

const PLATFORM: &str = "platform";
const SHORTEST_REASON: usize = 10;

fn audit_page<S: Host, O: Operation>(
    cx: &mut Cx<'_, O, S>,
    owner: &str,
    after: Option<&str>,
    limit: Option<u32>,
) -> Result<Page<AuditEntry>, IamError> {
    let after = match after {
        Some(text) => text
            .parse()
            .map_err(|_| IamError::Validation(format!("'{text}' is not a position")))?,
        None => 0,
    };
    let size = Page::<AuditEntry>::size(limit);
    let found = read_audit(cx.tx, owner, after, size + 1)?;
    let keyed = found.into_iter().map(|entry| (entry.seq.to_string(), entry));
    Ok(Page::from_keyed(keyed.collect(), size))
}

macro_rules! audit_operations {
    ($list_op:ident $verify_op:ident, |$cx:ident| $owner:expr) => {
        impl<S: Host> Run<S> for $list_op {
            fn run(&self, $cx: &mut Cx<'_, Self, S>) -> Result<Page<AuditEntry>, S::Error> {
                let owner: String = $owner;
                Ok(audit_page($cx, &owner, self.after.as_deref(), self.limit)?)
            }
        }

        impl<S: Host> Run<S> for $verify_op {
            fn run(&self, $cx: &mut Cx<'_, Self, S>) -> Result<AuditVerification, S::Error> {
                let owner: String = $owner;
                Ok(verify_audit_log($cx.iam().catalog(), $cx.iam().keys(), &owner)?)
            }
        }
    };
}

audit_operations! { RepoAudit VerifyRepoAudit, |cx| cx.target().id.clone() }

audit_operations! { OrgAudit VerifyOrgAudit, |cx| cx.target().id.clone() }

audit_operations! { PlatformAudit VerifyPlatformAudit, |cx| PLATFORM.to_string() }

fn key_sets<S: Host, O: Operation>(cx: &Cx<'_, O, S>) -> Vec<KeySetView> {
    let sets = cx.iam().keys().sets();
    sets.iter()
        .map(|set| KeySetView {
            id: set.id,
            created_at_ns: set.created_at_ns,
            distrusted: set.distrusted,
            signer: set.signer.public_key(),
        })
        .collect()
}

impl<S: Host> Run<S> for ListKeySets {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Vec<KeySetView>, S::Error> {
        Ok(key_sets(cx))
    }
}

impl<S: Host> Run<S> for RotateKeys {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<u64, S::Error> {
        let root = cx.iam().root_key();
        Ok(add_key_set(cx.tx, root, self.distrust_older, cx.now_ns)?.id)
    }
}

impl<S: Host> Run<S> for RecoverOrg {
    fn run(&self, cx: &mut Cx<'_, Self, S>) -> Result<Member, S::Error> {
        if self.reason.trim().len() < SHORTEST_REASON {
            return Err(IamError::Validation("explain why, in a sentence".to_string()).into());
        }
        if !cx.permit.is_person() || self.account == cx.actor() {
            return Err(IamError::Blocked(
                "a person has to do this, and for somebody else".to_string(),
            ).into());
        }
        let org = crate::directory::find_org(cx.tx, OrgName(&self.org))?;
        let account = active_account(cx.tx, &self.account)?;
        let member = Member {
            account: account.id,
            role: Role::Owner,
            added_by: cx.actor().to_string(),
            added_at_ns: cx.now_ns,
        };
        enroll_member(cx.tx, &org.id, &member)?;
        let detail = json!({ "account": member.account, "reason": self.reason });
        let record = AuditRecord {
            timestamp_ns: cx.now_ns,
            actor: cx.actor().to_string(),
            sponsor: cx.permit.sponsor(),
            token_id: cx.permit.token().claims.token_id.clone(),
            action: "org.recover".to_string(),
            allowed: true,
            detail: detail.clone(),
        };
        write_audit(cx.tx, &org.id, &record)?;
        emit_as::<S>(cx.tx, &org.id, &record.actor, "org.recovered", detail, cx.now_ns)?;
        Ok(member)
    }
}

impl<S: Host> PublicRun<S> for ShowServer {
    fn run(&self, cx: &mut PublicCx<'_, S>) -> Result<ServerInfo, S::Error> {
        let _input = self;
        let keys = cx.iam().keys();
        let settings = cx.iam().settings();
        Ok(ServerInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            public_url: settings.public_url.clone(),
            open_sign_up: settings.open_sign_up,
            signing_keys: keys.trusted().map(|set| set.signer.public_key()).collect(),
            token_keys: keys.token_keys(),
        })
    }
}
