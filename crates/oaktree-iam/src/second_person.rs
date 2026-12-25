use crate::IamError;
use oaktree_api::operation::Commits;
use oaktree_api::orgs::Org;
use oaktree_api::registry;
use std::collections::BTreeSet;

const ALWAYS_GUARDED: [&str; 2] = ["org.update", "member.set"];

pub fn check_guard_list(names: &BTreeSet<String>) -> Result<(), IamError> {
    for name in names {
        let entry = registry::find(name)
            .ok_or_else(|| IamError::NotFound(format!("operation '{name}'")))?;
        if entry.spec.reads() || entry.spec.commits != Commits::Together {
            return Err(IamError::Validation(format!(
                "'{name}' can't wait for a second person"
            )));
        }
    }
    Ok(())
}

pub fn needs_second_person(org: &Org, operation: &str) -> bool {
    let guarded = &org.second_person;
    guarded.contains(operation) || (!guarded.is_empty() && ALWAYS_GUARDED.contains(&operation))
}
