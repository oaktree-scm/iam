use oaktree_api::ErrorKind;
use oaktree_auth::{Caller, KeyProof, ReadRepo, RepoName, RepoRef, WriteRepo};
use oaktree_crypto::{HybridKeypair, RootKey};
use oaktree_iam::accounts::{CreateServiceAccount, SignIn, open_account};
use oaktree_iam::directory::{Resource, Resources, claim_repo_name};
use oaktree_iam::egress::EgressRules;
use oaktree_iam::gate::{Entry, Host, Options, Requester, invoke, invoke_public};
use oaktree_iam::orgs::{CreateOrg, GetOrg, Role, SetMember, UpdateOrg};
use oaktree_iam::{Iam, IamError, IamSettings};
use oaktree_storage::{MvccCatalog, Transaction};
use oaktree_api::repos::Visibility;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

type Any<T> = Result<T, Box<dyn std::error::Error>>;

const BOOKS: &str = "test.books";
const NEWS: &str = "test.news";

#[derive(Serialize, Deserialize)]
struct Book {
    id: String,
    name: String,
    org_id: String,
    closed: bool,
    readers: BTreeMap<String, Role>,
}

struct Books;

impl Resources for Books {
    fn with(
        &self,
        tx: &mut Transaction,
        id: &str,
        look: &mut dyn FnMut(&mut Transaction, &Resource<'_>) -> Result<(), IamError>,
    ) -> Result<bool, IamError> {
        let Some(book) = tx.get::<Book>(BOOKS, id)? else {
            return Ok(false);
        };
        let resource = Resource {
            id: &book.id,
            name: &book.name,
            org_id: &book.org_id,
            visibility: Visibility::Private,
            archived: book.closed,
            collaborators: &book.readers,
            path_rules: &[],
        };
        look(tx, &resource).map(|()| true)
    }
}

struct Library {
    iam: Iam,
    clock: AtomicI64,
    _dir: tempfile::TempDir,
}

impl Host for Library {
    type Error = IamError;

    fn iam(&self) -> &Iam {
        &self.iam
    }

    fn kind(error: &IamError) -> ErrorKind {
        error.kind()
    }

    fn announce(tx: &mut Transaction, owner: &str) -> Result<(), IamError> {
        Ok(tx.put(NEWS, owner, &())?)
    }

    fn share(
        tx: &mut Transaction,
        repo: &RepoRef,
        account: &str,
        role: Role,
    ) -> Result<(), IamError> {
        let mut book: Book = tx
            .get(BOOKS, &repo.id)?
            .ok_or_else(|| IamError::NotFound("that book".to_string()))?;
        book.readers.insert(account.to_string(), role);
        Ok(tx.put(BOOKS, &repo.id, &book)?)
    }
}

impl Library {
    fn new() -> Any<Self> {
        let dir = tempfile::tempdir()?;
        let clock = 1_800_000_000_000_000_000;
        let settings = IamSettings {
            open_sign_up: false,
            sign_ups_per_address_per_day: 1,
            public_url: "https://library.example.com".to_string(),
            rates: Default::default(),
            egress: EgressRules::default(),
        };
        let catalog = Arc::new(MvccCatalog::open(dir.path().join("catalog.redb"))?);
        let root = Arc::new(RootKey::generate()?);
        Ok(Self {
            iam: Iam::new(catalog, root, settings, Arc::new(Books), clock)?,
            clock: AtomicI64::new(clock),
            _dir: dir,
        })
    }

    fn now(&self) -> i64 {
        self.clock.fetch_add(1_000_000_000, Ordering::Relaxed)
    }

    fn sign_in(&self, name: &str, key: &HybridKeypair) -> Any<Caller> {
        let now = self.now();
        let input: SignIn =
            serde_json::from_value(json!({ "proof": KeyProof::sign_in(name, key, now)? }))?;
        let (issued, _) = invoke_public(self, "desk", &input, false, now)?;
        Ok(Caller {
            token: self.iam.auth().verify_token(&issued.token, now)?,
            peer: "desk".to_string(),
        })
    }

    fn person(&self, name: &str) -> Any<Caller> {
        let (key, now) = (HybridKeypair::generate()?, self.now());
        self.iam.catalog().transact(|tx| {
            open_account(tx, name, name.to_string(), key.public_key(), false, now)
        })?;
        self.sign_in(name, &key)
    }

    fn ask(&self, who: &Caller, entry: Entry<Self>, input: Value) -> Result<Value, IamError> {
        self.ask_with(who, entry, input, &Options::default())
    }

    fn ask_with(
        &self,
        who: &Caller,
        entry: Entry<Self>,
        input: Value,
        options: &Options,
    ) -> Result<Value, IamError> {
        let input = serde_json::from_value(input)?;
        let who = Requester::SignedIn(who);
        Ok(entry.invoke(self, who, input, options, self.now())?.value)
    }

    fn may(&self, who: &Caller, write: bool) -> Any<bool> {
        let (auth, now) = (self.iam.auth(), self.now());
        let name = RepoName {
            org: "acme",
            repo: "atlas",
        };
        let allowed = self.iam.catalog().look(|tx| {
            Ok::<_, IamError>(if write {
                auth.authorize::<WriteRepo, RepoRef>(tx, who, name, now).is_ok()
            } else {
                auth.authorize::<ReadRepo, RepoRef>(tx, who, name, now).is_ok()
            })
        })?;
        Ok(allowed)
    }
}

fn org() -> Entry<Library> {
    Entry::signed_in::<GetOrg>()
}

#[test]
fn a_host_that_is_no_platform_gets_the_same_rules() -> Any<()> {
    let library = Library::new()?;
    let (ana, ben) = (library.person("ana")?, library.person("ben")?);
    let create = CreateOrg {
        slug: "acme".to_string(),
        display_name: None,
    };
    let (acme, _) = invoke(&library, &ana, &create, &Options::default(), library.now())?;
    library.iam.catalog().transact(|tx| -> Result<_, IamError> {
        let book = Book {
            id: "b_atlas".to_string(),
            name: "atlas".to_string(),
            org_id: acme.id.clone(),
            closed: false,
            readers: BTreeMap::new(),
        };
        claim_repo_name(tx, &acme.id, &book.name, &book.id)?;
        Ok(tx.put(BOOKS, &book.id, &book)?)
    })?;

    library.ask(&ana, org(), json!({ "org": "acme" }))?;
    let news = || library.iam.catalog().look(|tx| tx.get::<()>(NEWS, &acme.id));
    assert!(news()?.is_none());
    let renamed = json!({ "org": "acme", "display_name": "Acme Books" });
    library.ask(&ana, Entry::signed_in::<UpdateOrg>(), renamed)?;
    assert!(news()?.is_some());
    let hidden = library.ask(&ben, org(), json!({ "org": "acme" }));
    assert_eq!(hidden.err().map(|e| e.kind()), Some(ErrorKind::NotFound));
    assert!(library.may(&ana, false)? && library.may(&ana, true)?);
    assert!(!library.may(&ben, false)? && !library.may(&ben, true)?);

    let key = HybridKeypair::generate()?;
    let service = json!({
        "org": "acme",
        "name": "shelver",
        "public_key": key.public_key(),
        "role": "read",
        "limits": { "repo": "atlas" },
    });
    let made = library.ask(&ana, Entry::signed_in::<CreateServiceAccount>(), service)?;
    let shelver = library.sign_in(made["id"].as_str().ok_or("no id")?, &key)?;
    assert!(library.may(&shelver, false)? && !library.may(&shelver, true)?);

    library.iam.catalog().transact(|tx| -> Result<_, IamError> {
        let mut book: Book =
            tx.get(BOOKS, "b_atlas")?.ok_or_else(|| IamError::NotFound("atlas".to_string()))?;
        book.closed = true;
        Ok(tx.put(BOOKS, "b_atlas", &book)?)
    })?;
    assert!(library.may(&ana, false)? && !library.may(&ana, true)?);
    Ok(())
}

#[test]
fn the_gate_asks_for_a_second_person_and_remembers_requests_for_any_host() -> Any<()> {
    let library = Library::new()?;
    let (ana, _ben) = (library.person("ana")?, library.person("ben")?);
    let once = Options {
        idempotency_key: Some("first".to_string()),
        ..Options::default()
    };
    let create = || Entry::signed_in::<CreateOrg>();
    let acme = library.ask_with(&ana, create(), json!({ "slug": "acme" }), &once)?;
    let again = library.ask_with(&ana, create(), json!({ "slug": "acme" }), &once)?;
    assert_eq!(acme, again);
    let other = library.ask_with(&ana, create(), json!({ "slug": "other" }), &once);
    assert_eq!(other.err().map(|e| e.kind()), Some(ErrorKind::Conflict));

    let guard = |list: Value| json!({ "org": "acme", "second_person": list });
    let update = || Entry::signed_in::<UpdateOrg>();
    let wrong = library.ask(&ana, update(), guard(json!(["org.get"])));
    assert_eq!(wrong.err().map(|e| e.kind()), Some(ErrorKind::Invalid));
    library.ask(&ana, update(), guard(json!(["repo.delete"])))?;
    for (entry, input) in [
        (update(), guard(json!([]))),
        (
            Entry::signed_in::<SetMember>(),
            json!({ "org": "acme", "account": "ben", "role": "owner" }),
        ),
    ] {
        let refused = library.ask(&ana, entry, input);
        assert_eq!(refused.err().map(|e| e.kind()), Some(ErrorKind::Forbidden));
    }
    Ok(())
}

#[test]
fn directory_lifecycle_watch_and_vault_decisions_work_without_a_platform() -> Any<()> {
    use oaktree_api::closing::AdministerOrg;
    use oaktree_api::repos::{PathRule, Repo, RepoPolicy};
    use oaktree_api::secrets::SecretInfo;
    use oaktree_core::RepoPath;
    use oaktree_iam::accounts::close_account;
    use oaktree_iam::directory::{
        Findable, check_collaborator, check_copy_out, redact_repo, shown_repo, still_may,
    };
    use oaktree_iam::following::Followed;
    use oaktree_iam::orgs::{close_org, is_org_open, require_org};
    use oaktree_iam::vault::{SecretUse, check_secret_call, check_secret_use};
    use oaktree_auth::{Identity, OrgName};
    use std::collections::BTreeSet;

    let library = Library::new()?;
    let now = library.now();
    let op_key = HybridKeypair::generate()?;
    library.iam.catalog().transact(|tx| {
        open_account(tx, "olga", "olga".to_string(), op_key.public_key(), true, now)
    })?;
    let olga = library.sign_in("olga", &op_key)?;
    let (ana, ben) = (library.person("ana")?, library.person("ben")?);
    let create = CreateOrg {
        slug: "acme".to_string(),
        display_name: None,
    };
    let (acme, _) = invoke(&library, &ana, &create, &Options::default(), library.now())?;
    library.iam.catalog().transact(|tx| -> Result<_, IamError> {
        assert!(check_collaborator(tx, "ben", Role::Owner).is_err());
        check_collaborator(tx, "ben", Role::Write)?;
        let book = Book {
            id: "b_atlas".to_string(),
            name: "atlas".to_string(),
            org_id: acme.id.clone(),
            closed: false,
            readers: BTreeMap::from([("ben".to_string(), Role::Read)]),
        };
        claim_repo_name(tx, &acme.id, &book.name, &book.id)?;
        tx.put(BOOKS, &book.id, &book)?;
        Ok(())
    })?;

    let mut sample = Repo {
        id: "b_atlas".to_string(),
        org_id: acme.id.clone(),
        name: "atlas".to_string(),
        description: String::new(),
        visibility: Visibility::Public,
        default_branch: "main".to_string(),
        created_by: "ana".to_string(),
        created_at_ns: now,
        archived: false,
        deleted_at_ns: None,
        fork: None,
        collaborators: BTreeMap::from([("ben".to_string(), Role::Read)]),
        path_rules: vec![PathRule {
            path: RepoPath::new("secret")?,
            readers: Some(vec!["ana".to_string()]),
            writers: None,
        }],
        policy: RepoPolicy::default(),
    };

    library.iam.catalog().look(|tx| -> Result<_, IamError> {
        let mut findable = Findable::default();
        assert!(findable.is_findable(tx, &Resource::from(&sample))?);
        assert!(is_org_open(tx, &acme.id)?);
        let mut for_ben = sample.clone();
        assert!(shown_repo(tx, &ben.token, &mut for_ben, oaktree_auth::Permissions::READ_REPO)?);
        assert!(for_ben.path_rules.is_empty());
        let mut for_search = sample.clone();
        redact_repo(tx, &ben.token, &mut for_search)?;
        assert!(for_search.path_rules.is_empty());
        let who = Identity::from(&ana.token.claims);
        assert_eq!(
            still_may(tx, &who, &Resource::from(&sample), oaktree_auth::Permissions::APPROVE)?,
            None
        );
        let permit = library.iam.auth().authorize::<ReadRepo, RepoRef>(
            tx,
            &ben,
            RepoName { org: "acme", repo: "atlas" },
            library.now(),
        )?;
        assert!(check_copy_out(&permit, Visibility::Private, true, "o_other").is_err());
        let secret = SecretInfo {
            name: "DEPLOY".to_string(),
            environment: Some("prod".to_string()),
            branches: vec!["heads/main".to_string()],
            repo_ids: Some(BTreeSet::from(["b_atlas".to_string()])),
            hosts: BTreeSet::from(["api.example.com".to_string()]),
            set_by: "ana".to_string(),
            set_at_ns: now,
        };
        let wanted = SecretUse {
            repo_id: "b_atlas",
            org_id: &acme.id,
            trusted: true,
            on_branch: Some("heads/main"),
            environment: Some("prod"),
        };
        check_secret_use(&secret, &wanted)?;
        assert!(check_secret_use(&secret, &SecretUse { trusted: false, ..wanted }).is_err());
        check_secret_call(&permit, &secret, "api.example.com")?;
        assert!(check_secret_call(&permit, &secret, "evil.example.com").is_err());
        Ok(())
    })?;

    let suspend = json!({ "org": "acme", "suspend": "paused for review" });
    library.ask(&olga, Entry::signed_in::<AdministerOrg>(), suspend)?;
    library.iam.catalog().look(|tx| -> Result<_, IamError> {
        let mut findable = Findable::default();
        assert!(!findable.is_findable(tx, &Resource::from(&sample))?);
        Ok(())
    })?;
    sample.visibility = Visibility::Private;
    let resume = json!({ "org": "acme", "resume": true });
    library.ask(&olga, Entry::signed_in::<AdministerOrg>(), resume)?;
    let news = library.iam.news(&ana, Followed::Org(OrgName("acme")), Some(0), 50, library.now())?;
    assert_eq!(news.owner, acme.id);

    library.iam.catalog().transact(|tx| -> Result<_, IamError> {
        let org = require_org(tx, &acme.id)?;
        close_org(tx, org, Some("acme"), library.now(), |_, _| Ok(Vec::new()))?;
        close_account(
            library.iam.auth(),
            tx,
            &ben.token.claims.subject,
            "ben",
            library.now(),
            |_, _| Ok(Vec::new()),
        )?;
        Ok(())
    })?;
    Ok(())
}
