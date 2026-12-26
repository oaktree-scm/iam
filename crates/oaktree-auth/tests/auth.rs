use oaktree_auth::*;
use oaktree_core::{Changeset, ContributorRole, RepoPath};
use oaktree_crypto::{HybridKemKeypair, HybridKeypair, JwkSet, JwtSigner, KeyRing, KeySet};
use oaktree_storage::{MvccCatalog, StorageError, Transaction};
use std::collections::BTreeMap;
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const NOW: i64 = 1_800_000_000_000_000_000;
const CORE: RepoName<'static> = RepoName {
    org: "acme",
    repo: "core",
};

struct Everyone;

fn org(slug: &str) -> OrgRef {
    OrgRef {
        id: format!("o_{slug}"),
        slug: slug.to_string(),
    }
}

impl Directory for Everyone {
    fn org_grant(
        &self,
        _: &mut Transaction,
        _: &Identity<'_>,
        name: OrgName<'_>,
    ) -> Result<Grant<OrgRef>, AuthError> {
        Ok(Grant::open(org(name.0), Permissions::everyday()))
    }

    fn repo_grant(
        &self,
        _: &mut Transaction,
        _: &Identity<'_>,
        name: RepoName<'_>,
    ) -> Result<Grant<RepoRef>, AuthError> {
        let target = RepoRef {
            id: format!("r_{}", name.repo),
            name: name.repo.to_string(),
            org: org(name.org),
        };
        Ok(Grant {
            unreadable: vec![RepoPath::new("secret")?],
            unwritable: vec![RepoPath::new("locked")?],
            ..Grant::open(target, Permissions::everyday())
        })
    }

    fn is_platform_admin(
        &self,
        _: &mut Transaction,
        who: &Identity<'_>,
    ) -> Result<bool, AuthError> {
        Ok(*who.subject
            == Subject::Account {
                id: "operator".to_string(),
            })
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    catalog: Arc<MvccCatalog>,
    engine: AuthEngine,
    alice: HybridKeypair,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let catalog = Arc::new(MvccCatalog::open(dir.path().join("catalog.redb"))?);
        let engine = AuthEngine::new(
            Arc::clone(&catalog),
            Arc::new(KeyRing::new(vec![Arc::new(KeySet::generate(1, 0)?)])?),
            Arc::new(Everyone),
            GcraConfig::default(),
        );
        let alice = HybridKeypair::generate()?;
        let fixture = Self {
            _dir: dir,
            catalog,
            engine,
            alice,
        };
        for (id, admin) in [("alice", false), ("operator", true)] {
            fixture.with(|tx| {
                let mut account = Account {
                    id: id.to_string(),
                    display_name: id.to_string(),
                    kind: AccountKind::Person,
                    keys: Vec::new(),
                    platform_admin: admin,
                    disabled: false,
                    created_at_ns: NOW,
                    managed_by: None,
                };
                add_account_key(&mut account, AccountKey {
                    public_key: fixture.alice.public_key(),
                    label: "laptop".to_string(),
                    limits: Narrowing::unrestricted(Permissions::all()),
                    added_at_ns: NOW,
                    expires_at_ns: None,
                    removed_at_ns: None,
                })?;
                Ok(save_account(tx, &account)?)
            })?;
        }
        Ok(fixture)
    }

    fn with<T>(
        &self,
        work: impl FnMut(&mut Transaction) -> Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        Ok(self.catalog.transact(work)?.0)
    }

    fn sign_in(&self, id: &str) -> Result<IssuedToken, AuthError> {
        let proof = KeyProof::sign_in(id, &self.alice, NOW)?;
        self.with(|tx| {
            let (account, key) = check_sign_in(tx, &proof, NOW)?;
            self.engine
                .issue_for_account(tx, &account, &key, None, Ttl::hours(1), NOW)
        })
    }

    fn caller(&self, token: &IssuedToken) -> Result<Caller, AuthError> {
        Ok(Caller {
            token: self.engine.verify_token(&token.token, NOW + 1)?,
            peer: "test".to_string(),
        })
    }

    fn may<A: Action>(&self, token: &IssuedToken, repo: RepoName<'_>) -> Result<(), AuthError> {
        let caller = self.caller(token)?;
        self.with(|tx| {
            self.engine
                .authorize::<A, RepoRef>(tx, &caller, repo, NOW + 1)
                .map(drop)
        })
    }
}

fn agent(name: &str, max_depth: u8) -> Option<AgentSpec> {
    Some(AgentSpec {
        name: name.to_string(),
        role: ContributorRole::ImplementerAgent,
        max_depth,
        model_id: None,
        harness_id: None,
        signing_key: None,
    })
}

fn delegation(agent: Option<AgentSpec>, permissions: Permissions) -> Delegation {
    Delegation {
        agent,
        limits: Narrowing::unrestricted(permissions),
        ttl: Ttl::days(30),
        binding: oaktree_auth::Binding::AsBefore,
    }
}

#[test]
fn sign_in_needs_the_registered_key_and_a_fresh_proof() -> TestResult {
    let fx = Fixture::new()?;
    let stranger = HybridKeypair::generate()?;
    let forged = KeyProof::sign_in("alice", &stranger, NOW)?;
    assert!(matches!(
        fx.with(|tx| check_sign_in(tx, &forged, NOW).map(drop)),
        Err(AuthError::ImpersonationBlocked(_))
    ));
    let proof = KeyProof::sign_in("alice", &fx.alice, NOW)?;
    fx.with(|tx| check_sign_in(tx, &proof, NOW).map(drop))?;
    assert!(fx.with(|tx| check_sign_in(tx, &proof, NOW).map(drop)).is_err());
    let old = KeyProof::sign_in("alice", &fx.alice, i64::MIN)?;
    assert!(fx.with(|tx| check_sign_in(tx, &old, NOW).map(drop)).is_err());
    Ok(())
}

#[test]
fn a_delegated_token_can_only_get_narrower() -> TestResult {
    let fx = Fixture::new()?;
    let root = fx.caller(&fx.sign_in("alice")?)?;
    let read_and_land = Permissions::READ_REPO.union(Permissions::LAND);
    let child = fx.with(|tx| {
        let mut wanted = delegation(agent("builder", 2), read_and_land);
        wanted.limits.org_id = Some("o_acme".to_string());
        wanted.limits.write_paths = vec![RepoPath::new("services")?];
        fx.engine.delegate(tx, &root.token, wanted, NOW)
    })?;
    assert_eq!(child.actor, "agent:alice/builder");
    assert_eq!(child.expires_at_ns, root.token.claims.expires_at_ns);
    fx.may::<Land>(&child, CORE)?;
    assert!(fx.may::<AdminRepo>(&child, CORE).is_err());
    let elsewhere = RepoName {
        org: "other",
        repo: "core",
    };
    assert!(fx.may::<ReadRepo>(&child, elsewhere).is_err());

    let held = fx.caller(&child)?;
    let widen = |change: fn(&mut Delegation) -> Result<(), AuthError>| {
        fx.with(|tx| {
            let mut wanted = delegation(None, Permissions::READ_REPO);
            change(&mut wanted)?;
            fx.engine.delegate(tx, &held.token, wanted, NOW)
        })
    };
    assert!(widen(|w| {
        w.limits.permissions = Permissions::ADMIN_REPO;
        Ok(())
    })
    .is_err());
    assert!(widen(|w| {
        w.limits.org_id = Some("o_other".to_string());
        Ok(())
    })
    .is_err());
    assert!(widen(|w| {
        w.limits.write_paths = vec![RepoPath::new("other")?];
        Ok(())
    })
    .is_err());
    let second = widen(|w| {
        w.agent = agent("helper", 9);
        Ok(())
    })?;
    assert_eq!(second.actor, "agent:alice/builder/helper");
    let deepest = fx.caller(&second)?;
    let third = fx.with(|tx| {
        let wanted = delegation(agent("more", 9), Permissions::READ_REPO);
        fx.engine.delegate(tx, &deepest.token, wanted, NOW)
    });
    assert!(third.is_err());
    assert!(widen(|w| {
        w.agent = agent("../bob", 1);
        Ok(())
    })
    .is_err());
    Ok(())
}

#[test]
fn revoking_anything_in_the_chain_revokes_everything_below_it() -> TestResult {
    let fx = Fixture::new()?;
    let key_name = account_key_name("alice", &fx.alice.public_key().key_id);
    type Revoke = fn(&Fixture, &mut Transaction, &IssuedToken, &str) -> Result<(), AuthError>;
    let ways: [Revoke; 5] = [
        |fx, tx, root, _| fx.engine.revoke_token(tx, &root.token_id, NOW),
        |fx, tx, _, _| fx.engine.revoke_all(tx, "account:alice").map(drop),
        |fx, tx, _, _| fx.engine.revoke_all(tx, "agent:alice/builder").map(drop),
        |fx, tx, _, key| fx.engine.revoke_all(tx, key).map(drop),
        |_, tx, _, _| {
            let mut account = active_account(tx, "alice")?;
            account.disabled = true;
            Ok(save_account(tx, &account)?)
        },
    ];
    for revoke in ways {
        let root = fx.sign_in("alice")?;
        let parent = fx.caller(&root)?;
        let child = fx.with(|tx| {
            let wanted = delegation(agent("builder", 2), Permissions::READ_REPO);
            fx.engine.delegate(tx, &parent.token, wanted, NOW)
        })?;
        let holder = fx.caller(&child)?;
        let grandchild = fx.with(|tx| {
            let wanted = delegation(agent("helper", 1), Permissions::READ_REPO);
            fx.engine.delegate(tx, &holder.token, wanted, NOW)
        })?;
        fx.may::<ReadRepo>(&grandchild, CORE)?;
        fx.with(|tx| revoke(&fx, tx, &root, &key_name))?;
        assert!(fx.caller(&grandchild).is_err());
        assert!(fx.with(|tx| fx.engine.check_current(tx, &holder.token, NOW)).is_err());
    }
    Ok(())
}

#[test]
fn account_and_platform_actions_are_out_of_reach_for_agents_and_limited_tokens() -> TestResult {
    let fx = Fixture::new()?;
    let operator = fx.sign_in("operator")?;
    let ordinary = fx.sign_in("alice")?;
    let try_both = |token: &IssuedToken| -> Result<(bool, bool), AuthError> {
        let caller = fx.caller(token)?;
        let mut tx = fx.catalog.begin()?;
        let account = fx
            .engine
            .authorize::<ManageAccount, AccountScope>(&mut tx, &caller, (), NOW)
            .is_ok();
        let platform = fx
            .engine
            .authorize::<AdminPlatform, PlatformScope>(&mut tx, &caller, (), NOW)
            .is_ok();
        Ok((account, platform))
    };
    assert_eq!(try_both(&operator)?, (true, true));
    assert_eq!(try_both(&ordinary)?, (true, false));
    let parent = fx.caller(&operator)?;
    let helper = fx.with(|tx| {
        let wanted = delegation(agent("helper", 1), Permissions::all());
        fx.engine.delegate(tx, &parent.token, wanted, NOW)
    })?;
    assert_eq!(try_both(&helper)?, (false, false));
    let limited = fx.with(|tx| {
        let mut wanted = delegation(None, Permissions::everyday());
        wanted.limits.org_id = Some("o_acme".to_string());
        fx.engine.delegate(tx, &parent.token, wanted, NOW)
    })?;
    assert_eq!(try_both(&limited)?, (false, false));
    Ok(())
}

#[test]
fn closed_directories_are_neither_readable_nor_writable() -> TestResult {
    let fx = Fixture::new()?;
    let caller = fx.caller(&fx.sign_in("alice")?)?;
    let permit =
        fx.with(|tx| fx.engine.authorize::<Land, RepoRef>(tx, &caller, CORE, NOW))?;
    assert!(permit.can_read(&RepoPath::new("src/secret")?));
    assert!(!permit.can_read(&RepoPath::new("secret/key")?));
    assert!(permit.check_writable(&[RepoPath::new("src/a")?]).is_ok());
    assert!(permit.check_writable(&[RepoPath::new("locked/a")?]).is_err());
    Ok(())
}

#[test]
fn authorship_cannot_be_borrowed() -> TestResult {
    let fx = Fixture::new()?;
    let mut change = Changeset {
        depth: 0,
        parents: Default::default(),
        author: "alice".to_string(),
        author_key_id: [0; 16],
        timestamp_ns: NOW,
        message: "a change".to_string(),
        metadata: BTreeMap::new(),
        mutations: BTreeMap::new(),
        signature: None,
    };
    let check = |change: &Changeset, submitter: &str, signed: bool| {
        fx.with(|tx| {
            fx.engine
                .verify_authorship(tx, submitter, change, signed, NOW)
                .map(|key| key.is_some())
        })
    };
    assert!(!check(&change, "alice", false)?);
    assert!(check(&change, "bob", false).is_err());
    assert!(check(&change, "alice", true).is_err());
    change.sign(&HybridKeypair::generate()?);
    assert!(check(&change, "alice", false).is_err());
    change.sign(&fx.alice);
    assert!(check(&change, "bob", true)?);
    change.message.push('!');
    assert!(check(&change, "alice", true).is_err());
    Ok(())
}

#[test]
fn a_new_device_is_added_only_after_its_code_is_approved() -> TestResult {
    let fx = Fixture::new()?;
    let device = HybridKeypair::generate()?;
    let started = fx.with(|tx| {
        let wanted = Permissions::READ_REPO.union(Permissions::ADMIN_ORG);
        start_device_login(tx, device.public_key(), "ci".to_string(), wanted, NOW)
    })?;
    assert!(!started.device_code.contains(&started.user_code));
    let poll = || fx.with(|tx| finish_device_login(tx, &started.device_code, NOW));
    assert_eq!(poll()?, None);
    let limits = Narrowing::unrestricted(Permissions::READ_REPO.union(Permissions::LAND));
    let approve = |code: &str| {
        fx.with(|tx| {
            let mut account = active_account(tx, "alice")?;
            approve_device_login(tx, code, &mut account, &limits, None, NOW)
        })
    };
    assert!(approve("AAAAA-AAAAA").is_err());
    approve(&started.user_code)?;
    assert!(approve(&started.user_code).is_err());
    assert_eq!(poll()?.as_deref(), Some("alice"));
    assert!(poll().is_err());
    let proof = KeyProof::sign_in("alice", &device, NOW)?;
    let (_, key) = fx.with(|tx| check_sign_in(tx, &proof, NOW))?;
    assert_eq!(key.limits.permissions, Permissions::READ_REPO);
    Ok(())
}

#[test]
fn workload_tokens_are_checked_against_the_policy_and_used_once() -> TestResult {
    let fx = Fixture::new()?;
    let provider = JwtSigner::generate()?;
    fx.with(|tx| {
        save_issuer(
            tx,
            &Issuer {
                url: "https://ci.example".to_string(),
                keys: JwkSet {
                    keys: vec![provider.jwk()],
                },
                authorization_endpoint: None,
                token_endpoint: None,
                fetched_at_ns: NOW,
            },
        )?;
        save_policy(
            tx,
            &FederationPolicy {
                id: "deploy".to_string(),
                org_id: "o_acme".to_string(),
                issuer: "https://ci.example".to_string(),
                audience: "oak".to_string(),
                subject_pattern: "repo:acme/*:ref:heads/main".to_string(),
                required_claims: BTreeMap::from([("trusted".to_string(), "true".to_string())]),
                repo_id: Some("r_core".to_string()),
                permissions: Permissions::READ_REPO,
                write_paths: Vec::new(),
                longest_token: Ttl::minutes(5),
            },
        )
    })?;
    let mint = |audience: &str, target_ref: &str, trusted: bool| {
        issue_workload_jwt(
            &provider,
            WorkloadIdentity {
                issuer: "https://ci.example/".to_string(),
                audience: audience.to_string(),
                org: "acme".to_string(),
                repo: "core".to_string(),
                repo_id: "r_core".to_string(),
                target_ref: target_ref.to_string(),
                changeset: String::new(),
                environment: None,
                job: "1".to_string(),
                trusted,
            },
            Ttl::minutes(5),
            NOW,
        )
    };
    let exchange = |jwt: &str, now: i64| {
        fx.with(|tx| {
            let policy = load_policy(tx, "deploy")?;
            let claims =
                verify_external_jwt(tx, &policy.issuer, &policy.audience, jwt, now)?;
            fx.engine
                .issue_for_workload(tx, policy, &claims, Ttl::days(300), now)
        })
    };
    let good = mint("oak", "heads/main", true)?;
    let token = exchange(&good, NOW)?;
    assert_eq!(token.expires_at_ns, Ttl::minutes(5).after(NOW));
    assert!(exchange(&good, NOW).is_err());
    assert!(exchange(&mint("other", "heads/main", true)?, NOW).is_err());
    assert!(exchange(&mint("oak", "heads/topic", true)?, NOW).is_err());
    assert!(exchange(&mint("oak", "heads/main", false)?, NOW).is_err());
    assert!(exchange(&mint("oak", "heads/main", true)?, Ttl::hours(1).after(NOW)).is_err());
    let impostor = JwtSigner::generate()?;
    let forged = impostor.sign(&serde_json::json!({
        "iss": "https://ci.example", "aud": "oak", "sub": "repo:acme/core:ref:heads/main",
        "exp": 4_000_000_000i64, "trusted": "true",
    }))?;
    assert!(exchange(&forged, NOW).is_err());
    Ok(())
}

#[test]
fn changing_a_sealed_audit_entry_is_detected() -> TestResult {
    let fx = Fixture::new()?;
    let record = |n: usize| AuditRecord {
        timestamp_ns: NOW,
        actor: "alice".to_string(),
        sponsor: "account:alice".to_string(),
        token_id: String::new(),
        action: format!("step-{n}"),
        allowed: true,
        detail: serde_json::Value::Null,
    };
    fx.catalog.transact(|tx| -> Result<(), StorageError> {
        (0..1500).try_for_each(|n| write_audit(tx, "o_acme", &record(n)))
    })?;
    seal_audit_logs(&fx.catalog, fx.engine.keys(), NOW)?;
    let verify =
        || verify_audit_log(&fx.catalog, fx.engine.keys(), "o_acme");
    let report = verify()?;
    assert_eq!((report.sealed_entries, report.seals), (1500, 2));
    fx.catalog
        .transact(|tx| write_audit(tx, "o_acme", &record(1500)))?;
    assert_eq!(verify()?.unsealed_entries, 1);
    fx.catalog.transact(|tx| -> Result<(), StorageError> {
        let key = format!("log.audit\0o_acme\0{:020}", 700);
        tx.write_raw(key, Some(serde_json::to_vec(&record(9999))?));
        Ok(())
    })?;
    assert!(matches!(verify(), Err(AuthError::AuditTampered { .. })));
    Ok(())
}

#[test]
fn two_limits_together_allow_exactly_what_both_allow() -> TestResult {
    let names = ["a", "a/b", "a/b/c", "ab", "d"];
    let places = names.map(RepoPath::new).into_iter().collect::<Result<Vec<_>, _>>()?;
    let mut probes = places.clone();
    for name in ["a/x", "a/b/x", "a/b/c/x", "ab/x", "d/x", "e"] {
        probes.push(RepoPath::new(name)?);
    }
    let allows = |limit: &Narrowing, path: &RepoPath| {
        limit.write_paths.is_empty() || limit.write_paths.iter().any(|held| path.matches_prefix(held))
    };
    let limit = |chosen: usize, permissions: Permissions| Narrowing {
        permissions,
        write_paths: (0..places.len())
            .filter(|n| chosen & (1 << n) != 0)
            .map(|n| places[n].clone())
            .collect(),
        ..Narrowing::default()
    };
    let (read, land) = (Permissions::READ_REPO, Permissions::LAND);
    let mut refused = 0;
    for left in 0..1usize << places.len() {
        for right in 0..1usize << places.len() {
            let (held, wanted) = (limit(left, read.union(land)), limit(right, land));
            let both = |path: &&RepoPath| allows(&held, path) && allows(&wanted, path);
            match held.overlap(&wanted) {
                Ok(shared) => {
                    assert_eq!(shared.permissions, land);
                    for path in &probes {
                        assert_eq!(allows(&shared, path), both(&path), "{held:?} {wanted:?} {path}");
                    }
                }
                Err(_) => {
                    refused += 1;
                    assert_eq!(probes.iter().find(both), None, "{held:?} {wanted:?}");
                }
            }
            if let Ok(narrower) = held.narrow(wanted.clone()) {
                for path in probes.iter().filter(|path| allows(&narrower, path)) {
                    assert!(both(&path), "{held:?} {wanted:?} {path}");
                }
            } else {
                assert!(wanted.write_paths.iter().any(|path| !allows(&held, path)));
            }
        }
    }
    assert!(refused > 0);
    assert!(limit(0, land).narrow(limit(0, read)).is_err());

    let within = |org: Option<&str>, repo: Option<&str>| Narrowing {
        org_id: org.map(str::to_string),
        repo_id: repo.map(str::to_string),
        permissions: read,
        ..Narrowing::default()
    };
    let choices = [None, Some("one"), Some("two")];
    let join = |held: Option<&'static str>, wanted: Option<&'static str>| match (held, wanted) {
        (Some(held), Some(wanted)) if held != wanted => None,
        _ => Some(held.or(wanted)),
    };
    for held in choices {
        for wanted in choices {
            let shared = join(held, wanted);
            let by_org = within(held, None);
            let by_repo = within(None, held);
            for made in [by_org.narrow(within(wanted, None)), by_org.overlap(&within(wanted, None))] {
                assert_eq!(made.ok(), shared.map(|org| within(org, None)));
            }
            for made in [by_repo.narrow(within(None, wanted)), by_repo.overlap(&within(None, wanted))] {
                assert_eq!(made.ok(), shared.map(|repo| within(None, repo)));
            }
        }
    }
    Ok(())
}

#[test]
fn a_device_login_nobody_approves_is_forgotten() -> TestResult {
    let fx = Fixture::new()?;
    let start = |now| {
        fx.with(|tx| {
            let key = HybridKeypair::generate()?.public_key();
            start_device_login(tx, key, "ci".to_string(), Permissions::READ_REPO, now)
        })
    };
    let old = start(NOW)?;
    let later = old.expires_at_ns + 1;
    let fresh = start(later)?;
    assert!(fx.with(|tx| find_device_login(tx, &old.user_code, later).map(|_| ())).is_err());
    sweep_expired(&fx.catalog, later)?;
    assert!(fx.with(|tx| finish_device_login(tx, &old.device_code, later)).is_err());
    assert!(fx.with(|tx| find_device_login(tx, &old.user_code, NOW).map(|_| ())).is_err());
    fx.with(|tx| find_device_login(tx, &fresh.user_code, later).map(|_| ()))?;
    assert_eq!(fx.with(|tx| finish_device_login(tx, &fresh.device_code, later))?, None);
    Ok(())
}

#[test]
fn a_crowd_cannot_make_the_server_forget_who_it_shut_out() {
    let config = GcraConfig {
        requests_per_second: 1,
        burst_capacity: 1,
        max_auth_strikes: 3,
        ..GcraConfig::default()
    };
    let limiter = GcraRateLimiter::with_max_cells(config, 2_048);
    let neighbours: Vec<String> = (0..=255u32)
        .flat_map(|n| [format!("10.0.{n}.5"), format!("[2001:db8:{n:x}::1]:443")])
        .collect();
    for who in &neighbours {
        assert_eq!(limiter.check(who, NOW), RateDecision::Allowed, "{who}");
    }
    for who in &neighbours {
        assert!(matches!(limiter.check(who, NOW), RateDecision::Limited { .. }), "{who} was forgotten");
    }
    for _ in 0..3 {
        limiter.record_auth_strike("203.0.113.9", NOW);
    }
    for n in 0..50_000u32 {
        limiter.check(&std::net::Ipv4Addr::from(0x0b00_0000 + n).to_string(), NOW);
    }
    assert!(limiter.is_quarantined("203.0.113.9", NOW));
    assert!(limiter.is_quarantined("[::ffff:203.0.113.9]:80", NOW));
    let later = NOW + config.quarantine_duration_ns + 1;
    assert!(!limiter.is_quarantined("203.0.113.9", later));
}

#[test]
fn repeated_bad_tokens_lock_an_address_out_only_for_a_while() -> TestResult {

    let fx = Fixture::new()?;
    let bad = |now| {
        fx.engine.authenticate(
            &Presented {
                peer: "10.0.0.9",
                bearer: Some("oak1_nonsense.nonsense"),
                has_authorization_header: true,
                proof: None,
                method: "GET",
                path: "/",
            },
            now,
        )
    };
    for _ in 0..64 {
        assert!(matches!(bad(NOW), Err(AuthError::MalformedToken)));
    }
    assert!(matches!(bad(NOW), Err(AuthError::Quarantined)));
    let later = Ttl::minutes(5).after(NOW);
    assert!(matches!(bad(later), Err(AuthError::MalformedToken)));
    assert!(fx.engine.denials().flush(&fx.catalog, NOW)? >= 1);
    Ok(())
}

fn find_secrets<'a>(auth: &AuthEngine, parts: impl IntoIterator<Item = &'a [u8]>) -> Vec<FoundSecret> {
    let mut search = SecretSearch::new(auth);
    parts.into_iter().for_each(|part| search.look(part));
    search.finish()
}

#[test]
fn a_secret_is_found_wherever_it_is_in_a_very_large_file() -> TestResult {
    let fixture = Fixture::new()?;
    let secret = format!("AKIA{}", "Q7".repeat(8));
    let line = format!("{}\n", "x".repeat(99));
    let mut file = line.repeat(100_000).into_bytes();
    let window = 4 << 20;
    let mut wanted = Vec::new();
    for at in [0, 50_000, window - (64 << 10) - 100, window - 100, window, window + 200, 9_999_900] {
        let start = at / 100 * 100;
        file[start + 7] = b' ';
        file[start + 8..start + 28].copy_from_slice(secret.as_bytes());
        file[start + 28] = b' ';
        wanted.push(start / 100 + 1);
    }
    for size in [1 << 10, 100_003, 5 << 20, file.len()] {
        let found = find_secrets(&fixture.engine, file.chunks(size));
        assert_eq!(found.iter().map(|one| one.line).collect::<Vec<_>>(), wanted, "in parts of {size}");
    }
    let glued: Vec<u8> = [vec![b'x'; window], secret.into_bytes()].concat();
    for size in [window, window - (64 << 10), 77_777] {
        assert_eq!(find_secrets(&fixture.engine, glued.chunks(size)), [], "in parts of {size}");
    }
    Ok(())
}

#[test]
fn real_secrets_are_found_and_mentions_of_them_are_not() -> TestResult {
    let fixture = Fixture::new()?;
    let find = |text: &str| -> Vec<(usize, &'static str)> {
        find_secrets(&fixture.engine, [text.as_bytes()]).iter().map(|one| (one.line, one.kind)).collect()
    };
    let (long, line) = ("aB3".repeat(20), "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC".repeat(2));
    let title = |word: &str| format!("-----{word} RSA PRIVATE KEY-----");
    let (begin, end) = (title("BEGIN"), title("END"));
    let secrets = [
        (format!("x\nkey = \"AK{}\"\n", "IAZ7QX4M2K9PLTR5WD"), (2, "a cloud access key")),
        (format!("AI{}{}", "za", &long[..35]), (1, "a cloud access key")),
        (format!("a\nb\npay: sk{}{long}", "_live_"), (3, "a payment key")),
        (format!("token=gh{}{}", "p_", &long[..36]), (1, "an access token")),
        (format!("[xox{}{long}]", "b-"), (1, "an access token")),
        (format!("\n{begin}\n{line}\n{end}\n"), (2, "a private key")),
        (format!("{begin}\r\nProc-Type: 4,ENCRYPTED\r\n\r\n{line}\r\n{end}"), (1, "a private key")),
        (format!("{{\"key\": \"{begin}\\n{line}\\n{end}\\n\"}}"), (1, "a private key")),
        (format!("let key = \"{begin}\\n\" +\n  \"{line}\\n\";"), (1, "a private key")),
    ];
    for (text, wanted) in secrets {
        assert_eq!(find(&text), [wanted], "{text}");
    }
    let mentions = [
        format!("if line.contains(\"{begin}\") {{\n    return true;\n}}\n"),
        format!("a key starts with {begin} and ends with {end}"),
        format!("AK{}", "IAIOSFODNN7EXAMPLE"),
        format!("{long}AK{}", "IAZ7QX4M2K9PLTR5WD"),
        format!("AK{}{long}", "IAZ7QX4M2K9PLTR5WD"),
        format!("gh{}xxxx or sk{}...", "p_", "_live_"),
        format!("{TOKEN_PREFIX}{long}.{long}"),
        begin.clone(),
    ];
    for text in mentions {
        assert_eq!(find(&text), [], "{text}");
    }
    let token = fixture.sign_in("alice")?.token;
    let found = find_secrets(&fixture.engine, [format!("a\nexport T={token}.\n").as_bytes()]);
    let id = fixture.engine.verify_token(&token, NOW + 1)?.claims.token_id.clone();
    assert_eq!((found.len(), found[0].line, found[0].live_token_id.clone()), (1, 2, Some(id)));
    let elsewhere = find_secrets(&Fixture::new()?.engine, [token.as_bytes()]);
    assert_eq!((elsewhere.len(), elsewhere[0].live_token_id.clone()), (1, None));
    Ok(())
}

fn quick_key(
    fx: &Fixture,
    token: &IssuedToken,
    signer: &HybridKeypair,
) -> Result<ProofKey, AuthError> {
    let ours = HybridKemKeypair::generate()?;
    let request = ProofKeyRequest::sign(signer, &token.token, ours.public_key())?;
    let sealed = fx.engine.proof_key(&fx.caller(token)?.token, &request)?;
    Ok(ProofKey::open(&token.token, &ours, &sealed)?)
}

fn present(
    fx: &Fixture,
    token: &IssuedToken,
    peer: &str,
    line: (&str, &str),
    proof: Option<&str>,
    now_ns: i64,
) -> Result<Caller, AuthError> {
    let presented = Presented {
        peer,
        bearer: Some(&token.token),
        has_authorization_header: true,
        proof,
        method: line.0,
        path: line.1,
    };
    fx.engine.authenticate(&presented, now_ns)
}

#[test]
fn a_quick_proof_counts_once_and_only_for_its_own_request() -> TestResult {
    const SECOND: i64 = 1_000_000_000;
    let fx = Fixture::new()?;
    let (token, other) = (fx.sign_in("alice")?, fx.sign_in("alice")?);
    let key = quick_key(&fx, &token, &fx.alice)?;
    let line = ("GET", "/v1/account?a=1");
    let proof = key.prove(line.0, line.1, &token.token, NOW)?;
    assert!(proof.len() < 100);
    present(&fx, &token, "own", line, Some(&proof), NOW)?;

    let fresh = || key.prove(line.0, line.1, &token.token, NOW);
    let mut wrong = vec![
        ("replayed", token.clone(), line, Some(proof), NOW),
        ("no proof", token.clone(), line, None, NOW),
        ("another method", token.clone(), ("POST", line.1), Some(fresh()?), NOW),
        ("another path", token.clone(), ("GET", "/v1/account?a=2"), Some(fresh()?), NOW),
        ("another token", other.clone(), line, Some(fresh()?), NOW),
        ("made for another token", other.clone(), line, Some(key.prove(line.0, line.1, &other.token, NOW)?), NOW),
        ("too old", token.clone(), line, Some(fresh()?), NOW + 61 * SECOND),
        ("from the future", token.clone(), line, Some(fresh()?), NOW - 61 * SECOND),
        ("cut short", token.clone(), line, Some(fresh()?[..60].to_string()), NOW),
        ("empty", token.clone(), line, Some("k1.".to_string()), NOW),
        ("the first moment there is", token.clone(), line, Some(key.prove(line.0, line.1, &token.token, i64::MIN)?), NOW),
    ];
    for at in [5, 20, 40, 70] {
        let mut text = fresh()?.into_bytes();
        text[at] = if text[at] == b'A' { b'B' } else { b'A' };
        wrong.push(("one letter changed", token.clone(), line, Some(String::from_utf8(text)?), NOW));
    }
    for (number, (what, token, line, proof, now)) in wrong.into_iter().enumerate() {
        let tried = present(&fx, &token, &format!("peer{number}"), line, proof.as_deref(), now);
        assert!(matches!(tried, Err(AuthError::DpopInvalid(_))), "{what}: {:?}", tried.err());
    }

    let signed = DpopProof::create(&fx.alice, line.0, line.1, &token.token, NOW)?.encode_header()?;
    present(&fx, &token, "own", line, Some(&signed), NOW)?;
    assert!(present(&fx, &token, "again", line, Some(&signed), NOW).is_err());
    Ok(())
}

#[test]
fn only_the_holder_of_the_key_gets_a_quick_proof_key() -> TestResult {
    let fx = Fixture::new()?;
    let token = fx.sign_in("alice")?;
    let thief = HybridKeypair::generate()?;
    assert!(quick_key(&fx, &token, &thief).is_err());

    let caller = fx.caller(&token)?;
    let (ours, theirs) = (HybridKemKeypair::generate()?, HybridKemKeypair::generate()?);
    let asked = ProofKeyRequest::sign(&fx.alice, &token.token, ours.public_key())?;
    let swapped = ProofKeyRequest {
        seal_to: theirs.public_key().clone(),
        ..asked.clone()
    };
    assert!(fx.engine.proof_key(&caller.token, &swapped).is_err());
    let borrowed = ProofKeyRequest {
        public_key: thief.public_key(),
        ..asked.clone()
    };
    assert!(fx.engine.proof_key(&caller.token, &borrowed).is_err());
    let second = fx.caller(&fx.sign_in("alice")?)?;
    assert!(fx.engine.proof_key(&second.token, &asked).is_err());

    let sealed = fx.engine.proof_key(&caller.token, &asked)?;
    assert!(ProofKey::open(&token.token, &theirs, &sealed).is_err());
    let key = ProofKey::open(&token.token, &ours, &sealed)?;
    assert!(key == quick_key(&fx, &token, &fx.alice)?);
    let loose = fx.with(|tx| {
        let wanted = Delegation {
            binding: Binding::Loose,
            ..delegation(None, Permissions::everyday())
        };
        fx.engine.delegate(tx, &caller.token, wanted, NOW)
    })?;
    assert!(quick_key(&fx, &loose, &fx.alice).is_err());
    Ok(())
}

#[test]
fn a_quick_proof_key_ends_with_its_token_and_with_the_servers_keys() -> TestResult {
    let fx = Fixture::new()?;
    let line = ("GET", "/v1/account");
    let token = fx.sign_in("alice")?;
    let key = quick_key(&fx, &token, &fx.alice)?;
    let works = |token: &IssuedToken, key: &ProofKey| -> Result<bool, AuthError> {
        let proof = key.prove(line.0, line.1, &token.token, NOW)?;
        Ok(present(&fx, token, &random_id()?, line, Some(&proof), NOW).is_ok())
    };
    assert!(works(&token, &key)?);

    let old = fx.engine.keys().current();
    let new = Arc::new(KeySet::generate(2, NOW)?);
    fx.engine.keys().replace(vec![Arc::clone(&new), old])?;
    assert!(works(&token, &key)?);
    let later = quick_key(&fx, &token, &fx.alice)?;
    assert!(later == key, "nodes that have not seen the new keys yet would refuse it");

    let second = fx.sign_in("alice")?;
    let second_key = quick_key(&fx, &second, &fx.alice)?;
    fx.engine.keys().replace(vec![new])?;
    assert!(!works(&token, &key)?);
    assert!(works(&second, &second_key)?);
    fx.with(|tx| fx.engine.revoke_token(tx, &second.token_id, NOW))?;
    assert!(!works(&second, &second_key)?);
    Ok(())
}

#[test]
fn gate_admission_route_charging_and_permit_gates_stay_inside_auth() -> TestResult {
    let dir = tempfile::tempdir()?;
    let catalog = Arc::new(MvccCatalog::open(dir.path().join("catalog.redb"))?);
    let rates = GcraConfig {
        burst_capacity: 6,
        requests_per_second: 1,
        ..GcraConfig::default()
    };
    let engine = AuthEngine::new(
        Arc::clone(&catalog),
        Arc::new(KeyRing::new(vec![Arc::new(KeySet::generate(1, 0)?)])?),
        Arc::new(Everyone),
        rates,
    );
    let empty = Presented {
        peer: "203.0.113.5",
        bearer: None,
        has_authorization_header: false,
        proof: None,
        method: "GET",
        path: "/v1/repos/acme/core/raw/a",
    };
    let anonymous = engine.admit(&empty, true, NOW)?;
    assert!(matches!(anonymous.token.claims.subject, Subject::Anonymous { .. }));
    assert!(matches!(engine.admit(&empty, false, NOW), Err(AuthError::MissingToken)));
    let malformed_header = Presented {
        has_authorization_header: true,
        ..empty
    };
    assert!(matches!(engine.admit(&malformed_header, true, NOW), Err(AuthError::MissingToken)));

    let keypair = HybridKeypair::generate()?;
    let runner_proof = KeyProof::sign(
        oaktree_api::runners::RUNNER_SIGN_IN,
        "rn_1",
        &keypair,
        NOW,
    )?;
    let runner_record = oaktree_api::runners::Runner {
        id: "rn_1".to_string(),
        name: "one".to_string(),
        org_id: Some("o_acme".to_string()),
        public_key: keypair.public_key(),
        labels: Default::default(),
        accepts_untrusted: false,
        paused: false,
        added_by: "alice".to_string(),
        added_at_ns: NOW,
    };
    let runner = catalog
        .transact(|tx| {
            engine.issue_for_runner(tx, &runner_record, &runner_proof, Ttl::minutes(5), NOW)
        })?
        .0;
    let runner_claims = engine.open_issued(&runner)?.claims;
    assert_eq!(runner_claims.limits.permissions, Permissions::RUNNER);
    assert_eq!(runner_claims.limits.org_id.as_deref(), Some("o_acme"));

    let job_token = catalog
        .transact(|tx| {
            engine.issue_for_job(
                tx,
                "o_acme",
                "r_core",
                JobIdentity {
                    repo_id: "r_core".to_string(),
                    run: 7,
                    job: "test".to_string(),
                    trusted: true,
                },
                Ttl::minutes(5),
                NOW,
            )
        })?
        .0;
    let job_caller = Caller {
        token: engine.verify_token(&job_token.token, NOW)?,
        peer: "203.0.113.7".to_string(),
    };
    for attempt in 0..3 {
        let allowed = catalog.look(|tx| {
            engine.authorize_route::<WriteArtifacts, RepoRef>(tx, &job_caller, CORE, NOW)
        });
        if attempt < 2 {
            let permit = allowed?;
            assert!(permit.check_person("person required").is_err());
            assert!(permit.check_triage("triage required").is_err());
            assert!(!permit.may_see_collaborators());
            assert!(!permit.may_see_path_rules());
            assert!(permit.check_full_view().is_err());
            assert!(!permit.is_path_limited());
        } else {
            assert!(matches!(allowed, Err(AuthError::RateLimited { .. })));
        }
    }
    Ok(())
}
