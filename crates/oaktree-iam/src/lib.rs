pub mod accounts;
pub mod admin;
pub mod apps;
pub mod directory;
pub mod egress;
mod error;
pub mod federation;
pub mod following;
pub mod gate;
pub mod orgs;
pub mod second_person;
pub mod sign_ups;
pub mod sso;
pub mod vault;

use directory::{CatalogDirectory, Resources};
use egress::{Egress, EgressRules, NoEgress};
use oaktree_auth::{AuthEngine, GcraConfig, open_key_ring, refresh_key_ring};
use oaktree_crypto::{KeyRing, RootKey};
use oaktree_storage::MvccCatalog;
use std::sync::Arc;
pub use error::{IamError, auth_kind, storage_kind};

#[derive(Debug, Clone)]
pub struct IamSettings {
    pub open_sign_up: bool,
    pub sign_ups_per_address_per_day: u32,
    pub public_url: String,
    pub rates: GcraConfig,
    pub egress: EgressRules,
}

pub struct Iam {
    catalog: Arc<MvccCatalog>,
    auth: Arc<AuthEngine>,
    keys: Arc<KeyRing>,
    root: Arc<RootKey>,
    settings: IamSettings,
    resources: Arc<dyn Resources>,
    egress: Arc<dyn Egress>,
}

impl Iam {
    pub fn new(
        catalog: Arc<MvccCatalog>,
        root: Arc<RootKey>,
        settings: IamSettings,
        resources: Arc<dyn Resources>,
        now_ns: i64,
    ) -> Result<Self, IamError> {
        let keys = Arc::new(open_key_ring(&catalog, &root, now_ns)?);
        let auth = AuthEngine::new(
            Arc::clone(&catalog),
            Arc::clone(&keys),
            Arc::new(CatalogDirectory::new(Arc::clone(&resources))),
            settings.rates,
        );
        Ok(Self {
            catalog,
            auth: Arc::new(auth),
            keys,
            root,
            settings,
            resources,
            egress: Arc::new(NoEgress),
        })
    }

    pub fn with_egress(self, egress: Arc<dyn Egress>) -> Self {
        Self { egress, ..self }
    }

    pub fn catalog(&self) -> &Arc<MvccCatalog> {
        &self.catalog
    }

    pub fn auth(&self) -> &Arc<AuthEngine> {
        &self.auth
    }

    pub fn keys(&self) -> &Arc<KeyRing> {
        &self.keys
    }

    pub fn root_key(&self) -> &RootKey {
        &self.root
    }

    pub fn settings(&self) -> &IamSettings {
        &self.settings
    }

    pub fn egress(&self) -> &dyn Egress {
        self.egress.as_ref()
    }

    pub(crate) fn resources(&self) -> &dyn Resources {
        self.resources.as_ref()
    }

    pub fn refresh_keys(&self) -> Result<bool, IamError> {
        Ok(refresh_key_ring(&self.catalog, &self.root, &self.keys)?)
    }
}
