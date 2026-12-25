use oaktree_api::{ApiError, ErrorKind};
use oaktree_auth::AuthError;
use oaktree_storage::StorageError;

#[derive(Debug, thiserror::Error)]
pub enum IamError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Core(#[from] oaktree_core::CoreError),
    #[error(transparent)]
    Crypto(#[from] oaktree_crypto::CryptoError),
    #[error("could not read stored data: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0} does not exist, or you can't see it")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Validation(String),
    #[error("not allowed: {0}")]
    Blocked(String),
    #[error("{0}")]
    Unavailable(String),
}

impl From<ApiError> for IamError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::Core(inner) => Self::Core(inner),
            ApiError::Crypto(inner) => Self::Crypto(inner),
            ApiError::Json(inner) => Self::Json(inner),
            ApiError::NotFound(what) => Self::NotFound(what),
            ApiError::Conflict(why) => Self::Conflict(why),
            ApiError::Validation(why) => Self::Validation(why),
        }
    }
}

impl From<IamError> for AuthError {
    fn from(error: IamError) -> Self {
        match error {
            IamError::Auth(inner) => inner,
            IamError::Storage(inner) => inner.into(),
            IamError::NotFound(what) => Self::NotVisible(what),
            other => Self::Refused(other.to_string()),
        }
    }
}

pub fn storage_kind(error: &StorageError) -> ErrorKind {
    match error {
        StorageError::NotFound(_) => ErrorKind::NotFound,
        StorageError::IntegrityMismatch { .. } => ErrorKind::Invalid,
        StorageError::SizeLimitExceeded { .. } | StorageError::CommitTooLarge { .. } => {
            ErrorKind::TooLarge
        }
        StorageError::InsufficientStorage { .. } => ErrorKind::OutOfSpace,
        StorageError::Conflict(_)
        | StorageError::CasMismatch { .. }
        | StorageError::WormImmutableRef(_) => ErrorKind::Conflict,
        StorageError::StoreBusy(_)
        | StorageError::StoreUnavailable(_)
        | StorageError::Unavailable(_) => ErrorKind::Unavailable,
        StorageError::Core(_) => ErrorKind::Invalid,
        _ => ErrorKind::Internal,
    }
}

pub fn auth_kind(error: &AuthError) -> ErrorKind {
    match error {
        AuthError::Storage(inner) => storage_kind(inner),
        AuthError::Crypto(_) | AuthError::Json(_) | AuthError::AuditTampered { .. } => {
            ErrorKind::Internal
        }
        AuthError::Api(inner) => inner.kind(),
        AuthError::Core(_) | AuthError::InvalidAttenuation(_) => ErrorKind::Invalid,
        AuthError::MissingToken
        | AuthError::MalformedToken
        | AuthError::TokenExpired
        | AuthError::TokenRevoked
        | AuthError::DpopInvalid(_)
        | AuthError::OidcInvalid(_)
        | AuthError::InvalidPrincipal(_) => ErrorKind::Unauthenticated,
        AuthError::NotVisible(_) => ErrorKind::NotFound,
        AuthError::RateLimited { .. } | AuthError::Quarantined => ErrorKind::RateLimited,
        AuthError::SecretLeakBlocked(_)
        | AuthError::PermissionDenied { .. }
        | AuthError::PathScopeViolation(_)
        | AuthError::ImpersonationBlocked(_)
        | AuthError::Refused(_) => ErrorKind::Forbidden,
    }
}

impl IamError {
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::Auth(inner) => auth_kind(inner),
            Self::Storage(inner) => storage_kind(inner),
            Self::Core(_) | Self::Validation(_) => ErrorKind::Invalid,
            Self::Crypto(_) | Self::Blocked(_) => ErrorKind::Forbidden,
            Self::Json(_) => ErrorKind::Internal,
            Self::NotFound(_) => ErrorKind::NotFound,
            Self::Conflict(_) => ErrorKind::Conflict,
            Self::Unavailable(_) => ErrorKind::Unavailable,
        }
    }
}
