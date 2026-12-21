use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt;

/// All standardized One-Mind error codes across VAULT_SPEC, FEDERATION_AND_SYNC, and MCP_CONTRACT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    EInvalidArgument,
    ENotFound,
    EAmbiguousPath,
    EScopeDenied,
    EPrivateDenied,
    ESecretExposureBlocked,
    EPlaintextSecret,
    EPlaintextSecretValue,
    EEtagMismatch,
    ESupersededAlready,
    ESupersessionCycle,
    ESupersessionTargetInvalid,
    ECrossVaultSupersede,
    ERouteAmbiguous,
    EBudgetTooSmall,
    ESessionTooLarge,
    ESchemaInvalid,
    EFilenameIdMismatch,
    EDuplicateId,
    EMissingSupersededBy,
    EProposalUnsupported,
    ESyncConflict,
    ESyncFailed,
    EIndexUnavailable,
    EBackendUnsupported,
    EConfigInvalid,
    EConfigUnsupportedVersion,
    EVaultNotFound,
    EVaultNotInitialized,
    EInternal,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EInvalidArgument => "E_INVALID_ARGUMENT",
            Self::ENotFound => "E_NOT_FOUND",
            Self::EAmbiguousPath => "E_AMBIGUOUS_PATH",
            Self::EScopeDenied => "E_SCOPE_DENIED",
            Self::EPrivateDenied => "E_PRIVATE_DENIED",
            Self::ESecretExposureBlocked => "E_SECRET_EXPOSURE_BLOCKED",
            Self::EPlaintextSecret => "E_PLAINTEXT_SECRET",
            Self::EPlaintextSecretValue => "E_PLAINTEXT_SECRET_VALUE",
            Self::EEtagMismatch => "E_ETAG_MISMATCH",
            Self::ESupersededAlready => "E_SUPERSEDED_ALREADY",
            Self::ESupersessionCycle => "E_SUPERSESSION_CYCLE",
            Self::ESupersessionTargetInvalid => "E_SUPERSESSION_TARGET_INVALID",
            Self::ECrossVaultSupersede => "E_CROSS_VAULT_SUPERSEDE",
            Self::ERouteAmbiguous => "E_ROUTE_AMBIGUOUS",
            Self::EBudgetTooSmall => "E_BUDGET_TOO_SMALL",
            Self::ESessionTooLarge => "E_SESSION_TOO_LARGE",
            Self::ESchemaInvalid => "E_SCHEMA_INVALID",
            Self::EFilenameIdMismatch => "E_FILENAME_ID_MISMATCH",
            Self::EDuplicateId => "E_DUPLICATE_ID",
            Self::EMissingSupersededBy => "E_MISSING_SUPERSEDED_BY",
            Self::EProposalUnsupported => "E_PROPOSAL_UNSUPPORTED",
            Self::ESyncConflict => "E_SYNC_CONFLICT",
            Self::ESyncFailed => "E_SYNC_FAILED",
            Self::EIndexUnavailable => "E_INDEX_UNAVAILABLE",
            Self::EBackendUnsupported => "E_BACKEND_UNSUPPORTED",
            Self::EConfigInvalid => "E_CONFIG_INVALID",
            Self::EConfigUnsupportedVersion => "E_CONFIG_UNSUPPORTED_VERSION",
            Self::EVaultNotFound => "E_VAULT_NOT_FOUND",
            Self::EVaultNotInitialized => "E_VAULT_NOT_INITIALIZED",
            Self::EInternal => "E_INTERNAL",
        }
    }

    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::ESyncFailed | Self::EIndexUnavailable | Self::EInternal
        )
    }

    /// Map config/vault-specific codes to the MCP_CONTRACT error registry when surfaced via MCP.
    pub fn mcp_code(&self) -> ErrorCode {
        match self {
            Self::EVaultNotFound => Self::ENotFound,
            Self::EVaultNotInitialized => Self::ENotFound,
            Self::EConfigInvalid | Self::EConfigUnsupportedVersion => Self::EInternal,
            Self::EBackendUnsupported => Self::EProposalUnsupported,
            other => *other,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Standardized warning codes from MCP_CONTRACT §2.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WarningCode {
    WSuperseded,
    WDanglingSupersession,
    WShadowedDiverged,
    WOffline,
    WSyncPending,
    WNoGoal,
    WNoHandoff,
    WTruncated,
    WSessionLarge,
    WUnknownField,
    WDraftExcluded,
    WReactivated,
    WSecretKeyMissing,
    WPlaintextSecret,
}

impl WarningCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WSuperseded => "W_SUPERSEDED",
            Self::WDanglingSupersession => "W_DANGLING_SUPERSESSION",
            Self::WShadowedDiverged => "W_SHADOWED_DIVERGED",
            Self::WOffline => "W_OFFLINE",
            Self::WSyncPending => "W_SYNC_PENDING",
            Self::WNoGoal => "W_NO_GOAL",
            Self::WNoHandoff => "W_NO_HANDOFF",
            Self::WTruncated => "W_TRUNCATED",
            Self::WSessionLarge => "W_SESSION_LARGE",
            Self::WUnknownField => "W_UNKNOWN_FIELD",
            Self::WDraftExcluded => "W_DRAFT_EXCLUDED",
            Self::WReactivated => "W_REACTIVATED",
            Self::WSecretKeyMissing => "W_SECRET_KEY_MISSING",
            Self::WPlaintextSecret => "W_PLAINTEXT_SECRET",
        }
    }
}

impl fmt::Display for WarningCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured validation error returned by `validate_note`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationError {
    pub code: ErrorCode,
    pub field: Option<String>,
    pub message: String,
}

impl ValidationError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            field: None,
            message: message.into(),
        }
    }

    pub fn with_field(
        code: ErrorCode,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            field: Some(field.into()),
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.field {
            Some(field) => write!(f, "{} ({}): {}", self.code, field, self.message),
            None => write!(f, "{}: {}", self.code, self.message),
        }
    }
}

/// Domain error with rich metadata for CLI and MCP envelopes.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{code}: {message}")]
pub struct MindError {
    pub code: ErrorCode,
    pub message: String,
    pub hint: Option<String>,
    pub retryable: bool,
    pub details: Value,
}

impl MindError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            retryable: code.is_retryable(),
            details: json!({}),
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn to_error_json(&self) -> Value {
        let code = self.code.mcp_code();
        let mut obj = serde_json::Map::new();
        obj.insert("code".to_string(), Value::String(code.as_str().to_string()));
        obj.insert("message".to_string(), Value::String(self.message.clone()));
        if let Some(hint) = &self.hint {
            obj.insert("hint".to_string(), Value::String(hint.clone()));
        }
        obj.insert("retryable".to_string(), Value::Bool(self.retryable));
        obj.insert("details".to_string(), self.details.clone());
        Value::Object(obj)
    }
}
