use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VaultId(pub String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Actor {
    pub user: String,
    pub model: String,
}

#[derive(Clone, Debug)]
pub struct RepoCtx {
    pub vault: VaultId,
    pub path: PathBuf,
    pub remote: Option<String>,
    pub branch: String,
    pub actor: Actor,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncCapabilities {
    pub rebase: bool,
    pub proposal_branches: bool,
    pub conflict_isolation: bool,
    pub archive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncState {
    Clean,
    Ahead(u32),
    Behind(u32),
    Diverged,
    Dirty,
    Offline,
}

impl SyncState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Ahead(_) => "ahead",
            Self::Behind(_) => "behind",
            Self::Diverged => "diverged",
            Self::Dirty => "dirty",
            Self::Offline => "offline",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SyncStatus {
    pub state: SyncState,
    pub head: Option<String>,
    pub remote_head: Option<String>,
    pub pending_files: Vec<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct CommitRequest {
    pub paths: Vec<PathBuf>,
    pub message: String,
    pub op_id: String,
    pub actor: Actor,
}

#[derive(Clone, Debug)]
pub struct CommitReport {
    pub commit: String,
    pub paths: Vec<PathBuf>,
}

#[derive(Clone, Debug, Default)]
pub struct PullReport {
    pub fast_forwarded: bool,
    pub rebased: bool,
    pub commits_applied: u32,
}

#[derive(Clone, Debug)]
pub struct PushReport {
    pub pushed: bool,
    pub rejected_reason: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct SyncReport {
    pub pull: Option<PullReport>,
    pub push: Option<PushReport>,
    pub pending: bool,
}

#[derive(Clone, Debug)]
pub struct ConflictInfo {
    pub remote: String,
    pub branch: String,
    pub paths: Vec<PathBuf>,
    pub remote_head: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ConflictBranch {
    pub name: String,
    pub commit: String,
    pub pushed: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("git runtime unavailable: {0}")]
    RuntimeUnavailable(String),
    #[error("not a git repository: {0}")]
    NotARepo(PathBuf),
    #[error("remote unavailable: {0}")]
    RemoteUnavailable(String),
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("rebase conflict: {0:?}")]
    Conflict(ConflictInfo),
    #[error("push rejected: {0}")]
    PushRejected(String),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("secret guard blocked commit of '{path}' (rule: {rule})")]
    SecretGuardBlocked {
        path: String,
        rule: String,
        is_secret_file: bool,
    },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub trait SyncBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> SyncCapabilities;
    fn status(&self, ctx: &RepoCtx) -> Result<SyncStatus, SyncError>;
    fn pull(&self, ctx: &RepoCtx) -> Result<PullReport, SyncError>;
    fn commit(&self, ctx: &RepoCtx, req: &CommitRequest) -> Result<CommitReport, SyncError>;
    fn push(&self, ctx: &RepoCtx) -> Result<PushReport, SyncError>;
    fn isolate_conflict(
        &self,
        ctx: &RepoCtx,
        info: &ConflictInfo,
    ) -> Result<ConflictBranch, SyncError>;

    fn sync(&self, ctx: &RepoCtx) -> Result<SyncReport, SyncError> {
        let pull = self.pull(ctx)?;
        let push = self.push(ctx)?;
        let pending = !push.pushed;
        Ok(SyncReport {
            pull: Some(pull),
            push: Some(push),
            pending,
        })
    }

    fn commit_proposal(
        &self,
        ctx: &RepoCtx,
        req: &CommitRequest,
        branch: &str,
    ) -> Result<ConflictBranch, SyncError> {
        let _ = (ctx, req, branch);
        Err(SyncError::Unsupported("proposal_branches".into()))
    }
}

/// Built-in local-only backend (`backend = "none"`).
#[derive(Debug, Default, Clone)]
pub struct NoneBackend;

impl SyncBackend for NoneBackend {
    fn name(&self) -> &'static str {
        "none"
    }

    fn capabilities(&self) -> SyncCapabilities {
        SyncCapabilities::default()
    }

    fn status(&self, _ctx: &RepoCtx) -> Result<SyncStatus, SyncError> {
        Ok(SyncStatus {
            state: SyncState::Clean,
            head: None,
            remote_head: None,
            pending_files: Vec::new(),
        })
    }

    fn pull(&self, _ctx: &RepoCtx) -> Result<PullReport, SyncError> {
        Ok(PullReport::default())
    }

    fn commit(&self, _ctx: &RepoCtx, req: &CommitRequest) -> Result<CommitReport, SyncError> {
        Ok(CommitReport {
            commit: String::new(),
            paths: req.paths.clone(),
        })
    }

    fn push(&self, _ctx: &RepoCtx) -> Result<PushReport, SyncError> {
        Ok(PushReport {
            pushed: false,
            rejected_reason: None,
        })
    }

    fn isolate_conflict(
        &self,
        _ctx: &RepoCtx,
        _info: &ConflictInfo,
    ) -> Result<ConflictBranch, SyncError> {
        Err(SyncError::Unsupported("conflict_isolation".into()))
    }
}
