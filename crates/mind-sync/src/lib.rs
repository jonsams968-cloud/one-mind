pub mod archive;
pub mod git;
pub mod traits;

pub use archive::{
    ArchiveBackend, ArchiveError, ArchiveMeta, ArchiveObjectInfo, ArchiveRef, ArchiveVerifyReport,
    LocalArchiveBackend, S3ArchiveBackend, S3ArchiveConfig, SignedAwsHeaders, aws_canonical_query,
    aws_uri_encode_component, aws_uri_encode_path, sign_aws_v4,
};
pub use git::GitBackend;
pub use traits::{
    Actor, CommitReport, CommitRequest, ConflictBranch, ConflictInfo, NoneBackend, PullReport,
    PushReport, RepoCtx, SyncBackend, SyncCapabilities, SyncError, SyncReport, SyncState,
    SyncStatus, VaultId,
};

/// Construct a registered `SyncBackend` by name (`"git"` or `"none"`).
pub fn create_backend(
    name: &str,
    push_conflict_branch: bool,
    conflict_prefix: &str,
) -> Option<Box<dyn SyncBackend>> {
    match name {
        "git" => Some(Box::new(GitBackend::new(
            push_conflict_branch,
            conflict_prefix.to_string(),
        ))),
        "none" => Some(Box::new(NoneBackend)),
        _ => None,
    }
}
