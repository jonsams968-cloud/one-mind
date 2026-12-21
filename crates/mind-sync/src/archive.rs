/// Extension point for cold transcript/attachment archiving (S3/R2/local, M3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveRef {
    pub store: String,
    pub uri: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug)]
pub struct ArchiveMeta {
    pub content_type: String,
    pub project: Option<String>,
    pub session_id: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("archive unavailable: {0}")]
    Unavailable(String),
    #[error("archive not found: {0}")]
    NotFound(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub trait ArchiveBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn put(&self, key: &str, bytes: &[u8], meta: &ArchiveMeta) -> Result<ArchiveRef, ArchiveError>;
    fn get(&self, r: &ArchiveRef) -> Result<Vec<u8>, ArchiveError>;
    fn exists(&self, r: &ArchiveRef) -> Result<bool, ArchiveError>;
}
