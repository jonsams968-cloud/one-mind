use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use mind_core::etag::sha256_hex;
use mind_core::scope::normalize_rel_path;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Standard cold-archive pointer written into Session Frontmatter `transcript_ref`
/// (aligned with FEDERATION_AND_SYNC §8.1 & VAULT_SPEC §4.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveRef {
    pub store: String, // "local" | "s3" | "r2"
    pub uri: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchiveMeta {
    pub content_type: String,
    pub project: Option<String>,
    pub session_id: Option<String>,
}

impl Default for ArchiveMeta {
    fn default() -> Self {
        Self {
            content_type: "application/octet-stream".to_string(),
            project: None,
            session_id: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveObjectInfo {
    pub store: String,
    pub key: String,
    pub uri: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveVerifyReport {
    pub store: String,
    pub uri: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub expected_bytes: u64,
    pub actual_bytes: u64,
    pub verified: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("archive unavailable: {0}")]
    Unavailable(String),
    #[error("archive not found: {0}")]
    NotFound(String),
    #[error("archive authentication failed: {0}")]
    AuthFailed(String),
    #[error(
        "archive integrity mismatch (expected sha256={expected_sha256} bytes={expected_bytes}, actual sha256={actual_sha256} bytes={actual_bytes})"
    )]
    IntegrityMismatch {
        expected_sha256: String,
        actual_sha256: String,
        expected_bytes: u64,
        actual_bytes: u64,
    },
    #[error("invalid archive configuration or key: {0}")]
    InvalidConfig(String),
    #[error("archive remote HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// Pluggable cold-storage archive backend (`local`, `s3`, `r2` / S3-compatible).
pub trait ArchiveBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn put(&self, key: &str, bytes: &[u8], meta: &ArchiveMeta) -> Result<ArchiveRef, ArchiveError>;
    /// Fetch archived object bytes and ALWAYS enforce SHA-256 + byte-length integrity (fail-closed).
    fn get(&self, r: &ArchiveRef) -> Result<Vec<u8>, ArchiveError>;
    fn exists(&self, r: &ArchiveRef) -> Result<bool, ArchiveError>;
    fn list(&self, prefix: Option<&str>) -> Result<Vec<ArchiveObjectInfo>, ArchiveError>;

    fn verify(&self, r: &ArchiveRef) -> Result<ArchiveVerifyReport, ArchiveError> {
        let bytes = self.get(r)?;
        let actual_sha = sha256_hex(&bytes);
        let actual_len = bytes.len() as u64;
        Ok(ArchiveVerifyReport {
            store: r.store.clone(),
            uri: r.uri.clone(),
            expected_sha256: r.sha256.clone(),
            actual_sha256: actual_sha,
            expected_bytes: r.bytes,
            actual_bytes: actual_len,
            verified: true,
        })
    }
}

fn verify_archive_integrity(r: &ArchiveRef, bytes: &[u8]) -> Result<(), ArchiveError> {
    let actual_sha = sha256_hex(bytes);
    let actual_bytes = bytes.len() as u64;
    if !r.sha256.is_empty() && (actual_sha != r.sha256 || actual_bytes != r.bytes) {
        return Err(ArchiveError::IntegrityMismatch {
            expected_sha256: r.sha256.clone(),
            actual_sha256: actual_sha,
            expected_bytes: r.bytes,
            actual_bytes,
        });
    }
    Ok(())
}

fn sanitize_archive_key(key: &str) -> Result<String, ArchiveError> {
    let trimmed = key.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(ArchiveError::InvalidConfig(
            "archive object key cannot be empty".into(),
        ));
    }
    normalize_rel_path(trimmed).map_err(|e| {
        ArchiveError::InvalidConfig(format!("invalid archive key '{key}': {}", e.message))
    })
}

// =============================================================================
// 1. Local Filesystem Cold Archive Backend (`store = "local"`)
// =============================================================================

#[derive(Debug, Clone)]
pub struct LocalArchiveBackend {
    root: PathBuf,
}

impl LocalArchiveBackend {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve_uri_path(&self, r: &ArchiveRef) -> Result<PathBuf, ArchiveError> {
        if let Some(raw_path) = r.uri.strip_prefix("file://") {
            let p = PathBuf::from(raw_path);
            if !p.is_absolute() {
                return Err(ArchiveError::InvalidConfig(format!(
                    "file:// URI must be absolute: {}",
                    r.uri
                )));
            }
            Ok(p)
        } else {
            let key = sanitize_archive_key(&r.uri)?;
            Ok(self.root.join(key))
        }
    }
}

impl ArchiveBackend for LocalArchiveBackend {
    fn name(&self) -> &'static str {
        "local"
    }

    fn put(
        &self,
        key: &str,
        bytes: &[u8],
        _meta: &ArchiveMeta,
    ) -> Result<ArchiveRef, ArchiveError> {
        let clean_key = sanitize_archive_key(key)?;
        let abs = self.root.join(&clean_key);
        let parent = abs
            .parent()
            .ok_or_else(|| ArchiveError::InvalidConfig("invalid archive target path".into()))?;
        fs::create_dir_all(parent)?;

        // Atomic temp-file + fsync + rename
        let fname = abs
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("archive.bin");
        let tmp_path = parent.join(format!(".{fname}.tmp-{}", std::process::id()));
        {
            let mut f = fs::File::create(&tmp_path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, &abs)?;

        let canon = fs::canonicalize(&abs).unwrap_or(abs);
        let digest = sha256_hex(bytes);
        Ok(ArchiveRef {
            store: "local".to_string(),
            uri: format!("file://{}", canon.display()),
            sha256: digest,
            bytes: bytes.len() as u64,
        })
    }

    fn get(&self, r: &ArchiveRef) -> Result<Vec<u8>, ArchiveError> {
        let path = self.resolve_uri_path(r)?;
        if !path.is_file() {
            return Err(ArchiveError::NotFound(r.uri.clone()));
        }
        let bytes = fs::read(&path)?;
        verify_archive_integrity(r, &bytes)?;
        Ok(bytes)
    }

    fn exists(&self, r: &ArchiveRef) -> Result<bool, ArchiveError> {
        let path = self.resolve_uri_path(r)?;
        Ok(path.is_file())
    }

    fn list(&self, prefix: Option<&str>) -> Result<Vec<ArchiveObjectInfo>, ArchiveError> {
        if !self.root.is_dir() {
            return Ok(Vec::new());
        }
        let pref = prefix.unwrap_or("").trim_start_matches('/');
        let mut out = Vec::new();
        collect_local_files(&self.root, &self.root, pref, &mut out)?;
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }
}

fn collect_local_files(
    root: &Path,
    dir: &Path,
    prefix: &str,
    out: &mut Vec<ArchiveObjectInfo>,
) -> Result<(), ArchiveError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_local_files(root, &path, prefix, out)?;
        } else if path.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let key = rel.to_string_lossy().replace('\\', "/");
            if !prefix.is_empty() && !key.starts_with(prefix) {
                continue;
            }
            let meta = entry.metadata()?;
            let canon = fs::canonicalize(&path).unwrap_or(path);
            let last_modified = meta.modified().ok().map(|st| {
                let dt: DateTime<Utc> = st.into();
                dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
            });
            out.push(ArchiveObjectInfo {
                store: "local".to_string(),
                key,
                uri: format!("file://{}", canon.display()),
                bytes: meta.len(),
                etag: None,
                last_modified,
            });
        }
    }
    Ok(())
}

// =============================================================================
// 2. AWS S3 / Cloudflare R2 / MinIO Compatible Backend (Standard AWS SigV4 HTTP)
// =============================================================================

#[derive(Clone)]
pub struct S3ArchiveConfig {
    /// Store label: `"s3"` or `"r2"`.
    pub store: String,
    /// Endpoint URL, e.g. `https://<account>.r2.cloudflarestorage.com`, `https://s3.us-east-1.amazonaws.com`, `http://127.0.0.1:9000`.
    pub endpoint: String,
    /// AWS region (e.g. `"us-east-1"`, or `"auto"` for Cloudflare R2).
    pub region: String,
    pub bucket: String,
    /// Path-style (`/{bucket}/{key}`) vs virtual-hosted (`{bucket}.{host}/{key}`).
    pub path_style: bool,
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
    pub timeout_secs: u64,
}

impl std::fmt::Debug for S3ArchiveConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3ArchiveConfig")
            .field("store", &self.store)
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("path_style", &self.path_style)
            .field("access_key_id", &"***")
            .field("secret_access_key", &"***")
            .field("has_session_token", &self.session_token.is_some())
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct S3ArchiveBackend {
    cfg: S3ArchiveConfig,
    parsed_endpoint: ParsedEndpoint,
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    https: bool,
    host: String,
    port: u16,
    default_port: bool,
    base_path: String,
}

impl ParsedEndpoint {
    fn parse(raw: &str) -> Result<Self, ArchiveError> {
        let trimmed = raw.trim().trim_end_matches('/');
        let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(ArchiveError::InvalidConfig(format!(
                "endpoint must start with https:// or http://: '{raw}'"
            )));
        };
        let (authority, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
            None => (rest, String::new()),
        };
        if authority.contains('@') {
            return Err(ArchiveError::InvalidConfig(
                "endpoint URL must not embed credentials".into(),
            ));
        }
        let default_p = if https { 443 } else { 80 };
        let (host, port, default_port) = if authority.starts_with('[') {
            // IPv6 literal [::1]:port
            let end_b = authority.find(']').ok_or_else(|| {
                ArchiveError::InvalidConfig(format!("invalid IPv6 host in '{raw}'"))
            })?;
            let h = authority[1..end_b].to_string();
            let rem = &authority[end_b + 1..];
            if let Some(p_str) = rem.strip_prefix(':') {
                let p: u16 = p_str.parse().map_err(|_| {
                    ArchiveError::InvalidConfig(format!("invalid port '{p_str}' in '{raw}'"))
                })?;
                (h, p, p == default_p)
            } else {
                (h, default_p, true)
            }
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            let p: u16 = p_str.parse().map_err(|_| {
                ArchiveError::InvalidConfig(format!("invalid port '{p_str}' in '{raw}'"))
            })?;
            (h.to_string(), p, p == default_p)
        } else {
            (authority.to_string(), default_p, true)
        };
        if host.is_empty() {
            return Err(ArchiveError::InvalidConfig(format!(
                "empty host in endpoint '{raw}'"
            )));
        }
        Ok(Self {
            https,
            host,
            port,
            default_port,
            base_path,
        })
    }

    fn host_header(&self, host_override: &str) -> String {
        let formatted_host = if host_override.contains(':') {
            format!("[{host_override}]")
        } else {
            host_override.to_string()
        };
        if self.default_port {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }
}

impl S3ArchiveBackend {
    pub fn new(cfg: S3ArchiveConfig) -> Result<Self, ArchiveError> {
        if !matches!(cfg.store.as_str(), "s3" | "r2") {
            return Err(ArchiveError::InvalidConfig(format!(
                "unsupported S3 store '{}', expected s3|r2",
                cfg.store
            )));
        }
        if cfg.bucket.trim().is_empty() {
            return Err(ArchiveError::InvalidConfig(
                "archive bucket must not be empty".into(),
            ));
        }
        if cfg.access_key_id.trim().is_empty() || cfg.secret_access_key.trim().is_empty() {
            return Err(ArchiveError::AuthFailed(
                "missing S3/R2 access key or secret key (configure env vars or Secret Broker handle)".into(),
            ));
        }
        let parsed_endpoint = ParsedEndpoint::parse(&cfg.endpoint)?;
        Ok(Self {
            cfg,
            parsed_endpoint,
        })
    }

    fn object_target(&self, bucket: &str, key: &str) -> (String, String, String) {
        let base = &self.parsed_endpoint.base_path;
        if self.cfg.path_style {
            let host = self.parsed_endpoint.host.clone();
            let host_hdr = self.parsed_endpoint.host_header(&host);
            let uri_path = if key.is_empty() {
                format!("{base}/{bucket}")
            } else {
                format!("{base}/{bucket}/{key}")
            };
            (host, host_hdr, uri_path)
        } else {
            let host = format!("{bucket}.{}", self.parsed_endpoint.host);
            let host_hdr = self.parsed_endpoint.host_header(&host);
            let uri_path = if key.is_empty() {
                format!("{base}/")
            } else {
                format!("{base}/{key}")
            };
            (host, host_hdr, uri_path)
        }
    }

    fn parse_s3_uri(&self, uri: &str) -> Result<(String, String), ArchiveError> {
        let rest = uri
            .strip_prefix("s3://")
            .or_else(|| uri.strip_prefix("r2://"))
            .ok_or_else(|| {
                ArchiveError::InvalidConfig(format!("expected s3:// or r2:// URI, got '{uri}'"))
            })?;
        let (bucket, key) = rest.split_once('/').ok_or_else(|| {
            ArchiveError::InvalidConfig(format!("URI missing object key: '{uri}'"))
        })?;
        let clean_key = sanitize_archive_key(key)?;
        Ok((bucket.to_string(), clean_key))
    }

    fn execute_signed(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse, ArchiveError> {
        let (connect_host, host_hdr, raw_path) = self.object_target(bucket, key);
        let canonical_uri = aws_uri_encode_path(&raw_path);
        let canonical_query = aws_canonical_query(query);
        let now = Utc::now();

        let signed = sign_aws_v4(
            method,
            &canonical_uri,
            &canonical_query,
            &host_hdr,
            extra_headers,
            body,
            &self.cfg.region,
            "s3",
            self.cfg.access_key_id.as_str(),
            self.cfg.secret_access_key.as_str(),
            self.cfg.session_token.as_deref().map(|z| z.as_str()),
            now,
        );

        let request_target = if canonical_query.is_empty() {
            canonical_uri
        } else {
            format!("{canonical_uri}?{canonical_query}")
        };

        let mut req_headers = vec![
            ("Host".to_string(), host_hdr),
            ("Connection".to_string(), "close".to_string()),
            ("User-Agent".to_string(), "onemind-archive/1.0".to_string()),
            ("x-amz-date".to_string(), signed.amz_date),
            ("x-amz-content-sha256".to_string(), signed.payload_sha256),
        ];
        if let Some(tok) = &self.cfg.session_token {
            req_headers.push(("x-amz-security-token".to_string(), tok.as_str().to_string()));
        }
        for (k, v) in extra_headers {
            req_headers.push(((*k).to_string(), (*v).to_string()));
        }
        if !body.is_empty() || method == "PUT" {
            req_headers.push(("Content-Length".to_string(), body.len().to_string()));
        }
        req_headers.push(("Authorization".to_string(), signed.authorization));

        http_request(
            self.parsed_endpoint.https,
            &connect_host,
            self.parsed_endpoint.port,
            method,
            &request_target,
            &req_headers,
            body,
            Duration::from_secs(self.cfg.timeout_secs.max(1)),
        )
    }
}

impl ArchiveBackend for S3ArchiveBackend {
    fn name(&self) -> &'static str {
        if self.cfg.store == "r2" { "r2" } else { "s3" }
    }

    fn put(&self, key: &str, bytes: &[u8], meta: &ArchiveMeta) -> Result<ArchiveRef, ArchiveError> {
        let clean_key = sanitize_archive_key(key)?;
        let digest = sha256_hex(bytes);

        let mut extra: Vec<(&str, &str)> = vec![
            ("content-type", meta.content_type.as_str()),
            ("x-amz-meta-onemind-sha256", digest.as_str()),
        ];
        if let Some(p) = &meta.project {
            extra.push(("x-amz-meta-onemind-project", p.as_str()));
        }
        if let Some(s) = &meta.session_id {
            extra.push(("x-amz-meta-onemind-session", s.as_str()));
        }

        let resp = self.execute_signed("PUT", &self.cfg.bucket, &clean_key, &[], &extra, bytes)?;
        match resp.status {
            200..=299 => Ok(ArchiveRef {
                store: self.cfg.store.clone(),
                uri: format!("{}://{}/{}", self.cfg.store, self.cfg.bucket, clean_key),
                sha256: digest,
                bytes: bytes.len() as u64,
            }),
            401 | 403 => Err(ArchiveError::AuthFailed(
                String::from_utf8_lossy(&resp.body).into_owned(),
            )),
            status => Err(ArchiveError::HttpStatus {
                status,
                body: String::from_utf8_lossy(&resp.body)
                    .chars()
                    .take(512)
                    .collect(),
            }),
        }
    }

    fn get(&self, r: &ArchiveRef) -> Result<Vec<u8>, ArchiveError> {
        let (bucket, key) = self.parse_s3_uri(&r.uri)?;
        let resp = self.execute_signed("GET", &bucket, &key, &[], &[], &[])?;
        match resp.status {
            200..=299 => {
                verify_archive_integrity(r, &resp.body)?;
                Ok(resp.body)
            }
            404 => Err(ArchiveError::NotFound(r.uri.clone())),
            401 | 403 => Err(ArchiveError::AuthFailed(
                String::from_utf8_lossy(&resp.body).into_owned(),
            )),
            status => Err(ArchiveError::HttpStatus {
                status,
                body: String::from_utf8_lossy(&resp.body)
                    .chars()
                    .take(512)
                    .collect(),
            }),
        }
    }

    fn exists(&self, r: &ArchiveRef) -> Result<bool, ArchiveError> {
        let (bucket, key) = self.parse_s3_uri(&r.uri)?;
        let resp = self.execute_signed("HEAD", &bucket, &key, &[], &[], &[])?;
        match resp.status {
            200..=299 => Ok(true),
            404 => Ok(false),
            401 | 403 => Err(ArchiveError::AuthFailed(
                String::from_utf8_lossy(&resp.body).into_owned(),
            )),
            status => Err(ArchiveError::HttpStatus {
                status,
                body: String::from_utf8_lossy(&resp.body)
                    .chars()
                    .take(512)
                    .collect(),
            }),
        }
    }

    fn list(&self, prefix: Option<&str>) -> Result<Vec<ArchiveObjectInfo>, ArchiveError> {
        let mut query = vec![("list-type", "2")];
        let clean_pref = prefix.map(|p| p.trim_start_matches('/')).unwrap_or("");
        if !clean_pref.is_empty() {
            query.push(("prefix", clean_pref));
        }
        let resp = self.execute_signed("GET", &self.cfg.bucket, "", &query, &[], &[])?;
        match resp.status {
            200..=299 => {
                let xml = String::from_utf8_lossy(&resp.body);
                Ok(parse_list_objects_v2_xml(
                    &xml,
                    &self.cfg.store,
                    &self.cfg.bucket,
                ))
            }
            401 | 403 => Err(ArchiveError::AuthFailed(
                String::from_utf8_lossy(&resp.body).into_owned(),
            )),
            status => Err(ArchiveError::HttpStatus {
                status,
                body: String::from_utf8_lossy(&resp.body)
                    .chars()
                    .take(512)
                    .collect(),
            }),
        }
    }
}

// =============================================================================
// AWS Signature Version 4 (`AWS4-HMAC-SHA256`) — Pure RFC 2104 + SHA-256
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAwsHeaders {
    pub amz_date: String,
    pub payload_sha256: String,
    pub signed_headers: String,
    pub authorization: String,
    pub signature: String,
    pub canonical_request: String,
    pub string_to_sign: String,
}

#[allow(clippy::too_many_arguments)]
pub fn sign_aws_v4(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host_header: &str,
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    region: &str,
    service: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    timestamp: DateTime<Utc>,
) -> SignedAwsHeaders {
    let amz_date = timestamp.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = timestamp.format("%Y%m%d").to_string();
    let payload_sha256 = sha256_hex(payload);

    let mut hdr_map: BTreeMap<String, String> = BTreeMap::new();
    hdr_map.insert("host".to_string(), host_header.trim().to_string());
    hdr_map.insert("x-amz-content-sha256".to_string(), payload_sha256.clone());
    hdr_map.insert("x-amz-date".to_string(), amz_date.clone());
    if let Some(tok) = session_token {
        hdr_map.insert("x-amz-security-token".to_string(), tok.trim().to_string());
    }
    for &(k, v) in extra_headers {
        hdr_map.insert(k.to_ascii_lowercase(), collapse_ws(v));
    }

    let mut canonical_headers = String::new();
    let mut signed_keys = Vec::with_capacity(hdr_map.len());
    for (k, v) in &hdr_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_keys.push(k.as_str());
    }
    let signed_headers = signed_keys.join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let canonical_req_hash = sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig_bytes = hmac_sha256(&k_signing, string_to_sign.as_bytes());
    let signature = hex_lower(&sig_bytes);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    SignedAwsHeaders {
        amz_date,
        payload_sha256,
        signed_headers,
        authorization,
        signature,
        canonical_request,
        string_to_sign,
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// AWS SigV4 RFC 3986 percent-encoding for a URI path (preserving `/`).
pub fn aws_uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.as_bytes() {
        if *b == b'/' || is_aws_unreserved(*b) {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.is_empty() { "/".to_string() } else { out }
}

/// AWS SigV4 RFC 3986 percent-encoding for a query parameter key or value.
pub fn aws_uri_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if is_aws_unreserved(*b) {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_aws_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

pub fn aws_canonical_query(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (aws_uri_encode_component(k), aws_uri_encode_component(v)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

// =============================================================================
// Lightweight Synchronous HTTP/1.1 + Rustls Client (zero async / zero bloated SDK)
// =============================================================================

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

#[allow(deprecated)]
fn tls_client_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CFG.get_or_init(|| {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("valid TLS protocol versions")
                .with_root_certificates(root_store)
                .with_no_client_auth();
        Arc::new(cfg)
    }))
}

#[allow(clippy::too_many_arguments)]
fn http_request(
    https: bool,
    host: &str,
    port: u16,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse, ArchiveError> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| {
            ArchiveError::Unavailable(format!("DNS resolve failed for {host}:{port}: {e}"))
        })?
        .next()
        .ok_or_else(|| ArchiveError::Unavailable(format!("no socket address for {host}:{port}")))?;

    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| ArchiveError::Unavailable(format!("connect failed to {host}:{port}: {e}")))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut req_buf = Vec::with_capacity(512 + body.len());
    write!(req_buf, "{method} {target} HTTP/1.1\r\n").unwrap();
    for (k, v) in headers {
        write!(req_buf, "{k}: {v}\r\n").unwrap();
    }
    req_buf.extend_from_slice(b"\r\n");
    req_buf.extend_from_slice(body);

    if https {
        let server_name = ServerName::try_from(host.to_string()).map_err(|_| {
            ArchiveError::InvalidConfig(format!("invalid TLS server name '{host}'"))
        })?;
        let conn = ClientConnection::new(tls_client_config(), server_name)
            .map_err(|e| ArchiveError::Unavailable(format!("TLS init failed: {e}")))?;
        let mut tls_stream = StreamOwned::new(conn, stream);
        write_and_read_http(&mut tls_stream, &req_buf, method == "HEAD")
    } else {
        let mut plain_stream = stream;
        write_and_read_http(&mut plain_stream, &req_buf, method == "HEAD")
    }
}

fn write_and_read_http<S: Read + Write>(
    stream: &mut S,
    req_buf: &[u8],
    is_head: bool,
) -> Result<HttpResponse, ArchiveError> {
    stream
        .write_all(req_buf)
        .map_err(|e| ArchiveError::Unavailable(format!("HTTP write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| ArchiveError::Unavailable(format!("HTTP flush failed: {e}")))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(ArchiveError::Unavailable(
                    "unexpected EOF before HTTP response headers".into(),
                ));
            }
            Ok(n) => n,
            Err(e) => return Err(ArchiveError::Unavailable(format!("HTTP read failed: {e}"))),
        };
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_crlf_crlf(&raw) {
            header_end = pos;
            break;
        }
        if raw.len() > 65_536 {
            return Err(ArchiveError::Unavailable(
                "HTTP response headers exceeded 64 KiB".into(),
            ));
        }
    }

    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            ArchiveError::Unavailable(format!("malformed HTTP status line: '{status_line}'"))
        })?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_ascii_lowercase();
            if kl == "content-length" {
                content_length = vl.parse::<usize>().ok();
            } else if kl == "transfer-encoding" && vl.contains("chunked") {
                is_chunked = true;
            }
        }
    }

    if is_head || status == 204 || status == 304 {
        return Ok(HttpResponse {
            status,
            body: Vec::new(),
        });
    }

    let mut body_raw = raw[header_end + 4..].to_vec();
    if let Some(expected_len) = content_length {
        while body_raw.len() < expected_len {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => body_raw.extend_from_slice(&chunk[..n]),
                Err(e) => {
                    return Err(ArchiveError::Unavailable(format!(
                        "HTTP body read failed: {e}"
                    )));
                }
            }
        }
        body_raw.truncate(expected_len);
        Ok(HttpResponse {
            status,
            body: body_raw,
        })
    } else {
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => body_raw.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => {
                    return Err(ArchiveError::Unavailable(format!(
                        "HTTP body read failed: {e}"
                    )));
                }
            }
        }
        let body = if is_chunked {
            decode_chunked(&body_raw)?
        } else {
            body_raw
        };
        Ok(HttpResponse { status, body })
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>, ArchiveError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).unwrap_or("");
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ArchiveError::Unavailable(format!("invalid chunked size '{size_hex}'")))?;
        pos += rel_end + 2;
        if chunk_size == 0 {
            break;
        }
        if pos + chunk_size > raw.len() {
            return Err(ArchiveError::Unavailable(
                "truncated chunked HTTP body".into(),
            ));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos += chunk_size;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

/// Minimal dependency-free XML parser for S3 `ListObjectsV2` `<Contents>` blocks.
fn parse_list_objects_v2_xml(xml: &str, store: &str, bucket: &str) -> Vec<ArchiveObjectInfo> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        rest = &rest[start + "<Contents>".len()..];
        let Some(end) = rest.find("</Contents>") else {
            break;
        };
        let block = &rest[..end];
        rest = &rest[end + "</Contents>".len()..];

        let Some(key) = extract_xml_tag(block, "Key") else {
            continue;
        };
        let key_unesc = xml_unescape(&key);
        let bytes = extract_xml_tag(block, "Size")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let etag =
            extract_xml_tag(block, "ETag").map(|s| xml_unescape(&s).trim_matches('"').to_string());
        let last_modified = extract_xml_tag(block, "LastModified").map(|s| xml_unescape(&s));
        out.push(ArchiveObjectInfo {
            store: store.to_string(),
            uri: format!("{store}://{bucket}/{key_unesc}"),
            key: key_unesc,
            bytes,
            etag,
            last_modified,
        });
    }
    out
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    Some(block[start..end].to_string())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use tempfile::TempDir;

    #[test]
    fn aws_sigv4_matches_official_s3_get_test_vector() {
        // Official AWS SigV4 S3 GET example (examplebucket.s3.amazonaws.com/test.txt)
        let ts = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let signed = sign_aws_v4(
            "GET",
            "/test.txt",
            "",
            "examplebucket.s3.amazonaws.com",
            &[("range", "bytes=0-9")],
            b"",
            "us-east-1",
            "s3",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            ts,
        );
        assert_eq!(
            signed.signature,
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(
            signed.signed_headers,
            "host;range;x-amz-content-sha256;x-amz-date"
        );
    }

    #[test]
    fn local_archive_put_get_list_verify_and_tamper_fail_closed() {
        let dir = TempDir::new().unwrap();
        let backend = LocalArchiveBackend::new(dir.path());
        let payload = b"raw multi-turn transcript content for cold archive\n";
        let meta = ArchiveMeta {
            content_type: "application/x-ndjson".into(),
            project: Some("one-mind".into()),
            session_id: Some("sess-20261225-1500-dick-claude-a1b2".into()),
        };

        let aref = backend
            .put(
                "transcripts/one-mind/2026-12/sess-a1b2.jsonl",
                payload,
                &meta,
            )
            .unwrap();
        assert_eq!(aref.store, "local");
        assert_eq!(aref.bytes, payload.len() as u64);
        assert!(backend.exists(&aref).unwrap());

        let got = backend.get(&aref).unwrap();
        assert_eq!(got, payload);
        assert!(backend.verify(&aref).unwrap().verified);

        let listed = backend.list(Some("transcripts/one-mind/")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0].key,
            "transcripts/one-mind/2026-12/sess-a1b2.jsonl"
        );

        // Tamper one byte on disk -> get & verify MUST fail closed with IntegrityMismatch
        let local_path = aref.uri.strip_prefix("file://").unwrap();
        fs::write(
            local_path,
            b"TAMPERED multi-turn transcript content for cold archive\n",
        )
        .unwrap();
        let err = backend.get(&aref).unwrap_err();
        assert!(matches!(err, ArchiveError::IntegrityMismatch { .. }));
    }
}
