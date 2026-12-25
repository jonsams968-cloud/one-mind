use chrono::{DateTime, NaiveDateTime, Utc};
use mind_a2a::{encode_public_key_b64url, generate_ed25519_keypair, sign_jcs_record};
use mind_cli::engine::{OneMindEngine, init_vault_dir};
use mind_core::config::parse_config;
use mind_core::error::ErrorCode;
use mind_sync::{aws_canonical_query, aws_uri_encode_path, sign_aws_v4};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use tempfile::TempDir;

fn run_git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

// =============================================================================
// Minimal In-Process Mock S3/R2 HTTP Server with Real AWS SigV4 Verification
// =============================================================================

struct MockS3Server {
    addr: String,
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    sigv4_verified_count: Arc<Mutex<usize>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockS3Server {
    fn start(access_key: &str, secret_key: &str, region: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let sig_count = Arc::new(Mutex::new(0usize));
        let stop = Arc::new(AtomicBool::new(false));

        let obj_c = Arc::clone(&objects);
        let sig_c = Arc::clone(&sig_count);
        let stop_c = Arc::clone(&stop);
        let ak = access_key.to_string();
        let sk = secret_key.to_string();
        let reg = region.to_string();

        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        handle_mock_s3_conn(&mut stream, &obj_c, &sig_c, &ak, &sk, &reg);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            objects,
            sigv4_verified_count: sig_count,
            stop,
            handle: Some(handle),
        }
    }

    fn endpoint(&self) -> &str {
        &self.addr
    }

    fn tamper_object(&self, bucket: &str, key: &str, new_bytes: Vec<u8>) {
        let full = format!("{bucket}/{key}");
        self.objects.lock().unwrap().insert(full, new_bytes);
    }

    fn verified_requests(&self) -> usize {
        *self.sigv4_verified_count.lock().unwrap()
    }
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_mock_s3_conn(
    stream: &mut std::net::TcpStream,
    objects: &Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    sig_count: &Arc<Mutex<usize>>,
    expected_ak: &str,
    expected_sk: &str,
    expected_region: &str,
) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let header_end;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos;
                    break;
                }
            }
            Err(_) => return,
        }
    }

    let hdr_text = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = hdr_text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let target = req_parts.next().unwrap_or("/");

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    body.truncate(content_len);

    // Independently verify real AWS Signature V4!
    if !verify_mock_sigv4(
        method,
        target,
        &headers,
        &body,
        expected_ak,
        expected_sk,
        expected_region,
    ) {
        send_http_resp(
            stream,
            403,
            "Forbidden",
            "text/plain",
            b"SignatureDoesNotMatch",
        );
        return;
    }
    *sig_count.lock().unwrap() += 1;

    let (path_raw, query_raw) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let clean_path = path_raw.trim_start_matches('/');

    // ListObjectsV2: GET /{bucket}?list-type=2[&prefix=...]
    if method == "GET" && query_raw.contains("list-type=2") {
        let bucket = clean_path.trim_end_matches('/');
        let prefix = query_raw
            .split('&')
            .find_map(|kv| kv.strip_prefix("prefix="))
            .map(percent_decode)
            .unwrap_or_default();
        let store = objects.lock().unwrap();
        let bucket_prefix = format!("{bucket}/");
        let mut xml = String::from(r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>"#);
        for (full_key, data) in store.iter() {
            if let Some(obj_key) = full_key.strip_prefix(&bucket_prefix)
                && obj_key.starts_with(&prefix)
            {
                xml.push_str(&format!(
                    "<Contents><Key>{obj_key}</Key><Size>{}</Size><LastModified>2026-12-25T15:30:00Z</LastModified></Contents>",
                    data.len()
                ));
            }
        }
        xml.push_str("</ListBucketResult>");
        send_http_resp(stream, 200, "OK", "application/xml", xml.as_bytes());
        return;
    }

    match method {
        "PUT" => {
            objects.lock().unwrap().insert(clean_path.to_string(), body);
            send_http_resp(stream, 200, "OK", "text/plain", b"");
        }
        "GET" => {
            let store = objects.lock().unwrap();
            if let Some(data) = store.get(clean_path) {
                send_http_resp(stream, 200, "OK", "application/octet-stream", data);
            } else {
                send_http_resp(stream, 404, "Not Found", "text/plain", b"NoSuchKey");
            }
        }
        "HEAD" => {
            let store = objects.lock().unwrap();
            if let Some(data) = store.get(clean_path) {
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            } else {
                let resp =
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }
        _ => {
            send_http_resp(stream, 405, "Method Not Allowed", "text/plain", b"");
        }
    }
}

fn verify_mock_sigv4(
    method: &str,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    expected_ak: &str,
    expected_sk: &str,
    expected_region: &str,
) -> bool {
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256 ") else {
        return false;
    };
    let mut cred = "";
    let mut signed_hdrs = "";
    let mut got_sig = "";
    for part in rest.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("Credential=") {
            cred = v;
        } else if let Some(v) = p.strip_prefix("SignedHeaders=") {
            signed_hdrs = v;
        } else if let Some(v) = p.strip_prefix("Signature=") {
            got_sig = v;
        }
    }
    if !cred.starts_with(&format!("{expected_ak}/")) {
        return false;
    }
    let Some(amz_date) = headers.get("x-amz-date") else {
        return false;
    };
    let Ok(naive) = NaiveDateTime::parse_from_str(amz_date, "%Y%m%dT%H%M%SZ") else {
        return false;
    };
    let ts = DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc);
    let Some(host) = headers.get("host") else {
        return false;
    };

    let (path_raw, query_raw) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let canonical_uri = aws_uri_encode_path(&percent_decode(path_raw));
    let query_pairs: Vec<(String, String)> = if query_raw.is_empty() {
        Vec::new()
    } else {
        query_raw
            .split('&')
            .map(|kv| {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                (percent_decode(k), percent_decode(v))
            })
            .collect()
    };
    let query_refs: Vec<(&str, &str)> = query_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let canonical_query = aws_canonical_query(&query_refs);

    let mut extra: Vec<(&str, &str)> = Vec::new();
    for h in signed_hdrs.split(';') {
        if matches!(
            h,
            "host" | "x-amz-date" | "x-amz-content-sha256" | "x-amz-security-token"
        ) {
            continue;
        }
        if let Some(v) = headers.get(h) {
            extra.push((h, v.as_str()));
        }
    }

    let expected = sign_aws_v4(
        method,
        &canonical_uri,
        &canonical_query,
        host,
        &extra,
        body,
        expected_region,
        "s3",
        expected_ak,
        expected_sk,
        headers.get("x-amz-security-token").map(String::as_str),
        ts,
    );
    expected.signature == got_sig
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn send_http_resp(
    stream: &mut std::net::TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

// =============================================================================
// M3 Test 1: Local Hybrid Vector Search (RRF), Rebuild, Security & Federation
// =============================================================================

#[test]
fn test_m3_01_hybrid_vector_search_rebuild_privacy_and_federation() {
    let tmp = TempDir::new().unwrap();
    let v_personal = tmp.path().join("v-personal");
    let v_team = tmp.path().join("v-team");
    let v_proj = tmp.path().join("v-proj");
    init_vault_dir(&v_personal, "personal", "main", None, "dick").unwrap();
    init_vault_dir(&v_team, "team", "main", None, "dick").unwrap();
    init_vault_dir(&v_proj, "proj-one-mind", "main", None, "dick").unwrap();

    // 1. Write English note about S3/R2 archive in team vault
    fs::write(
        v_team.join("knowledge/cold-archive.md"),
        "---\nschema_version: 1\nid: know-cold-archive\ntype: knowledge\ntitle: Cloudflare R2 Cold Storage Design\nstatus: active\nproject: one-mind\ncreated_at: 2026-12-21T09:00:00Z\nupdated_at: 2026-12-21T09:00:00Z\nrevision: 1\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: [r2, archive]\nslug: cold-archive\nsummary: Offload large raw transcripts to S3 compatible object bucket with SHA-256 checksums.\nconfidence: high\nsources: []\n---\n\nKeep the main Git repository fast by moving raw transcripts to cold storage.\n",
    )
    .unwrap();

    // 2. Same ID in personal (lower prio) AND proj-one-mind (higher prio) to verify priority arbitration!
    fs::write(
        v_personal.join("knowledge/shared-policy.md"),
        "---\nschema_version: 1\nid: know-shared-policy\ntype: knowledge\ntitle: Personal Credential Guard Draft\nstatus: active\nproject: one-mind\ncreated_at: 2026-12-21T09:00:00Z\nupdated_at: 2026-12-21T09:00:00Z\nrevision: 1\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: [security]\nslug: shared-policy\nsummary: Personal copy of credential redaction rules.\nconfidence: medium\nsources: []\n---\n\nPersonal password protection draft.\n",
    )
    .unwrap();
    fs::write(
        v_proj.join("knowledge/shared-policy.md"),
        "---\nschema_version: 1\nid: know-shared-policy\ntype: knowledge\ntitle: Project Zero-Exposure Credential Broker\nstatus: active\nproject: one-mind\ncreated_at: 2026-12-21T09:00:00Z\nupdated_at: 2026-12-21T09:05:00Z\nrevision: 2\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: [security, sops]\nslug: shared-policy\nsummary: Authoritative project SOPS+age secret redaction broker.\nconfidence: high\nsources: []\n---\n\nZero-exposure secret broker with streaming stdout redaction.\n",
    )
    .unwrap();

    // 3. Superseded note MUST be filtered out by default
    fs::write(
        v_team.join("knowledge/old-archive.md"),
        "---\nschema_version: 1\nid: know-old-archive\ntype: knowledge\ntitle: Deprecated Backup Approach\nstatus: superseded\nproject: one-mind\ncreated_at: 2026-12-20T09:00:00Z\nupdated_at: 2026-12-21T08:00:00Z\nrevision: 2\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: [backup]\nslug: old-archive\nsummary: Old backup plan replaced by cold archive.\nconfidence: low\nsources: []\nsuperseded_by: know-cold-archive\nsuperseded_at: 2026-12-21T09:00:00Z\n---\n\nObsolete backup method.\n",
    )
    .unwrap();

    // 4. Restricted private/** and secrets/** files MUST NEVER be indexed or recalled!
    fs::create_dir_all(v_personal.join("private")).unwrap();
    fs::create_dir_all(v_team.join("secrets")).unwrap();
    fs::write(
        v_personal.join("private/secret-backup.md"),
        "Private diary about 对象存储冷归档备份 and 凭据防泄露\n",
    )
    .unwrap();
    fs::write(
        v_team.join("secrets/r2-creds.enc.yaml"),
        "handle: secret://team/r2-creds\npurpose: 对象存储冷归档备份 S3 credentials\nowner: dick\nrotated_at: 2026-12-25T10:00:00Z\nformat: env\ndata:\n  AWS_ACCESS_KEY_ID: ENC[AES256_GCM,data:x,iv:y,tag:z,type:str]\n",
    )
    .unwrap();

    let cfg_toml = format!(
        r#"
version = 1
[general]
actor = "dick"

[embedding]
provider = "local"
dimensions = 256
rrf_k = 60

[[vaults]]
name = "personal"
kind = "personal"
path = "{}"
backend = "none"
read = ["**"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
deny = ["private/**"]

[[vaults]]
name = "team"
kind = "team"
path = "{}"
backend = "none"
read = ["**"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
deny = ["private/**"]

[[vaults]]
name = "proj-one-mind"
kind = "project"
path = "{}"
backend = "none"
projects = ["one-mind"]
read = ["**"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
deny = ["private/**"]
"#,
        v_personal.display(),
        v_team.display(),
        v_proj.display(),
    );
    let cfg = parse_config(&cfg_toml, None).unwrap();
    let mut engine = OneMindEngine::new(cfg.clone());

    // A. Cross-lingual Chinese query against English note (ZERO overlapping literal characters!)
    let hyb = engine.call_tool(
        "mind_search",
        &json!({
            "query": "冷热分离的对象存储备份方案",
            "mode": "hybrid",
            "limit": 10
        }),
    );
    assert_eq!(hyb["ok"], true);
    let results = hyb["data"]["results"].as_array().unwrap();
    assert!(
        !results.is_empty(),
        "expected semantic recall in hybrid mode"
    );
    assert_eq!(results[0]["id"], "know-cold-archive");
    // Superseded, private/**, and secrets/** MUST NOT appear
    for r in results {
        assert_ne!(r["id"], "know-old-archive");
        assert!(!r["path"].as_str().unwrap().starts_with("private/"));
        assert!(!r["path"].as_str().unwrap().starts_with("secrets/"));
    }

    // B. Multi-vault priority arbitration (`project > personal`) in `vector` mode
    let vec_res = engine.call_tool(
        "mind_search",
        &json!({
            "query": "防止明文凭据泄露和密钥脱敏",
            "mode": "vector",
            "limit": 10
        }),
    );
    assert_eq!(vec_res["ok"], true);
    let vresults = vec_res["data"]["results"].as_array().unwrap();
    assert_eq!(vresults[0]["id"], "know-shared-policy");
    assert_eq!(vresults[0]["vault"], "proj-one-mind");
    assert!(
        vec_res["meta"]["shadowed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["vault"] == "personal")
    );

    // C. Delete `.onemind/index.db` in all vaults and verify automatic rebuild produces consistent recall
    for v in [&v_personal, &v_team, &v_proj] {
        let db = v.join(".onemind/index.db");
        assert!(db.is_file());
        fs::remove_file(&db).unwrap();
    }
    let mut engine2 = OneMindEngine::new(cfg);
    let hyb2 = engine2.call_tool(
        "mind_search",
        &json!({
            "query": "冷热分离的对象存储备份方案",
            "mode": "hybrid",
            "limit": 10
        }),
    );
    assert_eq!(hyb2["ok"], true);
    assert_eq!(hyb2["data"]["results"][0]["id"], "know-cold-archive");
}

// =============================================================================
// M3 Test 2: S3/R2 Cold Archive (SigV4 Mock Server, transcript_ref, Tamper, Offline, Secret Guard)
// =============================================================================

#[test]
fn test_m3_02_s3_r2_cold_archive_sigv4_mock_server_and_security() {
    let bin = env!("CARGO_BIN_EXE_onemind");
    let tmp = TempDir::new().unwrap();

    // Start real HTTP mock S3/R2 server verifying AWS SigV4 signatures on every request!
    let ak = "TESTACCESSKEY0123456";
    let sk = "TestSecretAccessKeyValueForSigV4Verification987654321";
    let mock = MockS3Server::start(ak, sk, "auto");

    let vault_dir = tmp.path().join("team");
    let cfg_path = tmp.path().join("onemind.toml");
    let age_key_path = tmp.path().join("team.age.key");

    // 1. Verify config guard rejects plaintext credentials in onemind.toml!
    let bad_toml = format!(
        r#"
version = 1
[[vaults]]
name = "team"
kind = "team"
path = "{}"
[archive]
default_store = "r2"
access_key_env = "AKIAIOSFODNN7EXAMPLE"
"#,
        vault_dir.display()
    );
    assert_eq!(
        parse_config(&bad_toml, None).unwrap_err().code,
        ErrorCode::EPlaintextSecret
    );

    // 2. Initialize vault & SOPS+age secret zone storing R2 credentials via Secret Broker handle!
    let st = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--actor",
            "dick",
            "init",
            vault_dir.to_str().unwrap(),
            "--name",
            "team",
            "--kind",
            "team",
        ])
        .status()
        .unwrap();
    assert!(st.success());

    let sec_init = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--actor",
            "dick",
            "secret",
            "init",
            "--vault",
            "team",
            "--generate-key",
            age_key_path.to_str().unwrap(),
            "--install-hook",
        ])
        .status()
        .unwrap();
    assert!(sec_init.success());

    let sec_set = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--actor",
            "dick",
            "secret",
            "set",
            "--vault",
            "team",
            "r2-archive",
            "--purpose",
            "Cloudflare R2 cold archive credentials",
            "--kv",
            &format!("ONEMIND_ARCHIVE_ACCESS_KEY_ID={ak}"),
            "--kv",
            &format!("ONEMIND_ARCHIVE_SECRET_ACCESS_KEY={sk}"),
            "--key-file",
            age_key_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(sec_set.success());

    // Append [archive] pointing to mock S3 server + Secret Broker handle (ZERO plaintext creds!)
    let mut cfg_content = fs::read_to_string(&cfg_path).unwrap();
    let local_archive_dir = tmp.path().join("local-cold-archive");
    cfg_content.push_str(&format!(
        r#"
[archive]
default_store = "r2"
local_dir = "{}"
endpoint = "{}"
region = "auto"
bucket = "onemind-cold"
prefix = "transcripts/"
path_style = true
secret_handle = "secret://team/r2-archive"
"#,
        local_archive_dir.display(),
        mock.endpoint()
    ));
    fs::write(&cfg_path, &cfg_content).unwrap();

    // 3. Create a compact Session summary note (< 32 KiB) via engine, and a > 40 KiB raw transcript outside Git
    let mut engine = OneMindEngine::new(parse_config(&cfg_content, None).unwrap());
    let sess_resp = engine.call_tool(
        "mind_log_session",
        &json!({
            "project": "one-mind",
            "vault": "team",
            "user": "dick",
            "model": "claude-opus-4-6",
            "client": "claude-code",
            "summary": "Archived oversized raw transcript to R2 cold storage.",
            "key_decisions": ["Main Git vault only stores structured summary and transcript_ref"]
        }),
    );
    assert_eq!(sess_resp["ok"], true);
    let sess_rel_path = sess_resp["data"]["path"].as_str().unwrap().to_string();

    let raw_transcript = tmp.path().join("raw-session-full.jsonl");
    let big_payload: String = (0..1200)
        .map(|i| format!("{{\"turn\":{i},\"role\":\"assistant\",\"text\":\"long trace payload line {i:04}\"}}\n"))
        .collect();
    assert!(
        big_payload.len() > 40_000,
        "test payload must exceed 32 KiB limit"
    );
    fs::write(&raw_transcript, &big_payload).unwrap();

    // 4. `onemind archive put` uploads to mock R2 (SigV4!) and backfills `transcript_ref` into Session Frontmatter!
    let put_out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "archive",
            "put",
            raw_transcript.to_str().unwrap(),
            "--project",
            "one-mind",
            "--vault",
            "team",
            "--session-path",
            &sess_rel_path,
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        put_out.status.success(),
        "archive put failed: {}",
        String::from_utf8_lossy(&put_out.stderr)
    );
    let put_json: Value = serde_json::from_slice(&put_out.stdout).unwrap();
    assert_eq!(put_json["ok"], true);
    assert_eq!(put_json["ref"]["store"], "r2");
    assert_eq!(put_json["ref"]["bytes"], big_payload.len() as u64);
    assert!(
        put_json["ref"]["uri"]
            .as_str()
            .unwrap()
            .starts_with("r2://onemind-cold/transcripts/")
    );
    let obj_key = put_json["key"].as_str().unwrap().to_string();

    // Verify session frontmatter contains `transcript_ref` and remains tiny (< 4 KiB)
    let sess_bytes = fs::read(vault_dir.join(&sess_rel_path)).unwrap();
    assert!(sess_bytes.len() < 4096);
    let sess_text = String::from_utf8(sess_bytes).unwrap();
    assert!(sess_text.contains("transcript_ref:"));
    assert!(sess_text.contains("r2://onemind-cold/"));

    // Verify secret guard passes (zero plaintext cloud creds in vault!)
    let guard_out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "secret",
            "guard",
            "--vault",
            "team",
        ])
        .status()
        .unwrap();
    assert!(guard_out.success());

    // 5. `archive list` + `archive verify` + `archive get`
    let list_out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "archive",
            "list",
            "--prefix",
            "transcripts/",
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["count"], 1);

    let verify_out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "archive",
            "verify",
            "--vault",
            "team",
            "--session-path",
            &sess_rel_path,
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(verify_out.status.success());
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(verify_json["verified_count"], 1);

    let downloaded = tmp.path().join("downloaded.jsonl");
    let get_out = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "archive",
            "get",
            "--vault",
            "team",
            "--session-path",
            &sess_rel_path,
            "--out",
            downloaded.to_str().unwrap(),
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(get_out.status.success());
    assert_eq!(fs::read_to_string(&downloaded).unwrap(), big_payload);
    assert!(
        mock.verified_requests() >= 4,
        "mock server must have verified SigV4 on PUT/LIST/VERIFY/GET"
    );

    // 6. Tamper 1 byte in remote object -> `archive get` & `archive verify` MUST fail closed!
    let mut tampered = big_payload.as_bytes().to_vec();
    tampered[0] ^= 0xFF;
    mock.tamper_object("onemind-cold", &obj_key, tampered);

    let tampered_out = tmp.path().join("should-not-exist.jsonl");
    let get_fail = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "archive",
            "get",
            "--vault",
            "team",
            "--session-path",
            &sess_rel_path,
            "--out",
            tampered_out.to_str().unwrap(),
            "--key-file",
            age_key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!get_fail.status.success());
    assert!(
        !tampered_out.exists(),
        "tampered bytes must NEVER be written to disk"
    );

    let verify_fail = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "archive",
            "verify",
            "--vault",
            "team",
            "--session-path",
            &sess_rel_path,
            "--key-file",
            age_key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!verify_fail.status.success());

    // 7. Offline degradation: unreachable endpoint + `--fallback-local` stages locally without damaging Git!
    let offline_cfg = tmp.path().join("offline.toml");
    let offline_toml = cfg_content.replace(mock.endpoint(), "http://127.0.0.1:1");
    fs::write(&offline_cfg, &offline_toml).unwrap();

    let fb_out = Command::new(bin)
        .args([
            "--config",
            offline_cfg.to_str().unwrap(),
            "archive",
            "put",
            raw_transcript.to_str().unwrap(),
            "--project",
            "one-mind",
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--fallback-local",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        fb_out.status.success(),
        "offline fallback failed: {}",
        String::from_utf8_lossy(&fb_out.stderr)
    );
    let fb_json: Value = serde_json::from_slice(&fb_out.stdout).unwrap();
    assert_eq!(fb_json["offline_fallback"], true);
    assert_eq!(fb_json["ref"]["store"], "local");
}

// =============================================================================
// M3 Test 3: A2A-Link Workflow A — Cross-Device Compact Pointer Handoff & Resume
// =============================================================================

#[test]
fn test_m3_03_a2a_pointer_handoff_and_cross_device_resume() {
    let bin = env!("CARGO_BIN_EXE_onemind");
    let tmp = TempDir::new().unwrap();

    // Shared bare Git remote simulating remote Git origin between Node A and Node B
    let bare = tmp.path().join("shared-vault.git");
    fs::create_dir_all(&bare).unwrap();
    run_git(&bare, &["init", "--bare", "-b", "main"]);

    let node_a = tmp.path().join("node-a");
    let vault_a = node_a.join("proj-one-mind");
    let cfg_a = node_a.join("onemind.toml");
    fs::create_dir_all(&node_a).unwrap();

    let node_b = tmp.path().join("node-b");
    let vault_b = node_b.join("proj-one-mind");
    let cfg_b = node_b.join("onemind.toml");
    fs::create_dir_all(&node_b).unwrap();

    // 1. Node A initializes vault with shared remote and pushes initial commit
    let init_a = Command::new(bin)
        .args([
            "--config",
            cfg_a.to_str().unwrap(),
            "--actor",
            "alice",
            "init",
            vault_a.to_str().unwrap(),
            "--name",
            "proj-one-mind",
            "--kind",
            "project",
            "--project",
            "one-mind",
            "--remote",
            bare.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(init_a.success());
    let push_init = Command::new(bin)
        .args(["--config", cfg_a.to_str().unwrap(), "sync"])
        .status()
        .unwrap();
    assert!(push_init.success());

    // 2. Node B clones the shared vault BEFORE Node A creates the new handoff checkpoint
    run_git(&node_b, &["clone", bare.to_str().unwrap(), "proj-one-mind"]);
    run_git(&vault_b, &["config", "--local", "user.name", "bob"]);
    run_git(
        &vault_b,
        &["config", "--local", "user.email", "bob@onemind.local"],
    );
    let mnt_b = Command::new(bin)
        .args([
            "--config",
            cfg_b.to_str().unwrap(),
            "--actor",
            "bob",
            "mount",
            "--name",
            "proj-one-mind",
            "--kind",
            "project",
            "--project",
            "one-mind",
            "--path",
            vault_b.to_str().unwrap(),
            "--remote",
            bare.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(mnt_b.success());

    // 3. Node A writes Goal + Handoff checkpoint with distinct prose state
    let prose_marker = "UNIQUE_PROSE_BODY_NEVER_IN_A2A_POINTER_994411";
    let mut eng_a =
        OneMindEngine::new(parse_config(&fs::read_to_string(&cfg_a).unwrap(), None).unwrap())
            .with_actor(Some("alice".into()))
            .with_model(Some("claude-opus-4-6".into()));

    let goal_set = Command::new(bin)
        .args([
            "--config",
            cfg_a.to_str().unwrap(),
            "--actor",
            "alice",
            "goal",
            "set",
            "one-mind",
            "--title",
            "One-Mind M3",
            "--north-star",
            "Seamless cross-device agent continuation",
        ])
        .status()
        .unwrap();
    assert!(goal_set.success());

    let ckpt = eng_a.call_tool(
        "mind_checkpoint",
        &json!({
            "project": "one-mind",
            "vault": "proj-one-mind",
            "expected_etag": null,
            "current_state": format!("Completed M3 indexing. Detail: {prose_marker}"),
            "next_actions": [{"id": "N1", "action": "Continue verification on Node B", "priority": "P0"}],
            "verified": ["SigV4 mock passed"]
        }),
    );
    assert_eq!(ckpt["ok"], true);
    let expected_etag = ckpt["data"]["etag"].as_str().unwrap().to_string();

    // Create a lightweight mock `a2a-node` shim script to verify CLI bridge contract (`call --capability ... --params <pointer>`)
    let mock_a2a_bin = tmp.path().join("mock-a2a-node.sh");
    let captured_params = tmp.path().join("captured-a2a-params.json");
    fs::write(
        &mock_a2a_bin,
        format!(
            "#!/usr/bin/env sh\nset -e\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--params\" ]; then\n    printf '%s' \"$2\" > \"{}\"\n    shift 2\n  else\n    shift\n  fi\ndone\nprintf '{{\"record_type\":\"TaskReceipt\",\"receipt_id\":\"rcpt-mock-1\",\"task_state\":\"succeeded\"}}'\n",
            captured_params.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(&mock_a2a_bin).unwrap().permissions();
        p.set_mode(0o755);
        fs::set_permissions(&mock_a2a_bin, p).unwrap();
    }

    // 4. Node A runs `onemind a2a handoff` -> generates compact pointer & dispatches via mock `a2a-node`!
    let pointer_file = tmp.path().join("handoff-pointer.json");
    let handoff_out = Command::new(bin)
        .args([
            "--config",
            cfg_a.to_str().unwrap(),
            "--actor",
            "alice",
            "--model",
            "claude-opus-4-6",
            "a2a",
            "handoff",
            "one-mind",
            "--out",
            pointer_file.to_str().unwrap(),
            "--via-a2a-node",
            "--a2a-bin",
            mock_a2a_bin.to_str().unwrap(),
            "--capability",
            "cap-org-a-harness-a",
            "--resource",
            "a2a://org-a.local/onemind/handoff",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        handoff_out.status.success(),
        "a2a handoff failed: {}",
        String::from_utf8_lossy(&handoff_out.stderr)
    );
    let handoff_json: Value = serde_json::from_slice(&handoff_out.stdout).unwrap();
    assert_eq!(handoff_json["ok"], true);
    assert_eq!(handoff_json["bridge"]["invoked"], true);
    assert_eq!(
        handoff_json["bridge"]["response"]["record_type"],
        "TaskReceipt"
    );

    // Verify compact pointer contains ZERO prose body & ZERO secrets!
    let pointer_raw = fs::read_to_string(&pointer_file).unwrap();
    assert!(pointer_raw.len() < 2048);
    assert!(
        !pointer_raw.contains(prose_marker),
        "pointer MUST NOT carry prose body!"
    );
    assert!(!pointer_raw.contains("AGE-SECRET-KEY"));
    assert_eq!(
        serde_json::from_str::<Value>(&fs::read_to_string(&captured_params).unwrap()).unwrap(),
        serde_json::from_str::<Value>(&pointer_raw).unwrap()
    );
    let ptr_val: Value = serde_json::from_str(&pointer_raw).unwrap();
    assert_eq!(ptr_val["etag"], expected_etag);
    let expected_commit = ptr_val["commit"].as_str().unwrap().to_string();

    // 5. Node B runs `onemind a2a receive --strict-commit` -> pulls commit, verifies ETag, runs `mind_resume`!
    let recv_out = Command::new(bin)
        .args([
            "--config",
            cfg_b.to_str().unwrap(),
            "--actor",
            "bob",
            "a2a",
            "receive",
            "--file",
            pointer_file.to_str().unwrap(),
            "--strict-commit",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        recv_out.status.success(),
        "a2a receive failed: {}",
        String::from_utf8_lossy(&recv_out.stderr)
    );
    let recv_json: Value = serde_json::from_slice(&recv_out.stdout).unwrap();
    assert_eq!(recv_json["ok"], true);
    assert_eq!(recv_json["commit_matched"], true);
    assert_eq!(recv_json["etag_matched"], true);
    assert_eq!(recv_json["head_commit"], expected_commit);
    assert_eq!(recv_json["current_etag"], expected_etag);
    assert_eq!(recv_json["resume"]["ok"], true);
    let pack = recv_json["resume"]["data"]["pack"].as_str().unwrap();
    assert!(pack.contains(prose_marker));
    assert!(pack.contains("Continue verification on Node B"));
}

// =============================================================================
// M3 Test 4: A2A-Link Workflow B — Sensitive Secret Approval Gate & Audit Chain
// =============================================================================

#[test]
fn test_m3_04_a2a_sensitive_secret_approval_gate_and_audit_chain() {
    let bin = env!("CARGO_BIN_EXE_onemind");
    let tmp = TempDir::new().unwrap();

    let vault_dir = tmp.path().join("team");
    let cfg_path = tmp.path().join("onemind.toml");
    let age_key_path = tmp.path().join("team.age.key");
    let audit_log_path = tmp.path().join("a2a-secret-audit.jsonl");
    let trusted_keys_path = tmp.path().join("a2a-trusted-keys.json");

    // 1. Setup vault + SOPS+age secret `secret://team/prod-db`
    assert!(
        Command::new(bin)
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--actor",
                "dick",
                "init",
                vault_dir.to_str().unwrap(),
                "--name",
                "team",
                "--kind",
                "team",
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(bin)
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--actor",
                "dick",
                "secret",
                "init",
                "--vault",
                "team",
                "--generate-key",
                age_key_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    let prod_secret = "ProdDbPasswordUltraSecret9988776655";
    assert!(
        Command::new(bin)
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--actor",
                "dick",
                "secret",
                "set",
                "--vault",
                "team",
                "prod-db",
                "--purpose",
                "Production database root password (requires A2A approval)",
                "--kv",
                &format!("PROD_DB_PASS={prod_secret}"),
                "--key-file",
                age_key_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // Configure A2A policy requiring approval for `secret://team/prod-*`
    let mut cfg_text = fs::read_to_string(&cfg_path).unwrap();
    cfg_text.push_str(&format!(
        r#"
[a2a]
require_approval_for = ["secret://team/prod-*"]
trusted_keys_file = "{}"
audit_log_path = "{}"
"#,
        trusted_keys_path.display(),
        audit_log_path.display()
    ));
    fs::write(&cfg_path, &cfg_text).unwrap();

    // Generate A2A-Link Ed25519 keys for issuer org and resource org
    let (issuer_sk, issuer_vk) = generate_ed25519_keypair();
    let (res_sk, res_vk) = generate_ed25519_keypair();
    fs::write(
        &trusted_keys_path,
        serde_json::to_string_pretty(&json!({
            "keys": [
                {
                    "org_id": "org-caller",
                    "key_id": "k-caller-1",
                    "algorithm": "Ed25519",
                    "public_key": encode_public_key_b64url(&issuer_vk)
                },
                {
                    "org_id": "org-resource",
                    "key_id": "k-res-1",
                    "algorithm": "Ed25519",
                    "public_key": encode_public_key_b64url(&res_vk)
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let make_preauth = |resource: &str, expires_at: &str, corrupt_sig: bool| -> Value {
        let mut p = json!({
            "record_type": "BoundedPreAuthorization",
            "spec_version": "a2a-m2/v0.2",
            "preauth_id": "preauth-prod-db-01",
            "mandate_hash": format!("sha256:{}", "b".repeat(64)),
            "network_id": "net-prod",
            "constitution_hash": "sha256:const",
            "issuer": { "org_id": "org-caller", "harness_id": "h1", "instance_id": "i1" },
            "resource_org_id": "org-resource",
            "resource": resource,
            "holder": { "org_id": "org-caller", "principal_id": "dick", "harness_id": "h1", "instance_id": "i1", "key_epoch": 1 },
            "allowed_actions": ["read", "commit"],
            "risk_ceiling": "B",
            "risk_b_opt_in": true,
            "side_effect_ceiling": "reversible",
            "per_task_caps": {
                "max_cost": "10",
                "currency": "USD",
                "max_effect_count": 1,
                "rate_limit": { "count": 5, "window_seconds": 60 },
                "data_scope": resource,
                "regions": ["us-east-1"],
                "max_delegation_depth": 0
            },
            "aggregate_caps": { "cost": "50", "effect_count": 5, "affected_upper_bound": 5 },
            "approval_threshold": { "cost": "25", "effect_count": 3, "affected_upper_bound": 3 },
            "max_uses": 3,
            "not_before": "2026-01-01T00:00:00Z",
            "expires_at": expires_at,
            "issued_at": "2026-12-25T00:00:00Z",
            "approval_refs": ["apr-owner-1", "apr-sec-2"],
            "dual_control_group_id": "dcg-prod",
            "policy_hash": "sha256:policy",
            "revocation_epochs": {
                "caller_org": { "org_id": "org-caller", "epoch": 1 },
                "resource_org": { "org_id": "org-resource", "epoch": 1 }
            },
            "parent_capability_id": null,
            "delegation_depth": 0,
            "nonce": "nonce-9988"
        });
        let s1 = sign_jcs_record(
            &p,
            &["issuer_signature", "resource_org_signature"],
            "k-caller-1",
            &issuer_sk,
        )
        .unwrap();
        let s2 = sign_jcs_record(
            &p,
            &["issuer_signature", "resource_org_signature"],
            "k-res-1",
            &res_sk,
        )
        .unwrap();
        p["issuer_signature"] = serde_json::to_value(s1).unwrap();
        p["resource_org_signature"] = serde_json::to_value(s2).unwrap();
        if corrupt_sig {
            p["max_uses"] = json!(99); // Breaks both Ed25519 signatures!
        }
        p
    };

    let marker_file = tmp.path().join("should-not-execute.marker");

    // 2. FAIL-CLOSED CASE A: Missing approval -> refused BEFORE decrypting or running command!
    let deny_missing = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/prod-db",
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!("touch '{}' && echo $PROD_DB_PASS", marker_file.display()),
        ])
        .output()
        .unwrap();
    assert!(!deny_missing.status.success());
    assert!(
        !marker_file.exists(),
        "command must NOT execute without approval"
    );
    assert!(!String::from_utf8_lossy(&deny_missing.stdout).contains(prod_secret));
    assert!(!String::from_utf8_lossy(&deny_missing.stderr).contains(prod_secret));

    // 3. FAIL-CLOSED CASE B: Expired pre-authorization
    let exp_file = tmp.path().join("expired.json");
    fs::write(
        &exp_file,
        serde_json::to_string(&make_preauth(
            "secret://team/prod-db",
            "2026-01-02T00:00:00Z",
            false,
        ))
        .unwrap(),
    )
    .unwrap();
    let deny_exp = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/prod-db",
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--a2a-approval",
            exp_file.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!("touch '{}'", marker_file.display()),
        ])
        .output()
        .unwrap();
    assert!(!deny_exp.status.success());
    assert!(!marker_file.exists());

    // 4. FAIL-CLOSED CASE C: Corrupted Ed25519 signature
    let bad_sig_file = tmp.path().join("bad-sig.json");
    fs::write(
        &bad_sig_file,
        serde_json::to_string(&make_preauth(
            "secret://team/prod-db",
            "2027-12-31T00:00:00Z",
            true,
        ))
        .unwrap(),
    )
    .unwrap();
    let deny_sig = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/prod-db",
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--a2a-approval",
            bad_sig_file.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!("touch '{}'", marker_file.display()),
        ])
        .output()
        .unwrap();
    assert!(!deny_sig.status.success());
    assert!(!marker_file.exists());

    // 5. FAIL-CLOSED CASE D: Wrong resource scope
    let wrong_scope_file = tmp.path().join("wrong-scope.json");
    fs::write(
        &wrong_scope_file,
        serde_json::to_string(&make_preauth(
            "secret://team/dev-db",
            "2027-12-31T00:00:00Z",
            false,
        ))
        .unwrap(),
    )
    .unwrap();
    let deny_scope = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/prod-db",
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--a2a-approval",
            wrong_scope_file.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!("touch '{}'", marker_file.display()),
        ])
        .output()
        .unwrap();
    assert!(!deny_scope.status.success());
    assert!(!marker_file.exists());

    // 6. AUTHORIZED EXECUTION: Valid dual-signed BoundedPreAuthorization
    let valid_file = tmp.path().join("valid-preauth.json");
    fs::write(
        &valid_file,
        serde_json::to_string(&make_preauth(
            "secret://team/prod-db",
            "2027-12-31T00:00:00Z",
            false,
        ))
        .unwrap(),
    )
    .unwrap();
    let ok_run = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "run",
            "--secret",
            "secret://team/prod-db",
            "--key-file",
            age_key_path.to_str().unwrap(),
            "--a2a-approval",
            valid_file.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!(
                "test \"$PROD_DB_PASS\" = \"{prod_secret}\" && echo \"OUT=$PROD_DB_PASS\" && echo \"ERR=$PROD_DB_PASS\" >&2"
            ),
        ])
        .output()
        .unwrap();
    assert!(
        ok_run.status.success(),
        "approved secret run failed: {}",
        String::from_utf8_lossy(&ok_run.stderr)
    );
    let stdout_s = String::from_utf8_lossy(&ok_run.stdout);
    let stderr_s = String::from_utf8_lossy(&ok_run.stderr);
    assert!(stdout_s.contains("OUT=***"));
    assert!(stderr_s.contains("ERR=***"));
    assert!(!stdout_s.contains(prod_secret), "stdout leaked secret!");
    assert!(!stderr_s.contains(prod_secret), "stderr leaked secret!");

    // 7. Verify desensitized audit chain (zero plaintext secret!) & tamper detection
    let audit_raw = fs::read_to_string(&audit_log_path).unwrap();
    assert!(
        !audit_raw.contains(prod_secret),
        "audit log leaked plaintext secret!"
    );
    assert!(audit_raw.contains("secret://team/prod-db"));
    assert!(audit_raw.contains("preauth-prod-db-01"));

    let audit_verify = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "a2a",
            "audit",
            "--verify",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        audit_verify.status.success(),
        "audit --verify failed: {}",
        String::from_utf8_lossy(&audit_verify.stderr)
    );
    let audit_json: Value = serde_json::from_slice(&audit_verify.stdout).unwrap();
    assert_eq!(audit_json["local_audit"]["verified"], true);
    assert_eq!(audit_json["local_audit"]["events"], 5); // 4 denied + 1 allowed

    // Tamper 1 character in audit log -> `a2a audit --verify` MUST fail closed!
    let tampered_audit = audit_raw.replacen("\"exit_code\":0", "\"exit_code\":1", 1);
    fs::write(&audit_log_path, tampered_audit).unwrap();
    let audit_fail = Command::new(bin)
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "a2a",
            "audit",
            "--verify",
        ])
        .output()
        .unwrap();
    assert!(
        !audit_fail.status.success(),
        "tampered audit log MUST fail verification"
    );
}
