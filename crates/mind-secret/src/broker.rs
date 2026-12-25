use crate::crypto::decrypt_secret_file;
use crate::keys::load_local_identities;
use mind_core::error::{ErrorCode, MindError};
use mind_core::id::{is_valid_secret_name, is_valid_vault_name};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use zeroize::Zeroizing;

/// Parsed secret handle reference passed to `onemind run --secret <spec>`.
/// Supports either:
/// - `secret://<vault>/<name>` (injects all keys from `data` as env vars)
/// - `ENV_VAR=secret://<vault>/<name>` (maps single/raw secret into `ENV_VAR`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretHandleSpec {
    pub env_override: Option<String>,
    pub vault: String,
    pub name: String,
    pub handle: String,
}

impl SecretHandleSpec {
    pub fn parse(raw: &str) -> Result<Self, MindError> {
        let (env_override, handle_str) = if let Some((lhs, rhs)) = raw.split_once("=secret://") {
            let env_name = lhs.trim();
            if env_name.is_empty()
                || !env_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(MindError::new(
                    ErrorCode::EInvalidArgument,
                    format!("invalid target environment variable name '{env_name}'"),
                ));
            }
            (Some(env_name.to_string()), format!("secret://{rhs}"))
        } else {
            (None, raw.trim().to_string())
        };

        let rest = handle_str.strip_prefix("secret://").ok_or_else(|| {
            MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid secret handle '{raw}'; expected secret://<vault>/<name>"),
            )
        })?;
        let (vault, name) = rest.split_once('/').ok_or_else(|| {
            MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid secret handle '{raw}'; expected secret://<vault>/<name>"),
            )
        })?;
        if !is_valid_vault_name(vault) || !is_valid_secret_name(name) {
            return Err(MindError::new(
                ErrorCode::EInvalidArgument,
                format!("invalid vault or secret name in handle '{raw}'"),
            ));
        }

        Ok(Self {
            env_override,
            vault: vault.to_string(),
            name: name.to_string(),
            handle: handle_str,
        })
    }
}

/// Output of `SecretBroker::run_command` (stdout/stderr already scrubbed if captured).
#[derive(Debug, Clone)]
pub struct BrokerRunResult {
    pub exit_code: i32,
    pub redacted_count: usize,
}

pub type ResolvedBrokerEnv = (BTreeMap<String, Zeroizing<String>>, Vec<Zeroizing<String>>);

/// Zero-Exposure Secret Broker:
/// Decrypts requested `secret://<vault>/<name>` handles strictly inside the subprocess execution
/// boundary, injects them ONLY as child process environment variables, and continuously scrubs
/// stdout and stderr to replace any leaked secret value with `***`.
pub struct SecretBroker;

impl SecretBroker {
    /// Decrypt all requested secret handles using local age identities, returning the env map
    /// and the redaction needle list (all wrapped in `Zeroizing`).
    pub fn resolve_env_for_handles<F>(
        specs: &[SecretHandleSpec],
        explicit_key_file: Option<&Path>,
        resolve_vault_root: F,
    ) -> Result<ResolvedBrokerEnv, MindError>
    where
        F: Fn(&str) -> Result<PathBuf, MindError>,
    {
        let identities = load_local_identities(explicit_key_file)?;
        if identities.is_empty() {
            return Err(MindError::new(
                ErrorCode::EScopeDenied,
                "no local age private keys found; cannot decrypt secrets for execution",
            )
            .with_hint("set ONEMIND_AGE_KEY_FILE / SOPS_AGE_KEY_FILE or pass --key-file"));
        }

        let mut env_vars: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        let mut needles: Vec<Zeroizing<String>> = Vec::new();

        for spec in specs {
            let vault_root = resolve_vault_root(&spec.vault)?;
            let rel = format!("secrets/{}.enc.yaml", spec.name);
            let abs = vault_root.join(&rel);
            if !abs.is_file() {
                return Err(MindError::new(
                    ErrorCode::ENotFound,
                    format!("secret '{}' not found at '{}'", spec.handle, rel),
                ));
            }
            let yaml_str = fs::read_to_string(&abs).map_err(|e| {
                MindError::new(
                    ErrorCode::EInternal,
                    format!("failed to read secret '{}': {e}", spec.handle),
                )
            })?;
            let decrypted = decrypt_secret_file(&yaml_str, &identities)?;

            if let Some(env_name) = &spec.env_override {
                if decrypted.data.len() == 1 {
                    let (_, val) = decrypted.data.into_iter().next().unwrap();
                    if !val.is_empty() {
                        needles.push(val.clone());
                    }
                    env_vars.insert(env_name.clone(), val);
                } else if let Some(val) = decrypted
                    .data
                    .get("VALUE")
                    .or_else(|| decrypted.data.get(env_name))
                {
                    if !val.is_empty() {
                        needles.push(val.clone());
                    }
                    env_vars.insert(env_name.clone(), val.clone());
                } else {
                    return Err(MindError::new(
                        ErrorCode::EInvalidArgument,
                        format!(
                            "secret '{}' has multiple keys; cannot map directly to '{env_name}'",
                            spec.handle
                        ),
                    ));
                }
            } else if decrypted.meta.format == "raw" && decrypted.data.len() == 1 {
                let (k, val) = decrypted.data.into_iter().next().unwrap();
                if !val.is_empty() {
                    needles.push(val.clone());
                }
                let env_key = if k == "value" || k == "raw" {
                    format!(
                        "ONEMIND_SECRET_{}",
                        spec.name.to_ascii_uppercase().replace('-', "_")
                    )
                } else {
                    k
                };
                env_vars.insert(env_key, val);
            } else {
                for (k, val) in decrypted.data {
                    if !val.is_empty() {
                        needles.push(val.clone());
                    }
                    env_vars.insert(k, val);
                }
            }
        }

        // Sort needles longest-first and deduplicate so overlapping secrets scrub cleanly
        needles.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| a.as_str().cmp(b.as_str()))
        });
        needles.dedup_by(|a, b| a.as_str() == b.as_str());

        Ok((env_vars, needles))
    }

    /// Execute `program` with `args` in a child process, injecting decrypted secret env vars
    /// and streaming scrubbed stdout/stderr to the provided writers.
    pub fn run_with_writers<WOut, WErr>(
        program: &str,
        args: &[String],
        env_vars: &BTreeMap<String, Zeroizing<String>>,
        needles: Vec<Zeroizing<String>>,
        mut out_writer: WOut,
        mut err_writer: WErr,
    ) -> Result<BrokerRunResult, MindError>
    where
        WOut: Write + Send + 'static,
        WErr: Write + Send + 'static,
    {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        for (k, v) in env_vars {
            cmd.env(k, v.as_str());
        }

        let mut child = cmd.spawn().map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed to spawn command '{program}': {e}"),
            )
        })?;

        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();
        let shared_needles = Arc::new(needles);

        let n_out = Arc::clone(&shared_needles);
        let t_out = thread::spawn(move || -> io::Result<usize> {
            if let Some(r) = child_stdout {
                stream_redact(r, &mut out_writer, &n_out)
            } else {
                Ok(0)
            }
        });

        let n_err = Arc::clone(&shared_needles);
        let t_err = thread::spawn(move || -> io::Result<usize> {
            if let Some(r) = child_stderr {
                stream_redact(r, &mut err_writer, &n_err)
            } else {
                Ok(0)
            }
        });

        let status = child.wait().map_err(|e| {
            MindError::new(
                ErrorCode::EInternal,
                format!("failed while waiting for child process '{program}': {e}"),
            )
        })?;

        let out_redacted = t_out
            .join()
            .map_err(|_| MindError::new(ErrorCode::EInternal, "stdout redactor thread panicked"))?
            .map_err(|e| MindError::new(ErrorCode::EInternal, format!("stdout pipe error: {e}")))?;
        let err_redacted = t_err
            .join()
            .map_err(|_| MindError::new(ErrorCode::EInternal, "stderr redactor thread panicked"))?
            .map_err(|e| MindError::new(ErrorCode::EInternal, format!("stderr pipe error: {e}")))?;

        Ok(BrokerRunResult {
            exit_code: status.code().unwrap_or(1),
            redacted_count: out_redacted + err_redacted,
        })
    }

    /// Convenience wrapper that forwards scrubbed output directly to process stdout & stderr.
    pub fn run_stdio(
        program: &str,
        args: &[String],
        env_vars: &BTreeMap<String, Zeroizing<String>>,
        needles: Vec<Zeroizing<String>>,
    ) -> Result<BrokerRunResult, MindError> {
        Self::run_with_writers(program, args, env_vars, needles, io::stdout(), io::stderr())
    }
}

/// Scrub all occurrences of any secret needle in `input`, replacing them with `***`.
/// Returns `(scrubbed_bytes, redaction_count)`.
pub fn redact_bytes(input: &[u8], needles: &[Zeroizing<String>]) -> (Vec<u8>, usize) {
    let active: Vec<&[u8]> = needles
        .iter()
        .map(|s| s.as_bytes())
        .filter(|b| !b.is_empty())
        .collect();
    if active.is_empty() || input.is_empty() {
        return (input.to_vec(), 0);
    }

    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    let mut count = 0usize;
    while i < input.len() {
        let mut matched_len = None;
        for needle in &active {
            if input[i..].starts_with(needle) {
                matched_len = Some(needle.len());
                break; // needles are sorted longest-first
            }
        }
        if let Some(mlen) = matched_len {
            out.extend_from_slice(b"***");
            i += mlen;
            count += 1;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    (out, count)
}

/// Stream-redact from `reader` into `writer` using a sliding overlap window of `max_needle_len - 1`
/// bytes so secrets split across OS pipe chunk boundaries are STILL completely redacted!
pub fn stream_redact<R: Read, W: Write>(
    mut reader: R,
    writer: &mut W,
    needles: &[Zeroizing<String>],
) -> io::Result<usize> {
    let max_len = needles.iter().map(|n| n.len()).max().unwrap_or(0);
    if max_len == 0 {
        io::copy(&mut reader, writer)?;
        writer.flush()?;
        return Ok(0);
    }

    let overlap = max_len.saturating_sub(1);
    let mut buf = [0u8; 4096];
    let mut pending: Vec<u8> = Vec::new();
    let mut total_redacted = 0usize;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            if !pending.is_empty() {
                let (scrubbed, cnt) = redact_bytes(&pending, needles);
                total_redacted += cnt;
                writer.write_all(&scrubbed)?;
                writer.flush()?;
            }
            break;
        }
        pending.extend_from_slice(&buf[..n]);

        // Scrub everything except the trailing `overlap` bytes (which might be the start of a split needle)
        let (scrubbed, cnt) = redact_bytes(&pending, needles);
        total_redacted += cnt;

        if scrubbed.len() > overlap {
            let emit_len = scrubbed.len() - overlap;
            writer.write_all(&scrubbed[..emit_len])?;
            writer.flush()?;
            pending = scrubbed[emit_len..].to_vec();
        } else {
            pending = scrubbed;
        }
    }

    Ok(total_redacted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_even_across_chunk_boundaries() {
        let needles = vec![
            Zeroizing::new("ghp_SuperSecretToken1234567890abcdef".to_string()),
            Zeroizing::new("short_sec".to_string()),
        ];

        // Simulate a 3-byte chunked reader to stress boundary splitting
        struct TinyChunkReader<'a> {
            data: &'a [u8],
            pos: usize,
        }
        impl Read for TinyChunkReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let take = 3.min(buf.len()).min(self.data.len() - self.pos);
                buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                Ok(take)
            }
        }

        let input = b"prefix ghp_SuperSecretToken1234567890abcdef middle short_sec suffix";
        let mut out = Vec::new();
        let cnt = stream_redact(
            TinyChunkReader {
                data: input,
                pos: 0,
            },
            &mut out,
            &needles,
        )
        .unwrap();
        assert_eq!(cnt, 2);
        let out_str = String::from_utf8(out).unwrap();
        assert_eq!(out_str, "prefix *** middle *** suffix");
        assert!(!out_str.contains("SuperSecret"));
        assert!(!out_str.contains("short_sec"));
    }

    #[test]
    fn parses_secret_handle_specs() {
        let s1 = SecretHandleSpec::parse("secret://team-core/github-readonly").unwrap();
        assert_eq!(s1.vault, "team-core");
        assert_eq!(s1.name, "github-readonly");
        assert_eq!(s1.env_override, None);

        let s2 = SecretHandleSpec::parse("MY_TOKEN=secret://team-core/api-key").unwrap();
        assert_eq!(s2.env_override.as_deref(), Some("MY_TOKEN"));
        assert_eq!(s2.handle, "secret://team-core/api-key");

        assert!(SecretHandleSpec::parse("http://bad/handle").is_err());
        assert!(SecretHandleSpec::parse("secret://bad_vault/key").is_err());
    }
}
