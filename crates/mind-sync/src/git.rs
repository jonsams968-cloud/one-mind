use crate::traits::{
    CommitReport, CommitRequest, ConflictBranch, ConflictInfo, PullReport, PushReport, RepoCtx,
    SyncBackend, SyncCapabilities, SyncError, SyncState, SyncStatus,
};
use chrono::Utc;
use mind_core::scope::{is_secret_path, normalize_rel_path};
use mind_core::secret_guard::{detect_plaintext_secret, validate_encrypted_secret_yaml};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Standard Git protocol SyncBackend (compatible with GitHub, Forgejo, Gitea, GitLab, bare SSH/local repos).
/// Never invokes any vendor-specific REST/GraphQL API.
#[derive(Debug, Clone)]
pub struct GitBackend {
    pub push_conflict_branch: bool,
    pub conflict_branch_prefix: String,
    pub git_bin: String,
}

impl Default for GitBackend {
    fn default() -> Self {
        Self::new(true, "conflict/".to_string())
    }
}

impl GitBackend {
    pub fn new(push_conflict_branch: bool, conflict_branch_prefix: String) -> Self {
        Self {
            push_conflict_branch,
            conflict_branch_prefix,
            git_bin: "git".to_string(),
        }
    }

    pub fn with_git_bin(mut self, bin: impl Into<String>) -> Self {
        self.git_bin = bin.into();
        self
    }

    fn run_git(&self, cwd: &Path, args: &[&str]) -> Result<Output, SyncError> {
        let mut cmd = Command::new(&self.git_bin);
        cmd.current_dir(cwd)
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0");
        cmd.output().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SyncError::RuntimeUnavailable(format!("git binary '{}' not found", self.git_bin))
            } else {
                SyncError::Io(e)
            }
        })
    }

    fn ensure_repo(&self, path: &Path) -> Result<(), SyncError> {
        let out = self.run_git(path, &["rev-parse", "--is-inside-work-tree"])?;
        if !out.status.success() {
            return Err(SyncError::NotARepo(path.to_path_buf()));
        }
        Ok(())
    }

    fn has_origin_remote(&self, path: &Path) -> Result<bool, SyncError> {
        let out = self.run_git(path, &["remote", "get-url", "origin"])?;
        Ok(out.status.success())
    }

    fn rev_parse(&self, path: &Path, rev: &str) -> Result<Option<String>, SyncError> {
        let out = self.run_git(path, &["rev-parse", "--verify", rev])?;
        if out.status.success() {
            Ok(Some(
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
            ))
        } else {
            Ok(None)
        }
    }

    fn ref_exists(&self, path: &Path, full_ref: &str) -> Result<bool, SyncError> {
        let out = self.run_git(path, &["show-ref", "--verify", "--quiet", full_ref])?;
        Ok(out.status.success())
    }

    fn ahead_behind(&self, path: &Path, left: &str, right: &str) -> Result<(u32, u32), SyncError> {
        let range = format!("{left}...{right}");
        let out = self.run_git(path, &["rev-list", "--left-right", "--count", &range])?;
        if !out.status.success() {
            return Ok((0, 0));
        }
        let s = String::from_utf8_lossy(&out.stdout);
        let mut parts = s.split_whitespace();
        let a = parts
            .next()
            .and_then(|x| x.parse::<u32>().ok())
            .unwrap_or(0);
        let b = parts
            .next()
            .and_then(|x| x.parse::<u32>().ok())
            .unwrap_or(0);
        Ok((a, b))
    }

    fn classify_remote_error(stderr: &str) -> SyncError {
        let lower = stderr.to_lowercase();
        if lower.contains("authentication failed")
            || lower.contains("permission denied")
            || lower.contains("could not read username")
            || lower.contains("publickey")
        {
            SyncError::AuthFailed(stderr.trim().to_string())
        } else {
            SyncError::RemoteUnavailable(stderr.trim().to_string())
        }
    }

    /// Initialize a Git Vault repository on `<branch>`, configure local identity if missing,
    /// optionally add `origin`, and create an initial commit if none exists.
    pub fn init_repo(
        &self,
        path: &Path,
        branch: &str,
        remote: Option<&str>,
        actor_name: &str,
        actor_email: &str,
        initial_paths: &[&str],
    ) -> Result<(), SyncError> {
        if !path.join(".git").exists() {
            let out = self.run_git(path, &["init", "-b", branch])?;
            if !out.status.success() {
                return Err(SyncError::Io(std::io::Error::other(
                    String::from_utf8_lossy(&out.stderr).to_string(),
                )));
            }
        }
        // Set local repo identity only if unset (never modifies global config)
        let name_chk = self.run_git(path, &["config", "--local", "user.name"])?;
        if !name_chk.status.success() {
            let _ = self.run_git(path, &["config", "--local", "user.name", actor_name]);
        }
        let email_chk = self.run_git(path, &["config", "--local", "user.email"])?;
        if !email_chk.status.success() {
            let _ = self.run_git(path, &["config", "--local", "user.email", actor_email]);
        }

        if let Some(url) = remote {
            if !self.has_origin_remote(path)? {
                let _ = self.run_git(path, &["remote", "add", "origin", url]);
            }
        }

        // Create initial commit only if repo has no HEAD yet
        if self.rev_parse(path, "HEAD")?.is_none() && !initial_paths.is_empty() {
            let mut add_args = vec!["add", "--"];
            add_args.extend_from_slice(initial_paths);
            let add_out = self.run_git(path, &add_args)?;
            if add_out.status.success() {
                let _ = self.run_git(
                    path,
                    &[
                        "commit",
                        "-m",
                        "chore(vault): initialize One-Mind vault\n\nOnemind-Contract: 1",
                    ],
                )?;
            }
        }

        Ok(())
    }

    fn validate_rel_paths(paths: &[PathBuf]) -> Result<Vec<String>, SyncError> {
        if paths.is_empty() {
            return Err(SyncError::Unsupported(
                "commit requires at least one path".into(),
            ));
        }
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let s = p.to_string_lossy().replace('\\', "/");
            let norm = normalize_rel_path(&s).map_err(|e| {
                SyncError::Unsupported(format!("unsafe commit path: {}", e.message))
            })?;
            out.push(norm);
        }
        Ok(out)
    }

    fn format_commit_message(req: &CommitRequest) -> String {
        format!(
            "{}\n\nOnemind-Actor: {}/{}\nOnemind-Op: {}\nOnemind-Contract: 1",
            req.message.trim_end(),
            req.actor.user,
            req.actor.model,
            req.op_id
        )
    }

    /// Pre-commit fail-closed secret scanner (MCP_CONTRACT §6.1 / §6.2).
    /// Scans every path before staging/committing:
    /// - `secrets/**` or `*.enc.yaml`: every non-empty `data` value MUST be `ENC[...]` and zero `AGE-SECRET-KEY-1...`.
    /// - Any other text file: MUST NOT match any plaintext secret pattern.
    pub fn scan_paths_for_secrets(
        repo_root: &Path,
        norm_paths: &[String],
    ) -> Result<(), SyncError> {
        for rel in norm_paths {
            let abs = repo_root.join(rel);
            if !abs.is_file() {
                continue;
            }
            let Ok(content) = fs::read_to_string(&abs) else {
                // Binary file: skip text regex scan
                continue;
            };
            if is_secret_path(rel) {
                if let Err(rule) = validate_encrypted_secret_yaml(&content) {
                    return Err(SyncError::SecretGuardBlocked {
                        path: rel.clone(),
                        rule: rule.to_string(),
                        is_secret_file: true,
                    });
                }
            } else if let Some(rule) = detect_plaintext_secret(&content) {
                return Err(SyncError::SecretGuardBlocked {
                    path: rel.clone(),
                    rule: rule.to_string(),
                    is_secret_file: false,
                });
            }
        }
        Ok(())
    }

    /// List currently staged (added/copied/modified) Vault-relative paths for pre-commit guard hooks.
    pub fn staged_files(&self, path: &Path) -> Result<Vec<String>, SyncError> {
        self.ensure_repo(path)?;
        let out = self.run_git(
            path,
            &["diff", "--cached", "--name-only", "--diff-filter=ACM"],
        )?;
        if !out.status.success() {
            return Err(SyncError::Io(std::io::Error::other(
                String::from_utf8_lossy(&out.stderr).to_string(),
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect())
    }

    /// Install a lightweight `.git/hooks/pre-commit` hook that invokes `onemind secret guard --staged`.
    pub fn install_pre_commit_hook(&self, path: &Path) -> Result<PathBuf, SyncError> {
        self.ensure_repo(path)?;
        let hooks_dir = path.join(".git/hooks");
        fs::create_dir_all(&hooks_dir)?;
        let hook_path = hooks_dir.join("pre-commit");
        let script = "#!/usr/bin/env sh\n# Installed by One-Mind M2 secret guard (fail-closed on plaintext credentials)\nset -e\nif command -v onemind >/dev/null 2>&1; then\n  exec onemind secret guard --staged\nfi\n";
        fs::write(&hook_path, script)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&hook_path)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&hook_path, perms)?;
        }
        Ok(hook_path)
    }
}

impl SyncBackend for GitBackend {
    fn name(&self) -> &'static str {
        "git"
    }

    fn capabilities(&self) -> SyncCapabilities {
        SyncCapabilities {
            rebase: true,
            proposal_branches: true,
            conflict_isolation: true,
            archive: false,
        }
    }

    fn status(&self, ctx: &RepoCtx) -> Result<SyncStatus, SyncError> {
        self.ensure_repo(&ctx.path)?;
        let head = self.rev_parse(&ctx.path, "HEAD")?;
        let remote_ref = format!("refs/remotes/origin/{}", ctx.branch);
        let remote_head = self.rev_parse(&ctx.path, &remote_ref)?;

        let status_out = self.run_git(&ctx.path, &["status", "--porcelain"])?;
        let pending_files: Vec<PathBuf> = String::from_utf8_lossy(&status_out.stdout)
            .lines()
            .filter_map(|line| {
                if line.len() >= 4 {
                    Some(PathBuf::from(line[3..].trim()))
                } else {
                    None
                }
            })
            .collect();

        let state = if !pending_files.is_empty() {
            SyncState::Dirty
        } else if head.is_some() && remote_head.is_some() {
            let (ahead, behind) = self.ahead_behind(&ctx.path, "HEAD", &remote_ref)?;
            match (ahead, behind) {
                (0, 0) => SyncState::Clean,
                (a, 0) => SyncState::Ahead(a),
                (0, b) => SyncState::Behind(b),
                _ => SyncState::Diverged,
            }
        } else if head.is_some() && ctx.remote.is_some() {
            SyncState::Ahead(1)
        } else {
            SyncState::Clean
        };

        Ok(SyncStatus {
            state,
            head,
            remote_head,
            pending_files,
        })
    }

    fn pull(&self, ctx: &RepoCtx) -> Result<PullReport, SyncError> {
        self.ensure_repo(&ctx.path)?;
        if ctx.remote.is_none() || !self.has_origin_remote(&ctx.path)? {
            return Ok(PullReport::default());
        }

        // Fetch origin <branch>
        let fetch_out = self.run_git(&ctx.path, &["fetch", "origin", &ctx.branch])?;
        if !fetch_out.status.success() {
            let stderr = String::from_utf8_lossy(&fetch_out.stderr);
            // Remote exists but branch hasn't been pushed yet (empty bare repo)
            if stderr.contains("couldn't find remote ref") {
                return Ok(PullReport::default());
            }
            return Err(Self::classify_remote_error(&stderr));
        }

        let remote_ref = format!("origin/{}", ctx.branch);
        let Some(remote_head) = self.rev_parse(&ctx.path, &remote_ref)? else {
            return Ok(PullReport::default());
        };
        let Some(_) = self.rev_parse(&ctx.path, "HEAD")? else {
            return Ok(PullReport::default());
        };

        let (ahead, behind) = self.ahead_behind(&ctx.path, "HEAD", &remote_ref)?;
        if behind == 0 {
            return Ok(PullReport::default());
        }

        if ahead == 0 {
            let ff = self.run_git(&ctx.path, &["merge", "--ff-only", &remote_ref])?;
            if ff.status.success() {
                return Ok(PullReport {
                    fast_forwarded: true,
                    rebased: false,
                    commits_applied: behind,
                });
            }
        }

        // Diverged: linear history via git rebase origin/<branch>
        let rb = self.run_git(&ctx.path, &["rebase", &remote_ref])?;
        if rb.status.success() {
            return Ok(PullReport {
                fast_forwarded: false,
                rebased: true,
                commits_applied: behind,
            });
        }

        // Collect conflicted files before aborting
        let diff_out = self.run_git(&ctx.path, &["diff", "--name-only", "--diff-filter=U"])?;
        let conflict_paths: Vec<PathBuf> = String::from_utf8_lossy(&diff_out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| PathBuf::from(l.trim()))
            .collect();

        let _ = self.run_git(&ctx.path, &["rebase", "--abort"]);

        Err(SyncError::Conflict(ConflictInfo {
            remote: ctx.remote.clone().unwrap_or_else(|| "origin".to_string()),
            branch: ctx.branch.clone(),
            paths: conflict_paths,
            remote_head: Some(remote_head),
        }))
    }

    fn commit(&self, ctx: &RepoCtx, req: &CommitRequest) -> Result<CommitReport, SyncError> {
        self.ensure_repo(&ctx.path)?;
        let norm_paths = Self::validate_rel_paths(&req.paths)?;

        // Fail-closed pre-commit secret guard BEFORE staging anything!
        Self::scan_paths_for_secrets(&ctx.path, &norm_paths)?;

        // Stage ONLY req.paths — never `git add -A`
        let mut add_args: Vec<&str> = Vec::with_capacity(norm_paths.len() + 2);
        add_args.push("add");
        add_args.push("--");
        for p in &norm_paths {
            add_args.push(p.as_str());
        }
        let add_out = self.run_git(&ctx.path, &add_args)?;
        if !add_out.status.success() {
            return Err(SyncError::Io(std::io::Error::other(
                String::from_utf8_lossy(&add_out.stderr).to_string(),
            )));
        }

        let full_msg = Self::format_commit_message(req);
        // Commit ONLY req.paths using `--only -- <paths>` so unrelated staged files are never swept in
        let mut commit_args: Vec<&str> = Vec::with_capacity(norm_paths.len() + 5);
        commit_args.push("commit");
        commit_args.push("--only");
        commit_args.push("-m");
        commit_args.push(&full_msg);
        commit_args.push("--");
        for p in &norm_paths {
            commit_args.push(p.as_str());
        }
        let commit_out = self.run_git(&ctx.path, &commit_args)?;
        if !commit_out.status.success() {
            let stderr = String::from_utf8_lossy(&commit_out.stderr);
            let stdout = String::from_utf8_lossy(&commit_out.stdout);
            if !stdout.contains("nothing to commit") && !stderr.contains("nothing to commit") {
                return Err(SyncError::Io(std::io::Error::other(format!(
                    "git commit failed: {stderr} {stdout}"
                ))));
            }
        }

        let commit = self.rev_parse(&ctx.path, "HEAD")?.unwrap_or_default();
        Ok(CommitReport {
            commit,
            paths: norm_paths.into_iter().map(PathBuf::from).collect(),
        })
    }

    fn push(&self, ctx: &RepoCtx) -> Result<PushReport, SyncError> {
        self.ensure_repo(&ctx.path)?;
        if ctx.remote.is_none() || !self.has_origin_remote(&ctx.path)? {
            return Ok(PushReport {
                pushed: false,
                rejected_reason: Some("no remote configured".to_string()),
            });
        }

        // Never force push shared branches!
        let out = self.run_git(&ctx.path, &["push", "-u", "origin", &ctx.branch])?;
        if out.status.success() {
            return Ok(PushReport {
                pushed: true,
                rejected_reason: None,
            });
        }

        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        let lower = stderr.to_lowercase();
        if lower.contains("non-fast-forward")
            || lower.contains("[rejected]")
            || lower.contains("fetch first")
        {
            return Ok(PushReport {
                pushed: false,
                rejected_reason: Some(stderr.trim().to_string()),
            });
        }

        Err(Self::classify_remote_error(&stderr))
    }

    fn isolate_conflict(
        &self,
        ctx: &RepoCtx,
        _info: &ConflictInfo,
    ) -> Result<ConflictBranch, SyncError> {
        self.ensure_repo(&ctx.path)?;
        // 1. Ensure no rebase in progress
        if ctx.path.join(".git/rebase-merge").exists()
            || ctx.path.join(".git/rebase-apply").exists()
        {
            let _ = self.run_git(&ctx.path, &["rebase", "--abort"]);
        }

        let commit = self
            .rev_parse(&ctx.path, "HEAD")?
            .ok_or_else(|| SyncError::NotARepo(ctx.path.clone()))?;

        // 2. Choose unique conflict branch name: conflict/<actor>-<YYYYMMDD-HHMM>[-N]
        let ts = Utc::now().format("%Y%m%d-%H%M").to_string();
        let base_name = format!("{}{}-{}", self.conflict_branch_prefix, ctx.actor.user, ts);
        let mut branch_name = base_name.clone();
        let mut suffix = 2u32;
        while self.ref_exists(&ctx.path, &format!("refs/heads/{branch_name}"))? {
            branch_name = format!("{base_name}-{suffix}");
            suffix += 1;
        }

        let br_out = self.run_git(&ctx.path, &["branch", &branch_name, "HEAD"])?;
        if !br_out.status.success() {
            return Err(SyncError::Io(std::io::Error::other(
                String::from_utf8_lossy(&br_out.stderr).to_string(),
            )));
        }

        // 3. Best-effort non-force push of conflict branch
        let mut pushed = false;
        if self.push_conflict_branch && ctx.remote.is_some() && self.has_origin_remote(&ctx.path)? {
            let push_out = self.run_git(&ctx.path, &["push", "origin", &branch_name])?;
            pushed = push_out.status.success();
        }

        // 4. Only reset working branch after verifying local conflict ref exists AND origin/<branch> exists
        let local_conflict_ref = format!("refs/heads/{branch_name}");
        let remote_ref = format!("origin/{}", ctx.branch);
        if self.ref_exists(&ctx.path, &local_conflict_ref)?
            && self.rev_parse(&ctx.path, &remote_ref)?.is_some()
        {
            let reset_out = self.run_git(&ctx.path, &["reset", "--hard", &remote_ref])?;
            if !reset_out.status.success() {
                return Err(SyncError::Io(std::io::Error::other(
                    String::from_utf8_lossy(&reset_out.stderr).to_string(),
                )));
            }
        }

        Ok(ConflictBranch {
            name: branch_name,
            commit,
            pushed,
        })
    }

    fn commit_proposal(
        &self,
        ctx: &RepoCtx,
        req: &CommitRequest,
        branch: &str,
    ) -> Result<ConflictBranch, SyncError> {
        self.ensure_repo(&ctx.path)?;
        let norm_paths = Self::validate_rel_paths(&req.paths)?;
        Self::scan_paths_for_secrets(&ctx.path, &norm_paths)?;

        // Ensure unique proposal branch name if already exists
        let mut branch_name = branch.to_string();
        let mut suffix = 2u32;
        while self.ref_exists(&ctx.path, &format!("refs/heads/{branch_name}"))? {
            branch_name = format!("{branch}-{suffix}");
            suffix += 1;
        }

        // Create and switch to proposal branch (preserves working tree changes written for req.paths)
        let co = self.run_git(&ctx.path, &["checkout", "-b", &branch_name])?;
        if !co.status.success() {
            return Err(SyncError::Io(std::io::Error::other(
                String::from_utf8_lossy(&co.stderr).to_string(),
            )));
        }

        let commit_res = self.commit(ctx, req);
        // Always switch back to main working branch so protected branch stays clean
        let _ = self.run_git(&ctx.path, &["checkout", &ctx.branch]);

        let report = commit_res?;
        let mut pushed = false;
        if ctx.remote.is_some() && self.has_origin_remote(&ctx.path)? {
            let push_out = self.run_git(&ctx.path, &["push", "origin", &branch_name])?;
            pushed = push_out.status.success();
        }
        let _ = norm_paths;

        Ok(ConflictBranch {
            name: branch_name,
            commit: report.commit,
            pushed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::{Actor, VaultId};
    use std::fs;
    use tempfile::TempDir;

    fn run(cwd: &Path, args: &[&str]) {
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
    }

    #[test]
    fn bare_repo_push_rebase_conflict_isolation_and_proposal() {
        let tmp = TempDir::new().unwrap();
        let bare = tmp.path().join("remote.git");
        let w1 = tmp.path().join("w1");
        let w2 = tmp.path().join("w2");
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&w1).unwrap();

        run(&bare, &["init", "--bare", "-b", "main"]);

        let backend = GitBackend::default();
        fs::write(w1.join(".gitignore"), ".onemind/\n").unwrap();
        fs::write(w1.join("README.md"), "# Vault\n").unwrap();
        backend
            .init_repo(
                &w1,
                "main",
                Some(bare.to_str().unwrap()),
                "dick",
                "dick@onemind.local",
                &[".gitignore", "README.md"],
            )
            .unwrap();

        let ctx1 = RepoCtx {
            vault: VaultId("team".into()),
            path: w1.clone(),
            remote: Some(bare.to_str().unwrap().to_string()),
            branch: "main".into(),
            actor: Actor {
                user: "dick".into(),
                model: "claude-opus-4-6".into(),
            },
        };

        // First push (-u)
        let p1 = backend.push(&ctx1).unwrap();
        assert!(p1.pushed);

        // Clone to w2
        run(tmp.path(), &["clone", bare.to_str().unwrap(), "w2"]);
        run(&w2, &["config", "--local", "user.name", "bob"]);
        run(
            &w2,
            &["config", "--local", "user.email", "bob@onemind.local"],
        );

        let ctx2 = RepoCtx {
            vault: VaultId("team".into()),
            path: w2.clone(),
            remote: Some(bare.to_str().unwrap().to_string()),
            branch: "main".into(),
            actor: Actor {
                user: "bob".into(),
                model: "gemini-2.5-pro".into(),
            },
        };

        // Concurrent non-conflicting commits: w1 writes a.md & pushes, w2 writes b.md -> push rejected -> pull rebase -> push succeeds
        fs::write(w1.join("a.md"), "from w1\n").unwrap();
        let rep1 = backend
            .commit(
                &ctx1,
                &CommitRequest {
                    paths: vec![PathBuf::from("a.md")],
                    message: "session(one-mind): add a".into(),
                    op_id: "op-1".into(),
                    actor: ctx1.actor.clone(),
                },
            )
            .unwrap();
        assert!(!rep1.commit.is_empty());
        assert!(backend.push(&ctx1).unwrap().pushed);

        // Verify trailers exist in commit message
        let log_out = Command::new("git")
            .current_dir(&w1)
            .args(["log", "-1", "--pretty=%B"])
            .output()
            .unwrap();
        let log_str = String::from_utf8_lossy(&log_out.stdout);
        assert!(log_str.contains("Onemind-Actor: dick/claude-opus-4-6"));
        assert!(log_str.contains("Onemind-Op: op-1"));

        fs::write(w2.join("b.md"), "from w2\n").unwrap();
        backend
            .commit(
                &ctx2,
                &CommitRequest {
                    paths: vec![PathBuf::from("b.md")],
                    message: "session(one-mind): add b".into(),
                    op_id: "op-2".into(),
                    actor: ctx2.actor.clone(),
                },
            )
            .unwrap();
        let p2_first = backend.push(&ctx2).unwrap();
        assert!(!p2_first.pushed);
        let pull2 = backend.pull(&ctx2).unwrap();
        assert!(pull2.rebased);
        assert!(backend.push(&ctx2).unwrap().pushed);

        // Rebase conflict + automatic isolation to conflict/<actor>-<ts>
        backend.pull(&ctx1).unwrap();
        fs::write(w1.join("shared.md"), "line from w1\n").unwrap();
        backend
            .commit(
                &ctx1,
                &CommitRequest {
                    paths: vec![PathBuf::from("shared.md")],
                    message: "handoff(one-mind): w1".into(),
                    op_id: "op-3".into(),
                    actor: ctx1.actor.clone(),
                },
            )
            .unwrap();
        assert!(backend.push(&ctx1).unwrap().pushed);

        fs::write(w2.join("shared.md"), "conflicting line from w2\n").unwrap();
        backend
            .commit(
                &ctx2,
                &CommitRequest {
                    paths: vec![PathBuf::from("shared.md")],
                    message: "handoff(one-mind): w2".into(),
                    op_id: "op-4".into(),
                    actor: ctx2.actor.clone(),
                },
            )
            .unwrap();

        let conflict_err = backend.pull(&ctx2).unwrap_err();
        let SyncError::Conflict(info) = conflict_err else {
            panic!("expected conflict");
        };
        let iso = backend.isolate_conflict(&ctx2, &info).unwrap();
        assert!(iso.name.starts_with("conflict/bob-"));
        assert!(iso.pushed);
        // Main branch in w2 is clean and matches remote (no conflict markers!)
        let content = fs::read_to_string(w2.join("shared.md")).unwrap();
        assert_eq!(content, "line from w1\n");
        assert!(!content.contains("<<<<<<"));

        // Proposal branch leaves main untouched
        let main_before = backend.rev_parse(&w1, "HEAD").unwrap();
        fs::write(w1.join("prop.md"), "proposal content\n").unwrap();
        let prop = backend
            .commit_proposal(
                &ctx1,
                &CommitRequest {
                    paths: vec![PathBuf::from("prop.md")],
                    message: "proposal(one-mind): new adr".into(),
                    op_id: "op-5".into(),
                    actor: ctx1.actor.clone(),
                },
                "proposal/dick-20261221-1000",
            )
            .unwrap();
        assert!(prop.pushed);
        assert_eq!(backend.rev_parse(&w1, "HEAD").unwrap(), main_before);
        assert!(!w1.join("prop.md").exists());

        // Pre-commit secret guard blocks plaintext credentials in Markdown AND plaintext values in secrets/*.enc.yaml
        fs::write(
            w1.join("leak.md"),
            format!("token = ghp_{}\n", "z".repeat(36)),
        )
        .unwrap();
        let err_md = backend
            .commit(
                &ctx1,
                &CommitRequest {
                    paths: vec![PathBuf::from("leak.md")],
                    message: "should fail".into(),
                    op_id: "op-6".into(),
                    actor: ctx1.actor.clone(),
                },
            )
            .unwrap_err();
        assert!(matches!(
            err_md,
            SyncError::SecretGuardBlocked {
                is_secret_file: false,
                ..
            }
        ));

        fs::create_dir_all(w1.join("secrets")).unwrap();
        fs::write(
            w1.join("secrets/bad.enc.yaml"),
            "handle: secret://team/bad\npurpose: bad\nowner: dick\nrotated_at: \"2026-12-25T00:00:00Z\"\nformat: env\ndata:\n  API_KEY: raw_plaintext_oops\n",
        )
        .unwrap();
        let err_sec = backend
            .commit(
                &ctx1,
                &CommitRequest {
                    paths: vec![PathBuf::from("secrets/bad.enc.yaml")],
                    message: "should fail".into(),
                    op_id: "op-7".into(),
                    actor: ctx1.actor.clone(),
                },
            )
            .unwrap_err();
        assert!(matches!(
            err_sec,
            SyncError::SecretGuardBlocked {
                is_secret_file: true,
                ..
            }
        ));
    }
}
