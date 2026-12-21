use crate::db::VaultIndex;
use mind_core::error::{ErrorCode, MindError};
use mind_core::scope::{is_private_path, is_secret_path};
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};

/// Incremental file watcher backed by `notify`.
/// Strictly read-only with respect to Markdown files; never modifies human notes.
pub struct VaultWatcher {
    _watcher: RecommendedWatcher,
    rx: Receiver<notify::Result<Event>>,
    vault_root: PathBuf,
}

impl VaultWatcher {
    pub fn start(vault_root: impl AsRef<Path>) -> Result<Self, MindError> {
        let vault_root = vault_root.as_ref().to_path_buf();
        let (tx, rx) = mpsc::channel();
        let mut watcher = RecommendedWatcher::new(
            move |res| {
                let _ = tx.send(res);
            },
            Config::default(),
        )
        .map_err(|e| {
            MindError::new(
                ErrorCode::EIndexUnavailable,
                format!("failed to create file watcher: {e}"),
            )
        })?;

        watcher
            .watch(&vault_root, RecursiveMode::Recursive)
            .map_err(|e| {
                MindError::new(
                    ErrorCode::EIndexUnavailable,
                    format!("failed to watch vault '{}': {e}", vault_root.display()),
                )
            })?;

        Ok(Self {
            _watcher: watcher,
            rx,
            vault_root,
        })
    }

    /// Drain pending filesystem events and apply incremental index updates.
    /// Returns the number of Markdown paths refreshed.
    pub fn drain_and_apply(&self, index: &mut VaultIndex) -> Result<usize, MindError> {
        let mut touched: HashSet<String> = HashSet::new();
        while let Ok(res) = self.rx.try_recv() {
            let Ok(event) = res else { continue };
            match event.kind {
                EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_) => {
                    for path in event.paths {
                        if path.extension().and_then(|s| s.to_str()) != Some("md") {
                            continue;
                        }
                        let Ok(rel) = path.strip_prefix(&self.vault_root) else {
                            continue;
                        };
                        let rel_str = rel.to_string_lossy().replace('\\', "/");
                        if rel_str.starts_with(".onemind/")
                            || rel_str.starts_with(".git/")
                            || rel_str.starts_with(".obsidian/")
                            || is_private_path(&rel_str)
                            || is_secret_path(&rel_str)
                        {
                            continue;
                        }
                        touched.insert(rel_str);
                    }
                }
                _ => {}
            }
        }

        let count = touched.len();
        for rel in touched {
            if self.vault_root.join(&rel).is_file() {
                index.index_file(&rel)?;
            } else {
                index.remove_file(&rel)?;
            }
        }
        Ok(count)
    }
}
