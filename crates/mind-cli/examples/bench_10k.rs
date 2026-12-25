use mind_core::schema::{DocStatus, DocType};
use mind_index::{SearchMode, SearchQuery, VaultIndex};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64) * p).ceil() as usize;
    sorted[idx.saturating_sub(1).min(sorted.len() - 1)]
}

fn main() {
    let bin_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/release/onemind"));

    let tmp_dir = std::env::temp_dir().join(format!("onemind-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let vault_root = tmp_dir.join("vault-10k");
    fs::create_dir_all(vault_root.join("decisions")).unwrap();
    fs::create_dir_all(vault_root.join("sessions/2026-12")).unwrap();
    fs::create_dir_all(vault_root.join("knowledge")).unwrap();

    // 1. Cold start benchmark (20 runs) if release binary exists
    if bin_path.is_file() {
        let mut ver_times = Vec::with_capacity(20);
        for _ in 0..20 {
            let t0 = Instant::now();
            let out = Command::new(&bin_path).arg("--version").output().unwrap();
            assert!(out.status.success());
            ver_times.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        ver_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "Cold start (`onemind --version`, 20 runs): p50={:.2}ms p95={:.2}ms max={:.2}ms (target < 50ms)",
            percentile(&ver_times, 0.50),
            percentile(&ver_times, 0.95),
            ver_times.last().copied().unwrap_or(0.0)
        );

        // Cold start `onemind mcp` initialize
        let cfg_path = tmp_dir.join("onemind.toml");
        fs::write(
            &cfg_path,
            format!(
                "version = 1\n[general]\nactor = \"dick\"\n[[vaults]]\nname = \"bench\"\nkind = \"team\"\npath = \"{}\"\nbackend = \"none\"\n",
                vault_root.display()
            ),
        )
        .unwrap();

        let mut mcp_times = Vec::with_capacity(20);
        for _ in 0..20 {
            let t0 = Instant::now();
            let mut child = Command::new(&bin_path)
                .args(["--config", cfg_path.to_str().unwrap(), "mcp"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            {
                let stdin = child.stdin.as_mut().unwrap();
                writeln!(
                    stdin,
                    r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18"}}}}"#
                )
                .unwrap();
            }
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            assert!(String::from_utf8_lossy(&out.stdout).contains("onemind"));
            mcp_times.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        mcp_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "Cold start (`onemind mcp` initialize, 20 runs): p50={:.2}ms p95={:.2}ms max={:.2}ms (target < 50ms)",
            percentile(&mcp_times, 0.50),
            percentile(&mcp_times, 0.95),
            mcp_times.last().copied().unwrap_or(0.0)
        );
    }

    // 2. Generate 10,000 simulated Markdown documents (20% Chinese, 80% English) with Wikilinks
    let total_docs = 10_000usize;
    let gen_start = Instant::now();
    for i in 1..=total_docs {
        let is_zh = i % 5 == 0;
        let link_target = if i > 1 {
            format!("[[know-note-{:05}]]", i - 1)
        } else {
            String::new()
        };
        let proj = if i % 3 == 0 { "one-mind" } else { "a2a-link" };
        let (title, summary, body) = if is_zh {
            (
                format!("联邦记忆检索与跨模型续跑设计 #{i}"),
                format!("关于分布式知识库、时间覆盖与并发乐观锁的实践摘要 #{i}"),
                format!(
                    "本文记录跨模型续跑架构中的 SQLite FTS5 全文检索、双链图谱与多仓联邦同步策略。关联节点：{link_target}。关键词：联邦治理、增量索引、零明文密钥。\n"
                ),
            )
        } else {
            (
                format!("Federated Memory Architecture Note #{i}"),
                format!("Summary of federated vault indexing and cross-model resume #{i}"),
                format!(
                    "This engineering note covers SQLite FTS5 ranking, Wikilinks graph traversal, ETag optimistic locking, and Git rebase conflict isolation. Related: {link_target}. Tags: rust, onemind, topic-{}.\n",
                    i % 50
                ),
            )
        };

        let slug = format!("note-{i:05}");
        let content = format!(
            "---\nschema_version: 1\nid: know-{slug}\ntype: knowledge\ntitle: \"{title}\"\nstatus: active\nproject: {proj}\ncreated_at: 2026-12-21T09:00:00Z\nupdated_at: 2026-12-21T09:00:00Z\nrevision: 1\nauthor: dick\nauthor_model: claude-opus-4-6\ntags: [bench, topic-{}]\nslug: {slug}\nsummary: \"{summary}\"\nconfidence: high\nsources: []\n---\n\n{body}",
            i % 50
        );
        fs::write(vault_root.join(format!("knowledge/{slug}.md")), content).unwrap();
    }
    println!(
        "Generated {total_docs} Markdown notes in {:.2}s",
        gen_start.elapsed().as_secs_f64()
    );

    // 3. Full index rebuild benchmark (target < 10s)
    let mut idx = VaultIndex::open("bench", &vault_root, HashSet::from(["bench".into()])).unwrap();
    let rb_start = Instant::now();
    let stats = idx.rebuild_all().unwrap();
    let rb_secs = rb_start.elapsed().as_secs_f64();
    println!(
        "Full index rebuild ({} docs, {} links, {} errors): {:.2}s (target < 10s)",
        stats.indexed, stats.links, stats.errors, rb_secs
    );
    assert_eq!(stats.indexed, total_docs);

    // 4. Separate FTS5, Vector, and RRF Hybrid benchmarks over 10,000 documents
    let run_mode_bench = |label: &str, queries: &[&str], mode: SearchMode| {
        let mut latencies = Vec::with_capacity(queries.len() * 10);
        // Warm up vector cache once for vector/hybrid if applicable
        let _ = idx.search(&SearchQuery {
            query: queries[0].to_string(),
            types: Some(vec![DocType::Knowledge]),
            project: None,
            statuses: vec![DocStatus::Active],
            limit: 20,
            offset: 0,
            mode,
            depth: 1,
            snippet: true,
        });
        for round in 0..10 {
            for &q in queries {
                let t0 = Instant::now();
                let hits = idx
                    .search(&SearchQuery {
                        query: q.to_string(),
                        types: Some(vec![DocType::Knowledge]),
                        project: if round % 2 == 0 {
                            Some("one-mind".into())
                        } else {
                            None
                        },
                        statuses: vec![DocStatus::Active],
                        limit: 20,
                        offset: 0,
                        mode,
                        depth: 1,
                        snippet: true,
                    })
                    .unwrap();
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                assert!(!hits.is_empty(), "expected hits for query '{q}' ({label})");
                latencies.push(ms);
            }
        }
        latencies.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "10k docs {label} ({} queries): p50={:.2}ms p95={:.2}ms max={:.2}ms",
            latencies.len(),
            percentile(&latencies, 0.50),
            percentile(&latencies, 0.95),
            latencies.last().copied().unwrap_or(0.0)
        );
    };

    run_mode_bench(
        "FTS5 + filter (target p95 < 20ms)",
        &[
            "federated vault",
            "跨模型续跑",
            "optimistic locking",
            "联邦治理",
        ],
        SearchMode::Fts,
    );
    run_mode_bench(
        "Vector semantic search",
        &[
            "federated vault",
            "跨模型续跑",
            "并发冲突与防覆盖策略",
            "cross device continuation",
        ],
        SearchMode::Vector,
    );
    run_mode_bench(
        "Hybrid RRF (FTS5 + Vector + 1-hop graph)",
        &[
            "federated vault",
            "跨模型续跑",
            "optimistic locking",
            "联邦治理",
            "并发冲突与防覆盖策略",
        ],
        SearchMode::Hybrid,
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}
