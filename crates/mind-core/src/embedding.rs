use crate::error::{ErrorCode, MindError};
use crate::tokens::is_cjk;
use std::collections::HashMap;
use std::sync::OnceLock;

pub const DEFAULT_EMBEDDING_DIM: usize = 256;
pub const LOCAL_EMBEDDER_MODEL_ID: &str = "onemind-local-v1";

/// Pluggable text embedding abstraction (M3).
/// Built-in `LocalSemanticEmbedder` runs 100% offline with zero external model weights or services;
/// external or local ONNX/HTTP providers can implement this trait behind `[embedding]` config.
pub trait Embedder: Send + Sync {
    fn model_id(&self) -> &str;
    fn dimensions(&self) -> usize;
    fn embed(&self, text: &str) -> Result<Vec<f32>, MindError>;
}

/// Zero-dependency pure-Rust local semantic embedder combining:
/// 1. Bilingual (ZH + EN) semantic concept projection clusters (cross-lingual & synonym recall)
/// 2. Stemmed English/ASCII lexical tokens with sublinear TF weighting
/// 3. Character 3-grams and 4-grams (morphological & subword similarity)
/// 4. CJK unigrams, bigrams, and trigrams
///
/// Projected into an L2-normalized dense vector via deterministic signed feature hashing.
#[derive(Debug, Clone)]
pub struct LocalSemanticEmbedder {
    dim: usize,
    model: String,
}

impl Default for LocalSemanticEmbedder {
    fn default() -> Self {
        Self::new(DEFAULT_EMBEDDING_DIM)
    }
}

impl LocalSemanticEmbedder {
    pub fn new(dim: usize) -> Self {
        let clamped = dim.clamp(32, 2048);
        Self {
            dim: clamped,
            model: format!("{LOCAL_EMBEDDER_MODEL_ID}-{clamped}d"),
        }
    }

    pub fn with_model_id(mut self, model: impl Into<String>) -> Self {
        self.model = model.into();
        self
    }

    /// Deterministic embedding computation (infallible for valid UTF-8 text).
    /// Zero-allocation feature hashing over `u64` FNV-1a keys + O(1) preindexed bilingual concept table.
    pub fn embed_text(&self, text: &str) -> Vec<f32> {
        let mut vec = vec![0.0_f32; self.dim];
        if text.trim().is_empty() {
            return vec;
        }

        let mut token_counts: HashMap<u64, u32> = HashMap::with_capacity(64);
        let mut ngram_counts: HashMap<u64, u32> = HashMap::with_capacity(128);
        let mut cjk_counts: HashMap<(u64, u8), u32> = HashMap::with_capacity(64);
        let mut concept_hits: HashMap<usize, u32> = HashMap::with_capacity(16);

        let ascii_index = ascii_concept_index();
        let cjk_keywords = cjk_concept_keywords();

        // 1. Extract ASCII/Latin tokens + stems + char n-grams, and CJK runs
        let mut ascii_buf = String::with_capacity(32);
        let mut padded_buf = Vec::with_capacity(36);
        let mut cjk_run: Vec<char> = Vec::with_capacity(32);
        let mut cjk_str_buf = String::with_capacity(96);

        let flush_ascii = |buf: &mut String,
                           padded: &mut Vec<u8>,
                           tokens: &mut HashMap<u64, u32>,
                           ngrams: &mut HashMap<u64, u32>,
                           concepts: &mut HashMap<usize, u32>| {
            if buf.is_empty() {
                return;
            }
            if buf.len() >= 2 && !is_en_stopword(buf) {
                let tok = buf.as_str();
                *tokens
                    .entry(fnv1a_64_prefixed(b'w', tok.as_bytes()))
                    .or_insert(0) += 1;

                if let Some(cids) = ascii_index.get(tok) {
                    for &cid in cids {
                        *concepts.entry(cid).or_insert(0) += 1;
                    }
                }

                let stem = stem_en_slice(tok);
                if stem != tok && stem.len() >= 2 {
                    *tokens
                        .entry(fnv1a_64_prefixed(b'w', stem.as_bytes()))
                        .or_insert(0) += 1;
                    if let Some(cids) = ascii_index.get(stem) {
                        for &cid in cids {
                            *concepts.entry(cid).or_insert(0) += 1;
                        }
                    }
                }

                // Character 3-grams and 4-grams for morphological similarity (zero allocations)
                if tok.len() >= 3 {
                    padded.clear();
                    padded.push(b'^');
                    padded.extend_from_slice(tok.as_bytes());
                    padded.push(b'$');
                    for w in padded.windows(3) {
                        *ngrams.entry(fnv1a_64_prefixed(b'g', w)).or_insert(0) += 1;
                    }
                    if padded.len() >= 4 {
                        for w in padded.windows(4) {
                            *ngrams.entry(fnv1a_64_prefixed(b'g', w)).or_insert(0) += 1;
                        }
                    }
                }
            }
            buf.clear();
        };

        let flush_cjk = |run: &mut Vec<char>,
                         str_buf: &mut String,
                         cjk: &mut HashMap<(u64, u8), u32>,
                         concepts: &mut HashMap<usize, u32>| {
            if run.is_empty() {
                return;
            }
            str_buf.clear();
            for &ch in run.iter() {
                str_buf.push(ch);
            }
            for &(kw, cid) in cjk_keywords {
                if str_buf.contains(kw) {
                    *concepts.entry(cid).or_insert(0) += 1;
                }
            }

            let mut utf8_tmp = [0u8; 12];
            for &ch in run.iter() {
                let s = ch.encode_utf8(&mut utf8_tmp[..4]);
                let h = fnv1a_64_prefixed(b'c', s.as_bytes());
                *cjk.entry((h, 1)).or_insert(0) += 1;
            }
            for w in run.windows(2) {
                let l0 = w[0].encode_utf8(&mut utf8_tmp[..4]).len();
                let l1 = w[1].encode_utf8(&mut utf8_tmp[l0..l0 + 4]).len();
                let h = fnv1a_64_prefixed(b'c', &utf8_tmp[..l0 + l1]);
                *cjk.entry((h, 2)).or_insert(0) += 1;
            }
            for w in run.windows(3) {
                let l0 = w[0].encode_utf8(&mut utf8_tmp[..4]).len();
                let l1 = w[1].encode_utf8(&mut utf8_tmp[l0..l0 + 4]).len();
                let l2 = w[2].encode_utf8(&mut utf8_tmp[l0 + l1..l0 + l1 + 4]).len();
                let h = fnv1a_64_prefixed(b'c', &utf8_tmp[..l0 + l1 + l2]);
                *cjk.entry((h, 3)).or_insert(0) += 1;
            }
            run.clear();
        };

        for ch in text.chars() {
            if ch.is_ascii_alphanumeric() {
                flush_cjk(
                    &mut cjk_run,
                    &mut cjk_str_buf,
                    &mut cjk_counts,
                    &mut concept_hits,
                );
                ascii_buf.push(ch.to_ascii_lowercase());
            } else if is_cjk(ch) {
                flush_ascii(
                    &mut ascii_buf,
                    &mut padded_buf,
                    &mut token_counts,
                    &mut ngram_counts,
                    &mut concept_hits,
                );
                cjk_run.push(ch);
            } else {
                flush_ascii(
                    &mut ascii_buf,
                    &mut padded_buf,
                    &mut token_counts,
                    &mut ngram_counts,
                    &mut concept_hits,
                );
                flush_cjk(
                    &mut cjk_run,
                    &mut cjk_str_buf,
                    &mut cjk_counts,
                    &mut concept_hits,
                );
            }
        }
        flush_ascii(
            &mut ascii_buf,
            &mut padded_buf,
            &mut token_counts,
            &mut ngram_counts,
            &mut concept_hits,
        );
        flush_cjk(
            &mut cjk_run,
            &mut cjk_str_buf,
            &mut cjk_counts,
            &mut concept_hits,
        );

        // 2. Project bilingual semantic concept clusters (high weight, multi-coordinate spread)
        for (cid, count) in concept_hits {
            let tf = 1.0 + (count as f32).ln();
            let weight = 3.2 * tf;
            for salt in 0..4u64 {
                let h = fnv1a_64_concept(cid as u64, salt);
                add_signed_hash(&mut vec, h, weight);
            }
        }

        // 3. Project English lexical + stemmed tokens
        for (h, count) in token_counts {
            let tf = 1.0 + (count as f32).ln();
            add_signed_hash(&mut vec, h, 1.6 * tf);
        }

        // 4. Project subword char n-grams
        for (h, count) in ngram_counts {
            let tf = 1.0 + (count as f32).ln();
            add_signed_hash(&mut vec, h, 0.55 * tf);
        }

        // 5. Project CJK n-grams (bigrams/trigrams weighted higher than unigrams)
        for ((h, char_len), count) in cjk_counts {
            let tf = 1.0 + (count as f32).ln();
            let w = match char_len {
                1 => 0.45 * tf,
                2 => 1.5 * tf,
                _ => 1.2 * tf,
            };
            add_signed_hash(&mut vec, h, w);
        }

        l2_normalize(&mut vec);
        vec
    }
}

impl Embedder for LocalSemanticEmbedder {
    fn model_id(&self) -> &str {
        &self.model
    }

    fn dimensions(&self) -> usize {
        self.dim
    }

    fn embed(&self, text: &str) -> Result<Vec<f32>, MindError> {
        if self.dim == 0 {
            return Err(MindError::new(
                ErrorCode::EConfigInvalid,
                "embedding dimensions must be > 0",
            ));
        }
        Ok(self.embed_text(text))
    }
}

/// Quantize a unit L2-normalized `f32` embedding vector to compact signed 8-bit integers (`[-127, 127]`).
/// For a 256-dim vector, this takes only 256 bytes per document in SQLite.
pub fn quantize_i8(v: &[f32]) -> Vec<i8> {
    v.iter()
        .map(|&x| (x * 127.0).round().clamp(-127.0, 127.0) as i8)
        .collect()
}

/// Pack quantized `i8` vector into raw bytes for SQLite BLOB storage.
pub fn i8_to_blob(v: &[i8]) -> Vec<u8> {
    v.iter().map(|&x| x as u8).collect()
}

/// Unpack raw SQLite BLOB bytes back into `i8` vector.
pub fn blob_to_i8(blob: &[u8]) -> Vec<i8> {
    blob.iter().map(|&b| b as i8).collect()
}

/// Compute exact cosine similarity between two quantized `i8` vectors in `[-1.0, 1.0]`.
pub fn cosine_i8(a: &[i8], b: &[i8]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot: i32 = 0;
    let mut na: i32 = 0;
    let mut nb: i32 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xi = x as i32;
        let yi = y as i32;
        dot += xi * yi;
        na += xi * xi;
        nb += yi * yi;
    }
    if na == 0 || nb == 0 {
        return 0.0;
    }
    (dot as f32) / ((na as f32).sqrt() * (nb as f32).sqrt())
}

/// Compute exact cosine similarity between two `f32` vectors in `[-1.0, 1.0]`.
pub fn cosine_f32(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut na = 0.0_f32;
    let mut nb = 0.0_f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    if na == 0.0 || nb == 0.0 {
        return 0.0;
    }
    dot / (na.sqrt() * nb.sqrt())
}

/// Reciprocal Rank Fusion (RRF) contribution for a 1-based rank position.
pub fn rrf_score(rank_1based: usize, k: f64, weight: f64) -> f64 {
    weight / (k + rank_1based as f64)
}

fn l2_normalize(v: &mut [f32]) {
    let norm_sq: f32 = v.iter().map(|x| x * x).sum();
    if norm_sq > 1e-12 {
        let inv = norm_sq.sqrt().recip();
        for x in v.iter_mut() {
            *x *= inv;
        }
    }
}

fn fnv1a_64_prefixed(prefix: u8, bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    hash ^= prefix as u64;
    hash = hash.wrapping_mul(0x100000001b3);
    hash ^= b':' as u64;
    hash = hash.wrapping_mul(0x100000001b3);
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn fnv1a_64_concept(cid: u64, salt: u64) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in cid.to_le_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    for b in salt.to_le_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash ^= 0x9e3779b97f4a7c15;
    hash = hash.wrapping_mul(0x100000001b3);
    hash
}

fn add_signed_hash(vec: &mut [f32], h: u64, weight: f32) {
    let idx = (h as usize) % vec.len();
    let sign = if ((h >> 63) & 1) == 0 {
        1.0_f32
    } else {
        -1.0_f32
    };
    vec[idx] += sign * weight;
}

fn is_en_stopword(s: &str) -> bool {
    matches!(
        s,
        "the"
            | "and"
            | "for"
            | "with"
            | "that"
            | "this"
            | "from"
            | "are"
            | "was"
            | "were"
            | "have"
            | "has"
            | "had"
            | "not"
            | "but"
            | "you"
            | "all"
            | "can"
            | "into"
            | "its"
            | "our"
            | "use"
            | "using"
            | "used"
            | "will"
            | "when"
            | "where"
            | "which"
            | "their"
            | "there"
            | "about"
            | "also"
    )
}

/// Lightweight Porter-inspired English suffix stemmer (zero allocations).
fn stem_en_slice(word: &str) -> &str {
    for suffix in [
        "izations", "ization", "ational", "fulness", "ousness", "iveness", "ements", "ement",
        "ations", "ation", "ities", "ality", "ingly", "edly", "ments", "ment", "ness", "ings",
        "ing", "ions", "ion", "able", "ible", "ally", "ical", "ated", "ates", "ies", "ied", "ers",
        "est", "ful", "less", "ous", "ive", "ize", "ise", "ed", "es", "er", "ly", "al", "s",
    ] {
        if let Some(stem) = word.strip_suffix(suffix)
            && stem.len() >= 3
        {
            return stem;
        }
    }
    word
}

/// Curated bilingual (EN + ZH) semantic concept clusters.
/// Terms in the same slice share semantic coordinates so queries and notes with non-overlapping
/// surface words (or across Chinese and English) achieve strong cosine similarity offline.
const CONCEPT_CLUSTERS: &[&[&str]] = &[
    // 0: Secrets / credentials / tokens / passwords
    &[
        "secret",
        "credential",
        "credentials",
        "password",
        "passwd",
        "token",
        "apikey",
        "key",
        "keys",
        "plaintext",
        "leak",
        "leaks",
        "exposure",
        "redact",
        "redaction",
        "broker",
        "sops",
        "age",
        "密钥",
        "秘钥",
        "凭据",
        "凭证",
        "密码",
        "口令",
        "明文",
        "泄露",
        "脱敏",
        "密钥代理",
        "密文",
    ],
    // 1: Encryption / cryptography / signatures
    &[
        "encrypt",
        "encrypted",
        "encryption",
        "decrypt",
        "decryption",
        "cipher",
        "ciphertext",
        "crypto",
        "aes",
        "gcm",
        "ed25519",
        "signature",
        "sign",
        "signed",
        "verify",
        "verification",
        "pubkey",
        "recipient",
        "rotate",
        "rotation",
        "加密",
        "解密",
        "签名",
        "验签",
        "公钥",
        "私钥",
        "轮换",
        "防篡改",
    ],
    // 2: Cold storage / archive / object store / S3 / R2 / backup
    &[
        "archive",
        "archived",
        "archiving",
        "cold",
        "s3",
        "r2",
        "cloudflare",
        "minio",
        "bucket",
        "object",
        "blob",
        "storage",
        "backup",
        "transcript",
        "transcripts",
        "sigv4",
        "aws",
        "offload",
        "attachment",
        "冷存储",
        "冷归档",
        "冷存",
        "归档",
        "对象存储",
        "备份",
        "冷热分离",
        "原始对话",
        "大文件",
        "附件",
    ],
    // 3: Cross-model / cross-device resume / handoff / continuation
    &[
        "resume",
        "handoff",
        "checkpoint",
        "continue",
        "continuation",
        "switch",
        "context",
        "snapshot",
        "pointer",
        "relay",
        "device",
        "machine",
        "cross",
        "session",
        "续跑",
        "交接",
        "接力",
        "换模型",
        "跨模型",
        "跨设备",
        "快照",
        "上下文",
        "指针",
        "接着干",
        "无缝",
    ],
    // 4: Vector / semantic search / embedding / RRF / retrieval
    &[
        "vector",
        "embedding",
        "embeddings",
        "semantic",
        "similarity",
        "cosine",
        "rrf",
        "fusion",
        "hybrid",
        "search",
        "retrieval",
        "recall",
        "ranking",
        "bm25",
        "fts",
        "fts5",
        "query",
        "index",
        "向量",
        "嵌入",
        "语义",
        "检索",
        "搜索",
        "召回",
        "混合排序",
        "相似度",
        "索引",
        "全文",
    ],
    // 5: Graph / wikilinks / knowledge / notes
    &[
        "graph",
        "wikilink",
        "wikilinks",
        "link",
        "links",
        "neighbor",
        "neighbors",
        "knowledge",
        "obsidian",
        "markdown",
        "note",
        "notes",
        "frontmatter",
        "vault",
        "consolidate",
        "consolidation",
        "双链",
        "图谱",
        "知识库",
        "知识卡",
        "笔记",
        "记忆",
        "整理",
        "沉淀",
    ],
    // 6: Concurrency / optimistic locking / ETag / conflict / rebase
    &[
        "concurrency",
        "concurrent",
        "optimistic",
        "lock",
        "locking",
        "etag",
        "revision",
        "conflict",
        "conflicts",
        "isolation",
        "rebase",
        "atomic",
        "race",
        "stale",
        "mismatch",
        "并发",
        "乐观锁",
        "冲突",
        "隔离",
        "原子写",
        "防覆盖",
        "锁",
    ],
    // 7: Temporal supersession / decisions / ADR / outdated / deprecated
    &[
        "supersede",
        "superseded",
        "supersession",
        "temporal",
        "outdated",
        "obsolete",
        "deprecated",
        "expired",
        "replace",
        "replaced",
        "decision",
        "decisions",
        "adr",
        "policy",
        "时间覆盖",
        "覆盖",
        "取代",
        "过期",
        "作废",
        "废弃",
        "决策",
        "旧结论",
    ],
    // 8: Federation / multi-vault / routing / priority / governance
    &[
        "federation",
        "federated",
        "multivault",
        "vaults",
        "priority",
        "arbitration",
        "routing",
        "scope",
        "governance",
        "team",
        "personal",
        "project",
        "codeowners",
        "proposal",
        "联邦",
        "多仓",
        "优先级",
        "裁决",
        "路由",
        "治理",
        "权限",
        "提案",
        "团队",
        "个人",
    ],
    // 9: Approval / authorization / preauth / audit / A2A-Link
    &[
        "a2a",
        "approval",
        "approve",
        "approved",
        "preauth",
        "preauthorization",
        "authorize",
        "authorization",
        "authorized",
        "unauthorized",
        "audit",
        "receipt",
        "revocation",
        "gate",
        "guard",
        "failclosed",
        "审批",
        "授权",
        "预授权",
        "审计",
        "审计链",
        "门控",
        "风控",
        "拦截",
        "拒绝",
    ],
    // 10: Sync / Git / offline / distributed / remote
    &[
        "sync",
        "synchronize",
        "synchronization",
        "git",
        "commit",
        "push",
        "pull",
        "fetch",
        "branch",
        "remote",
        "offline",
        "local",
        "pending",
        "sharded",
        "同步",
        "离线",
        "断网",
        "提交",
        "推送",
        "拉取",
        "分支",
        "远端",
        "本地优先",
    ],
    // 11: Performance / latency / fast / benchmark / lightweight / binary
    &[
        "performance",
        "latency",
        "fast",
        "speed",
        "benchmark",
        "coldstart",
        "startup",
        "lightweight",
        "binary",
        "size",
        "memory",
        "rss",
        "millisecond",
        "p95",
        "p50",
        "性能",
        "延迟",
        "轻快",
        "冷启动",
        "基准",
        "体积",
        "单二进制",
        "毫秒",
        "内存",
    ],
    // 12: Privacy / isolation / restricted / deny
    &[
        "private",
        "privacy",
        "restricted",
        "deny",
        "denied",
        "forbidden",
        "hidden",
        "invisible",
        "confidential",
        "私有",
        "隐私",
        "不可见",
        "屏蔽",
        "禁止访问",
        "保密",
    ],
    // 13: Database / SQLite / persistence / schema / migration
    &[
        "database",
        "sqlite",
        "sql",
        "schema",
        "table",
        "rebuild",
        "derived",
        "cache",
        "wal",
        "integrity",
        "checksum",
        "sha256",
        "hash",
        "数据库",
        "重建",
        "派生",
        "校验",
        "完整性",
        "哈希",
        "篡改",
    ],
    // 14: Architecture / crate / modularity / boundary / trait / plugin
    &[
        "architecture",
        "crate",
        "module",
        "boundary",
        "dependency",
        "trait",
        "pluggable",
        "backend",
        "adapter",
        "interface",
        "contract",
        "mcp",
        "cli",
        "架构",
        "边界",
        "依赖",
        "解耦",
        "可插拔",
        "适配器",
        "契约",
        "协议",
        "接口",
    ],
    // 15: Goal / milestone / roadmap / planning / alignment
    &[
        "goal",
        "goals",
        "northstar",
        "milestone",
        "milestones",
        "roadmap",
        "align",
        "alignment",
        "objective",
        "nongoal",
        "constraint",
        "目标",
        "北极星",
        "里程碑",
        "路线图",
        "对齐",
        "约束",
        "范围",
    ],
    // 16: Testing / CI / quality / verification / reliability
    &[
        "test",
        "tests",
        "testing",
        "ci",
        "clippy",
        "fmt",
        "regression",
        "e2e",
        "integration",
        "mock",
        "fixture",
        "assert",
        "测试",
        "验证",
        "回归",
        "验收",
        "门禁",
        "质量",
    ],
    // 17: AI / LLM / model / agent / prompt / tokens / budget
    &[
        "agent",
        "agents",
        "model",
        "models",
        "llm",
        "claude",
        "gemini",
        "gpt",
        "codex",
        "token",
        "tokens",
        "budget",
        "truncate",
        "prompt",
        "智能体",
        "模型",
        "预算",
        "裁剪",
        "大模型",
    ],
    // 18: Network / HTTP / TLS / endpoint / server / client
    &[
        "http",
        "https",
        "tls",
        "endpoint",
        "server",
        "client",
        "request",
        "response",
        "network",
        "socket",
        "tcp",
        "proxy",
        "网络",
        "服务端",
        "客户端",
        "请求",
        "端点",
        "传输",
    ],
    // 19: Error / failure / recovery / journal / crash / fallback
    &[
        "error",
        "errors",
        "failure",
        "crash",
        "recover",
        "recovery",
        "journal",
        "rollback",
        "fallback",
        "degrade",
        "degradation",
        "retry",
        "错误",
        "故障",
        "崩溃",
        "恢复",
        "回滚",
        "降级",
        "重试",
    ],
];

fn ascii_concept_index() -> &'static HashMap<&'static str, Vec<usize>> {
    static IDX: OnceLock<HashMap<&'static str, Vec<usize>>> = OnceLock::new();
    IDX.get_or_init(|| {
        let mut map: HashMap<&'static str, Vec<usize>> = HashMap::with_capacity(512);
        for (cid, cluster) in CONCEPT_CLUSTERS.iter().enumerate() {
            for &kw in *cluster {
                if kw.is_ascii() {
                    let e = map.entry(kw).or_default();
                    if !e.contains(&cid) {
                        e.push(cid);
                    }
                    let stem = stem_en_slice(kw);
                    if stem != kw && stem.len() >= 3 {
                        let se = map.entry(stem).or_default();
                        if !se.contains(&cid) {
                            se.push(cid);
                        }
                    }
                }
            }
        }
        map
    })
}

fn cjk_concept_keywords() -> &'static Vec<(&'static str, usize)> {
    static CJK: OnceLock<Vec<(&'static str, usize)>> = OnceLock::new();
    CJK.get_or_init(|| {
        let mut out = Vec::with_capacity(256);
        for (cid, cluster) in CONCEPT_CLUSTERS.iter().enumerate() {
            for &kw in *cluster {
                if !kw.is_ascii() {
                    out.push((kw, cid));
                }
            }
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_similarity_without_literal_word_overlap() {
        let emb = LocalSemanticEmbedder::default();

        // 1. Zero literal overlap in English (cold object backup vs S3/R2 archive storage)
        let q_en = emb
            .embed("offload large backup blobs to cloud object bucket")
            .unwrap();
        let d_archive = emb
            .embed("Cloudflare R2 cold archive transcript storage with SigV4")
            .unwrap();
        let d_unrelated = emb
            .embed("Project milestone roadmap alignment for northstar goals")
            .unwrap();

        let sim_rel = cosine_f32(&q_en, &d_archive);
        let sim_unrel = cosine_f32(&q_en, &d_unrelated);
        assert!(
            sim_rel > sim_unrel + 0.25,
            "expected archive doc ({sim_rel:.3}) to strongly beat unrelated doc ({sim_unrel:.3})"
        );

        // 2. Cross-lingual Chinese query -> English document with ZERO overlapping characters!
        let q_zh = emb.embed("防止明文凭据泄露和密钥脱敏").unwrap();
        let d_sec_en = emb
            .embed("Zero-exposure credential redaction broker using SOPS and age")
            .unwrap();
        let sim_cross = cosine_f32(&q_zh, &d_sec_en);
        let sim_cross_unrel = cosine_f32(&q_zh, &d_unrelated);
        assert!(
            sim_cross > 0.45 && sim_cross > sim_cross_unrel + 0.30,
            "expected strong cross-lingual similarity ({sim_cross:.3} vs {sim_cross_unrel:.3})"
        );

        // 3. Int8 quantization preserves cosine ranking faithfully
        let q_i8 = quantize_i8(&q_zh);
        let d_i8 = quantize_i8(&d_sec_en);
        let sim_i8 = cosine_i8(&q_i8, &d_i8);
        assert!((sim_cross - sim_i8).abs() < 0.05);
    }
}
