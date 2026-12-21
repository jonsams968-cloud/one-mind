use chrono::{DateTime, NaiveDate, Utc};
use regex::Regex;
use std::sync::OnceLock;

fn slug_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9]+(?:-[a-z0-9]+)*$").unwrap())
}

fn model_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$").unwrap())
}

fn client_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,47}$").unwrap())
}

fn shortid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{4}$").unwrap())
}

fn vault_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9-]{0,31}$").unwrap())
}

fn adr_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^ADR-([0-9]{4})$").unwrap())
}

fn milestone_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9_-]{1,16}$").unwrap())
}

fn action_or_blocker_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_-]{0,15}$").unwrap())
}

fn rfc3339_utc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$").unwrap()
    })
}

fn sha256_hex_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{64}$").unwrap())
}

pub fn is_valid_slug(s: &str) -> bool {
    !s.is_empty() && s.len() <= 48 && slug_re().is_match(s)
}

pub fn is_valid_user_slug(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && slug_re().is_match(s)
}

pub fn is_valid_tag(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && slug_re().is_match(s)
}

pub fn is_valid_model_slug(s: &str) -> bool {
    !s.is_empty() && s.len() <= 48 && model_re().is_match(s)
}

pub fn is_valid_client(s: &str) -> bool {
    client_re().is_match(s)
}

pub fn is_valid_shortid(s: &str) -> bool {
    shortid_re().is_match(s)
}

pub fn is_valid_vault_name(s: &str) -> bool {
    vault_re().is_match(s)
}

pub fn is_valid_secret_name(s: &str) -> bool {
    is_valid_slug(s)
}

pub fn parse_adr_number(id: &str) -> Option<u32> {
    let caps = adr_id_re().captures(id)?;
    let num: u32 = caps.get(1)?.as_str().parse().ok()?;
    if (1..=9999).contains(&num) {
        Some(num)
    } else {
        None
    }
}

pub fn format_adr_id(num: u32) -> String {
    format!("ADR-{num:04}")
}

pub fn is_valid_milestone_id(s: &str) -> bool {
    milestone_id_re().is_match(s)
}

pub fn is_valid_action_or_blocker_id(s: &str) -> bool {
    action_or_blocker_id_re().is_match(s)
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    sha256_hex_re().is_match(s)
}

/// Parse strict RFC 3339 UTC second precision `YYYY-MM-DDTHH:MM:SSZ`.
pub fn parse_rfc3339_utc(s: &str) -> Option<DateTime<Utc>> {
    if !rfc3339_utc_re().is_match(s) {
        return None;
    }
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

pub fn format_rfc3339_utc(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn is_valid_date(s: &str) -> bool {
    s.len() == 10 && NaiveDate::parse_from_str(s, "%Y-%m-%d").is_ok()
}

/// Extract `<YYYY-MM>` and `<YYYYMMDD-HHMM>` from an RFC 3339 UTC timestamp.
pub fn session_ts_parts(ts: &str) -> Option<(String, String)> {
    let dt = parse_rfc3339_utc(ts)?;
    let ym = dt.format("%Y-%m").to_string();
    let compact = dt.format("%Y%m%d-%H%M").to_string();
    Some((ym, compact))
}

/// Parse a session filename stem `<ts>-<user>-<model>-<shortid>` into `(ts_compact, shortid)`.
/// Because `<user>` and `<model>` may contain hyphens, exact verification compares against
/// frontmatter `ts`, `user`, `model` by constructing the expected stem directly.
pub fn expected_session_stem(ts: &str, user: &str, model: &str, shortid: &str) -> Option<String> {
    let (_, compact) = session_ts_parts(ts)?;
    Some(format!("{compact}-{user}-{model}-{shortid}"))
}

/// Check if an ID starts with a known One-Mind ID prefix.
pub fn has_known_id_prefix(s: &str) -> bool {
    s.starts_with("ADR-")
        || s.starts_with("goal-")
        || s.starts_with("handoff-")
        || s.starts_with("sess-")
        || s.starts_with("know-")
}

/// Convert an arbitrary title (ASCII or Unicode) into a valid kebab-case slug ≤ `max_len`.
/// Falls back to `"decision"` if no ASCII alphanumeric characters are present.
pub fn slugify_title(title: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut prev_dash = true;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= max_len {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "item".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validators_match_spec() {
        assert!(is_valid_slug("one-mind"));
        assert!(!is_valid_slug("One-Mind"));
        assert!(!is_valid_slug("-bad"));
        assert!(!is_valid_slug("bad--slug"));
        assert!(is_valid_model_slug("claude-opus-4-6"));
        assert!(is_valid_model_slug("gemini-2.5-pro"));
        assert!(is_valid_shortid("a3f1"));
        assert!(!is_valid_shortid("A3F1"));
        assert_eq!(parse_adr_number("ADR-0001"), Some(1));
        assert_eq!(parse_adr_number("ADR-0000"), None);
        assert!(parse_rfc3339_utc("2026-12-21T09:58:49Z").is_some());
        assert!(parse_rfc3339_utc("2026-12-21T09:58:49+08:00").is_none());
        assert_eq!(
            session_ts_parts("2026-12-21T17:20:05Z"),
            Some(("2026-12".to_string(), "20261221-1720".to_string()))
        );
        assert_eq!(
            slugify_title("Use Rust + SQLite FTS5!", 48),
            "use-rust-sqlite-fts5"
        );
    }
}
