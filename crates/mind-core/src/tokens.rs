/// Check if a Unicode scalar value is within the CJK ranges defined by MCP_CONTRACT §2.6:
/// U+3000–303F, U+3040–30FF, U+3400–4DBF, U+4E00–9FFF, U+AC00–D7AF, U+F900–FAFF, U+FF00–FFEF.
pub fn is_cjk(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x3000..=0x303F
            | 0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0xFF00..=0xFFEF
    )
}

/// Deterministic token estimator per MCP_CONTRACT §2.6:
/// `tokens(s) = ceil( CJK(s) * 1.0 + non_CJK(s) * 0.25 )`
/// Computed using exact integer arithmetic (`cjk + (non_cjk + 3) / 4`) to avoid float drift.
pub fn estimate_tokens(s: &str) -> usize {
    let mut cjk = 0usize;
    let mut non_cjk = 0usize;
    for ch in s.chars() {
        if is_cjk(ch) {
            cjk += 1;
        } else {
            non_cjk += 1;
        }
    }
    cjk + non_cjk.div_ceil(4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_formula() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(estimate_tokens("你好世界"), 4);
        // 2 CJK (2.0) + 5 ASCII (1.25) = 3.25 -> ceil = 4
        assert_eq!(estimate_tokens("你好hello"), 4);
        // 2 CJK (2.0) + 4 ASCII (1.0) = 3.0 -> 3
        assert_eq!(estimate_tokens("你好test"), 3);
    }
}
