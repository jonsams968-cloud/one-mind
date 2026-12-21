use sha2::{Digest, Sha256};

/// Compute the canonical One-Mind ETag (`"sha256:<64 lowercase hex>"`) over raw file bytes.
pub fn compute_etag(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Compute lowercase hex SHA-256 without prefix (for idempotency keys, fingerprints, etc.).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Check whether a string matches `^sha256:[0-9a-f]{64}$`.
pub fn is_valid_etag(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_format_and_determinism() {
        let e1 = compute_etag(b"hello world\n");
        let e2 = compute_etag(b"hello world\n");
        let e3 = compute_etag(b"hello world!\n");
        assert_eq!(e1, e2);
        assert_ne!(e1, e3);
        assert!(is_valid_etag(&e1));
        assert!(!is_valid_etag("sha256:ZZZZ"));
        assert!(!is_valid_etag("md5:0000"));
    }
}
