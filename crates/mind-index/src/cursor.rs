use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mind_core::error::{ErrorCode, MindError};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchCursor {
    pub offset: usize,
    pub query_hash: String,
    pub vault_fingerprint: String,
}

pub fn encode_cursor(cursor: &SearchCursor) -> String {
    let bytes = serde_json::to_vec(cursor).unwrap_or_default();
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_cursor(
    raw: &str,
    expected_query_hash: &str,
    expected_fingerprint: &str,
) -> Result<SearchCursor, MindError> {
    let bytes = URL_SAFE_NO_PAD.decode(raw).map_err(|_| {
        MindError::new(
            ErrorCode::EInvalidArgument,
            "invalid search cursor encoding",
        )
        .with_details(json!({ "reason": "cursor_mismatch" }))
    })?;
    let cursor: SearchCursor = serde_json::from_slice(&bytes).map_err(|_| {
        MindError::new(ErrorCode::EInvalidArgument, "malformed search cursor")
            .with_details(json!({ "reason": "cursor_mismatch" }))
    })?;
    if cursor.query_hash != expected_query_hash || cursor.vault_fingerprint != expected_fingerprint
    {
        return Err(MindError::new(
            ErrorCode::EInvalidArgument,
            "search cursor does not match current query or index state",
        )
        .with_details(json!({ "reason": "cursor_mismatch" }))
        .with_hint("re-run mind_search without cursor"));
    }
    Ok(cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrip_and_mismatch() {
        let c = SearchCursor {
            offset: 20,
            query_hash: "abc".into(),
            vault_fingerprint: "fp1".into(),
        };
        let enc = encode_cursor(&c);
        assert_eq!(decode_cursor(&enc, "abc", "fp1").unwrap(), c);
        let err = decode_cursor(&enc, "xyz", "fp1").unwrap_err();
        assert_eq!(err.code, ErrorCode::EInvalidArgument);
        assert_eq!(err.details["reason"], "cursor_mismatch");
    }
}
