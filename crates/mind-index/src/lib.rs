pub mod cursor;
pub mod db;
pub mod watcher;

pub use cursor::{SearchCursor, decode_cursor, encode_cursor};
pub use db::{
    IndexedDoc, IndexedLink, SearchHit, SearchMode, SearchQuery, VaultIndex,
    cjk_tokenize_for_index, rewrite_fts_query,
};
pub use watcher::VaultWatcher;
