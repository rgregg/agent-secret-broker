use crate::models::Tokens;
use std::sync::Mutex;

/// Where the tokens persist between launches. The app's is the Secret Service (`secret.rs` in the app crate).
/// Calls may block; they are made on worker threads.
pub trait TokenStore: Send + Sync {
    fn load(&self) -> Option<Tokens>;
    fn save(&self, tokens: &Tokens);
    fn clear(&self);
}

/// In memory only (tests).
#[derive(Default)]
pub struct MemoryTokenStore {
    tokens: Mutex<Option<Tokens>>,
}

impl MemoryTokenStore {
    pub fn new(tokens: Option<Tokens>) -> MemoryTokenStore {
        MemoryTokenStore {
            tokens: Mutex::new(tokens),
        }
    }
}

impl TokenStore for MemoryTokenStore {
    fn load(&self) -> Option<Tokens> {
        self.tokens.lock().unwrap().clone()
    }
    fn save(&self, tokens: &Tokens) {
        *self.tokens.lock().unwrap() = Some(tokens.clone());
    }
    fn clear(&self) {
        *self.tokens.lock().unwrap() = None;
    }
}
