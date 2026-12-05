//! The tokens' home: one Secret Service item (gnome-keyring, unlocked at login), holding the same JSON the Mac
//! app keeps in its Keychain item. Any process running as you can read it; the sign-in screen says so.
//! Calls block (D-Bus round trips) and are made on worker threads only.

use asb_approver_core::store::TokenStore;
use asb_approver_core::Tokens;
use futures_lite::future::block_on;
use std::collections::HashMap;
use std::sync::Mutex;

const LABEL: &str = "ASB Approver sign-in";

fn attributes() -> HashMap<&'static str, &'static str> {
    HashMap::from([("application", "asb-approver"), ("account", "tokens")])
}

fn describe(e: oo7::Error) -> String {
    format!("Your keyring (Secret Service) is not available: {e}")
}

#[derive(Default)]
pub struct SecretStore {
    /// The last failure, for the sign-in screen ("can't use your keyring").
    last_error: Mutex<Option<String>>,
}

impl SecretStore {
    fn keyring(&self) -> Result<oo7::Keyring, String> {
        block_on(async {
            let k = oo7::Keyring::new().await.map_err(describe)?;
            k.unlock().await.map_err(describe)?;
            Ok(k)
        })
    }

    fn note<T>(&self, r: Result<T, String>) -> Option<T> {
        let mut last = self.last_error.lock().unwrap();
        match r {
            Ok(v) => {
                *last = None;
                Some(v)
            }
            Err(e) => {
                *last = Some(e);
                None
            }
        }
    }

    /// Fails when the Secret Service cannot be used at all, so sign-in can refuse up front (tokens are never
    /// written anywhere else).
    pub fn check(&self) -> Result<(), String> {
        let r = self.keyring().map(|_| ());
        self.note(r.clone());
        r
    }
}

impl TokenStore for SecretStore {
    fn load(&self) -> Option<Tokens> {
        let r = self.keyring().and_then(|k| {
            block_on(async {
                let items = k.search_items(&attributes()).await.map_err(describe)?;
                match items.first() {
                    Some(item) => Ok(Some(item.secret().await.map_err(describe)?)),
                    None => Ok(None),
                }
            })
        });
        self.note(r)
            .flatten()
            .and_then(|s| serde_json::from_slice(s.as_bytes()).ok())
    }

    fn save(&self, tokens: &Tokens) {
        let Ok(json) = serde_json::to_string(tokens) else {
            return;
        };
        let r = self.keyring().and_then(|k| {
            block_on(k.create_item(LABEL, &attributes(), oo7::Secret::text(json), true))
                .map_err(describe)
        });
        self.note(r);
    }

    fn clear(&self) {
        let r = self
            .keyring()
            .and_then(|k| block_on(k.delete(&attributes())).map_err(describe));
        self.note(r);
    }
}
