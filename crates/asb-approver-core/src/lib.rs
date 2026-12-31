//! The Linux approver app's logic, without any GTK: the broker's approver API (`/v1/approver/*`), the
//! OpenID Connect sign-in (authorization code + PKCE, refresh with rotation), the long-poll feed of pending
//! requests, and the app state that turns feed events and button presses into effects.
//!
//! It is a port of `macos/ASBApproverKit` plus the decision rules of `macos/ASBApprover/Sources/AppModel.swift`,
//! kept type for type so the two clients behave alike. Everything here is synchronous: network calls block, and
//! the app runs them on worker threads.

pub mod api;
pub mod applog;
pub mod choices;
pub mod error;
pub mod feed;
pub mod http;
pub mod link;
pub mod models;
pub mod oidc;
pub mod pkce;
pub mod presence;
pub mod session;
pub mod store;
pub mod text;
pub mod update;

pub use error::Error;
pub use models::*;
