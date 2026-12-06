use std::fmt;

/// Every failure the core reports. The texts the user sees come from `text::describe`, never from here, and
/// never include a response body.
#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    // The broker's API (`APIError` in the Swift kit).
    /// Any other non-success status.
    Http(u16),
    /// 429; the broker sends `Retry-After: 60`.
    RateLimited { retry_after: f64 },
    /// 503: the identity provider's keys are unavailable (`Retry-After: 30`).
    Unavailable { retry_after: f64 },
    /// A body that does not decode, or a redirect (the approval site behind a sign-in proxy).
    InvalidResponse,
    /// The server could not be reached (DNS, connect, TLS, timeout).
    Network,

    // The identity provider (`OIDCError`).
    /// No session, or the refresh token was refused: show "Sign in again" and stop polling.
    SignInRequired,
    /// The discovery document failed, did not decode, named a different issuer, or a non-https endpoint.
    DiscoveryFailed,
    /// The callback's `state` is not the one this sign-in sent.
    StateMismatch,
    /// The provider answered the authorization with `error=<code>`.
    AuthorizationFailed(String),
    /// The token endpoint answered a status that is not a refusal of the grant (for example 5xx).
    TokenRequestFailed(u16),
    /// A token response that is not what OAuth promises.
    OidcInvalidResponse,

    // Finding the client API from the approval site (`link`).
    /// The approval site's `asb-approver://link` answer carried no usable client API URL.
    LinkInvalid,
}

impl Error {
    /// The pause the broker asked for, if any.
    pub fn retry_after(&self) -> Option<f64> {
        match self {
            Error::RateLimited { retry_after } | Error::Unavailable { retry_after } => {
                Some(*retry_after)
            }
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::text::describe(self))
    }
}

impl std::error::Error for Error {}
