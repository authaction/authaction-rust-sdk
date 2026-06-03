use std::time::Duration;

pub(crate) const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(3600);
pub(crate) const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const ROTATION_COOLDOWN: Duration = Duration::from_secs(300);

/// Configuration for the AuthAction JWT verifier.
#[derive(Debug, Default)]
pub struct Config {
    /// AuthAction tenant domain, e.g. `"acme.eu.authaction.com"`.
    pub domain: String,
    /// API identifier (audience claim) registered in AuthAction.
    pub audience: String,
    /// How long signing keys are cached before re-fetching. Default: 1 hour.
    pub jwks_cache_ttl: Option<Duration>,
    /// Override the JWKS URL. Defaults to `https://{domain}/.well-known/jwks.json`.
    /// Useful for testing or private networks.
    pub jwks_url: Option<String>,
    /// Reuse an existing reqwest client (e.g. to configure proxy or TLS settings).
    pub http_client: Option<reqwest::Client>,
}
