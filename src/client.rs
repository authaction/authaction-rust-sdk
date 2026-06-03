use std::collections::HashMap;

use jsonwebtoken::{Algorithm, Validation, decode, decode_header};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::{
    claims::{self, TokenPayload},
    config::{Config, DEFAULT_CACHE_TTL, DEFAULT_FETCH_TIMEOUT},
    error::Error,
    jwks::JwksCache,
};

/// AuthAction JWT verifier for API backend services.
///
/// Verifies access tokens issued by the AuthAction authorization server
/// against the tenant JWKS endpoint. Keys are cached with a configurable TTL
/// and refreshed automatically on key rotation.
pub struct Client {
    issuer: String,
    audience: String,
    jwks: Mutex<JwksCache>,
}

impl Client {
    /// Create a new `Client` from the given [`Config`].
    ///
    /// Returns [`Error::Config`] when `domain` or `audience` is empty.
    pub fn new(cfg: Config) -> Result<Self, Error> {
        if cfg.domain.is_empty() {
            return Err(Error::Config("domain is required".into()));
        }
        if cfg.audience.is_empty() {
            return Err(Error::Config("audience is required".into()));
        }

        let issuer = format!("https://{}", cfg.domain);
        let jwks_url = cfg
            .jwks_url
            .unwrap_or_else(|| format!("https://{}/.well-known/jwks.json", cfg.domain));
        let ttl = cfg.jwks_cache_ttl.unwrap_or(DEFAULT_CACHE_TTL);
        let http_client = cfg.http_client.unwrap_or_else(|| {
            reqwest::Client::builder()
                .timeout(DEFAULT_FETCH_TIMEOUT)
                .build()
                .expect("failed to build reqwest client")
        });

        Ok(Self {
            issuer,
            audience: cfg.audience,
            jwks: Mutex::new(JwksCache::new(jwks_url, ttl, http_client)),
        })
    }

    /// Verify a raw JWT string.
    ///
    /// Validates: RS256 algorithm, issuer, audience, and expiry.
    ///
    /// # Errors
    ///
    /// - [`Error::TokenExpired`] — token is structurally valid but past its `exp`
    /// - [`Error::TokenInvalid`] — bad signature, wrong issuer/audience, unknown kid, etc.
    /// - [`Error::JwksUnavailable`] — cannot reach the JWKS endpoint
    pub async fn verify_token(&self, token: &str) -> Result<TokenPayload, Error> {
        let header = decode_header(token).map_err(|e| Error::TokenInvalid(e.to_string()))?;
        let kid = header
            .kid
            .ok_or_else(|| Error::TokenInvalid("missing kid in token header".into()))?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);

        let decoding_key = {
            let mut cache = self.jwks.lock().await;
            cache.get_key(&kid).await?
        };

        let data = decode::<HashMap<String, Value>>(token, &decoding_key, &validation).map_err(
            |e| match e.kind() {
                jsonwebtoken::errors::ErrorKind::ExpiredSignature => Error::TokenExpired,
                _ => Error::TokenInvalid(e.to_string()),
            },
        )?;

        Ok(claims::from_map(data.claims))
    }

    /// Extract the Bearer token from an `Authorization` header value and verify it.
    ///
    /// Returns [`Error::TokenMissing`] when the header is `None`, empty, or not
    /// a `Bearer` scheme.
    pub async fn verify_request(
        &self,
        authorization_header: Option<&str>,
    ) -> Result<TokenPayload, Error> {
        let header = authorization_header.ok_or(Error::TokenMissing)?;
        let token = header
            .strip_prefix("Bearer ")
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(Error::TokenMissing)?;
        self.verify_token(token).await
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::test_helpers::{TEST_AUDIENCE, TEST_DOMAIN, TEST_KID, jwks_body, make_jwt};

    const ISS: &str = "https://acme.eu.authaction.com";

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn valid_claims() -> serde_json::Value {
        serde_json::json!({
            "sub": "user-123",
            "iss": ISS,
            "aud": TEST_AUDIENCE,
            "exp": now() + 3600,
            "iat": now(),
        })
    }

    async fn test_client(server: &MockServer) -> Client {
        let jwks_url = format!("{}/", server.uri());
        Client::new(Config {
            domain: TEST_DOMAIN.into(),
            audience: TEST_AUDIENCE.into(),
            jwks_url: Some(jwks_url),
            ..Default::default()
        })
        .unwrap()
    }

    async fn mount_jwks(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwks_body()))
            .mount(server)
            .await;
    }

    // ── Config validation ─────────────────────────────────────────────────────

    #[test]
    fn new_requires_domain() {
        let result = Client::new(Config {
            domain: "".into(),
            audience: "https://api.example.com".into(),
            ..Default::default()
        });
        assert!(matches!(result.err().unwrap(), Error::Config(_)));
    }

    #[test]
    fn new_requires_audience() {
        let result = Client::new(Config {
            domain: "acme.eu.authaction.com".into(),
            audience: "".into(),
            ..Default::default()
        });
        assert!(matches!(result.err().unwrap(), Error::Config(_)));
    }

    // ── verify_token ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn valid_token_returns_payload() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let token = make_jwt(valid_claims(), TEST_KID);
        let payload = client.verify_token(&token).await.unwrap();

        assert_eq!(payload.sub, "user-123");
        assert_eq!(payload.iss, ISS);
        assert_eq!(payload.aud, vec![TEST_AUDIENCE]);
    }

    #[tokio::test]
    async fn expired_token_returns_token_expired() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let claims = serde_json::json!({
            "sub": "user-123",
            "iss": ISS,
            "aud": TEST_AUDIENCE,
            "exp": now() - 3600,  // in the past
            "iat": now() - 7200,
        });
        let token = make_jwt(claims, TEST_KID);
        let err = client.verify_token(&token).await.unwrap_err();
        assert!(matches!(err, Error::TokenExpired), "got: {err}");
    }

    #[tokio::test]
    async fn wrong_issuer_returns_token_invalid() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let claims = serde_json::json!({
            "sub": "user-123",
            "iss": "https://evil.com",
            "aud": TEST_AUDIENCE,
            "exp": now() + 3600,
            "iat": now(),
        });
        let token = make_jwt(claims, TEST_KID);
        let err = client.verify_token(&token).await.unwrap_err();
        assert!(matches!(err, Error::TokenInvalid(_)), "got: {err}");
    }

    #[tokio::test]
    async fn wrong_audience_returns_token_invalid() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let claims = serde_json::json!({
            "sub": "user-123",
            "iss": ISS,
            "aud": "https://wrong-api.com",
            "exp": now() + 3600,
            "iat": now(),
        });
        let token = make_jwt(claims, TEST_KID);
        let err = client.verify_token(&token).await.unwrap_err();
        assert!(matches!(err, Error::TokenInvalid(_)), "got: {err}");
    }

    #[tokio::test]
    async fn unknown_kid_returns_token_invalid() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let token = make_jwt(valid_claims(), "unknown-kid");
        let err = client.verify_token(&token).await.unwrap_err();
        assert!(matches!(err, Error::TokenInvalid(_)), "got: {err}");
    }

    #[tokio::test]
    async fn malformed_token_returns_token_invalid() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let err = client.verify_token("not.a.jwt").await.unwrap_err();
        assert!(matches!(err, Error::TokenInvalid(_)));
    }

    #[tokio::test]
    async fn extra_claims_preserved_in_payload() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let mut claims = valid_claims();
        claims["org_id"] = serde_json::json!("org-xyz");
        let token = make_jwt(claims, TEST_KID);

        let payload = client.verify_token(&token).await.unwrap();
        assert_eq!(payload.extra["org_id"], serde_json::json!("org-xyz"));
    }

    #[tokio::test]
    async fn scope_available_in_payload() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let mut claims = valid_claims();
        claims["scope"] = serde_json::json!("openid profile read:orders");
        let token = make_jwt(claims, TEST_KID);

        let payload = client.verify_token(&token).await.unwrap();
        assert!(payload.has_scope("read:orders"));
        assert!(!payload.has_scope("write:orders"));
    }

    // ── verify_request ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn valid_bearer_header_succeeds() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let token = make_jwt(valid_claims(), TEST_KID);
        let header = format!("Bearer {token}");
        let payload = client.verify_request(Some(&header)).await.unwrap();
        assert_eq!(payload.sub, "user-123");
    }

    #[tokio::test]
    async fn missing_header_returns_token_missing() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let err = client.verify_request(None).await.unwrap_err();
        assert!(matches!(err, Error::TokenMissing));
    }

    #[tokio::test]
    async fn non_bearer_scheme_returns_token_missing() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let err = client
            .verify_request(Some("Basic dXNlcjpwYXNz"))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::TokenMissing));
    }

    #[tokio::test]
    async fn bearer_prefix_without_token_returns_token_missing() {
        let server = MockServer::start().await;
        mount_jwks(&server).await;
        let client = test_client(&server).await;

        let err = client.verify_request(Some("Bearer ")).await.unwrap_err();
        assert!(matches!(err, Error::TokenMissing));
    }

    // ── JWKS unavailable ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn jwks_unreachable_returns_jwks_unavailable() {
        let client = Client::new(Config {
            domain: TEST_DOMAIN.into(),
            audience: TEST_AUDIENCE.into(),
            jwks_url: Some("http://127.0.0.1:1/jwks.json".into()),
            http_client: Some(
                reqwest::Client::builder()
                    .timeout(Duration::from_millis(200))
                    .build()
                    .unwrap(),
            ),
            ..Default::default()
        })
        .unwrap();

        let token = make_jwt(valid_claims(), TEST_KID);
        let err = client.verify_token(&token).await.unwrap_err();
        assert!(matches!(err, Error::JwksUnavailable(_)), "got: {err}");
    }
}
