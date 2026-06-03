use std::collections::HashMap;
use std::time::{Duration, Instant};

use jsonwebtoken::{DecodingKey, jwk::JwkSet};

use crate::{config::ROTATION_COOLDOWN, error::Error};

pub(crate) struct JwksCache {
    keys: HashMap<String, DecodingKey>,
    fetched_at: Option<Instant>,
    pub(crate) ttl: Duration,
    pub(crate) url: String,
    pub(crate) http_client: reqwest::Client,
}

impl JwksCache {
    pub fn new(url: String, ttl: Duration, http_client: reqwest::Client) -> Self {
        Self {
            keys: HashMap::new(),
            fetched_at: None,
            ttl,
            url,
            http_client,
        }
    }

    pub async fn get_key(&mut self, kid: &str) -> Result<DecodingKey, Error> {
        let stale = self.fetched_at.is_none_or(|t| t.elapsed() >= self.ttl);

        if stale {
            match self.fetch().await {
                Ok(()) => {}
                Err(e) => {
                    if let Some(key) = self.keys.get(kid) {
                        return Ok(key.clone());
                    }
                    return Err(Error::JwksUnavailable(e.to_string()));
                }
            }
        }

        if let Some(key) = self.keys.get(kid) {
            return Ok(key.clone());
        }

        // Not in cache — may be key rotation. Re-fetch once if outside cooldown.
        if self
            .fetched_at
            .is_none_or(|t| t.elapsed() >= ROTATION_COOLDOWN)
        {
            let _ = self.fetch().await;
            if let Some(key) = self.keys.get(kid) {
                return Ok(key.clone());
            }
        }

        Err(Error::TokenInvalid(format!(
            "signing key {:?} not found in JWKS",
            kid
        )))
    }

    async fn fetch(&mut self) -> Result<(), reqwest::Error> {
        let set: JwkSet = self.http_client.get(&self.url).send().await?.json().await?;

        let mut keys = HashMap::new();
        for jwk in &set.keys {
            if let Some(kid) = &jwk.common.key_id
                && let Ok(key) = DecodingKey::from_jwk(jwk)
            {
                keys.insert(kid.clone(), key);
            }
        }
        self.keys = keys;
        self.fetched_at = Some(Instant::now());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::test_helpers::{TEST_KID, jwks_body};

    fn make_client(url: &str, ttl: Duration) -> JwksCache {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        JwksCache::new(url.to_string(), ttl, http)
    }

    // ── basic fetch ───────────────────────────────────────────────────────────

    #[tokio::test]
    async fn returns_correct_key() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwks_body()))
            .mount(&server)
            .await;

        let mut cache = make_client(&server.uri(), Duration::from_secs(3600));
        let key = cache.get_key(TEST_KID).await;
        assert!(key.is_ok(), "expected a valid DecodingKey");
    }

    #[tokio::test]
    async fn unknown_kid_returns_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwks_body()))
            .mount(&server)
            .await;

        let mut cache = make_client(&server.uri(), Duration::from_secs(3600));
        let err = cache.get_key("no-such-kid").await.err().unwrap();
        assert!(matches!(err, Error::TokenInvalid(_)));
    }

    // ── caching ───────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn caches_after_first_fetch() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwks_body()))
            .mount(&server)
            .await;

        let mut cache = make_client(&server.uri(), Duration::from_secs(3600));
        for _ in 0..5 {
            cache.get_key(TEST_KID).await.unwrap();
        }

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1, "expected exactly 1 HTTP fetch");
    }

    #[tokio::test]
    async fn refetches_when_ttl_expires() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwks_body()))
            .expect(2..)
            .mount(&server)
            .await;

        let mut cache = make_client(&server.uri(), Duration::from_millis(1));
        cache.get_key(TEST_KID).await.unwrap();

        tokio::time::sleep(Duration::from_millis(5)).await; // let TTL expire

        cache.get_key(TEST_KID).await.unwrap();
        server.verify().await; // asserts expect(2..) was satisfied
    }

    // ── rotation ──────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn refetches_on_rotation_if_outside_cooldown() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwks_body()))
            .expect(2..)
            .mount(&server)
            .await;

        let mut cache = make_client(&server.uri(), Duration::from_secs(3600));
        // Prime the cache
        cache.get_key(TEST_KID).await.unwrap();
        // Wind back fetched_at to simulate cooldown elapsed
        cache.fetched_at = Some(Instant::now() - ROTATION_COOLDOWN - Duration::from_secs(1));

        // Asking for an unknown kid triggers a rotation re-fetch
        let err = cache.get_key("rotated-kid").await.err().unwrap();
        assert!(matches!(err, Error::TokenInvalid(_)));
        server.verify().await;
    }

    // ── resilience ────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn serves_stale_key_on_fetch_failure() {
        let server = MockServer::start().await;

        // First request succeeds; subsequent ones fail.
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwks_body()))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let mut cache = make_client(&server.uri(), Duration::from_millis(1));
        cache.get_key(TEST_KID).await.unwrap(); // populate cache

        tokio::time::sleep(Duration::from_millis(5)).await; // expire TTL
        let key = cache.get_key(TEST_KID).await; // should fall back to stale
        assert!(key.is_ok(), "should return stale key on fetch failure");
    }

    #[tokio::test]
    async fn error_on_unreachable_endpoint() {
        let mut cache = make_client("http://127.0.0.1:1/jwks.json", Duration::from_secs(1));
        let err = cache.get_key(TEST_KID).await.err().unwrap();
        assert!(matches!(err, Error::JwksUnavailable(_)));
    }
}
