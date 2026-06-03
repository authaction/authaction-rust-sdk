use std::sync::Arc;
use tokio::sync::RwLock;

use jsonwebtoken::{
    decode, decode_header,
    jwk::{AlgorithmParameters, JwkSet},
    Algorithm, DecodingKey, Validation,
};
use serde::{Deserialize, Serialize};

use crate::error::AuthActionError;

/// Decoded JWT claims returned after successful verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    pub aud: serde_json::Value,
    pub exp: u64,
    pub iat: u64,
    #[serde(flatten)]
    pub extra: std::collections::HashMap<String, serde_json::Value>,
}

/// JWT verifier — fetches JWKS, caches keys, handles rotation on unknown kid.
#[derive(Clone)]
pub struct Verifier {
    pub(crate) jwks_uri: String,
    issuer:              String,
    audience:            String,
    cache:               Arc<RwLock<Option<Arc<JwkSet>>>>,
}

impl Verifier {
    /// `domain`   — e.g. `"myapp.eu.authaction.com"`.
    /// `audience` — e.g. `"https://api.myapp.com"`.
    pub fn new(domain: &str, audience: &str) -> Self {
        Self {
            jwks_uri: format!("https://{}/.well-known/jwks.json", domain),
            issuer:   format!("https://{}", domain),
            audience: audience.to_owned(),
            cache:    Arc::new(RwLock::new(None)),
        }
    }

    /// Override JWKS URI — used in tests to point at a mock server.
    pub fn with_jwks_uri(mut self, uri: &str) -> Self {
        self.jwks_uri = uri.to_owned();
        self
    }

    /// Verify a raw JWT string and return decoded claims.
    pub async fn verify_token(&self, token: &str) -> Result<Claims, AuthActionError> {
        let header = decode_header(token)
            .map_err(|e| AuthActionError::TokenInvalid(e.to_string()))?;
        let kid = header.kid.ok_or_else(|| AuthActionError::TokenInvalid("missing kid".into()))?;

        // Try cached keys first; re-fetch once on rotation.
        let jwks = self.get_jwks().await?;
        if let Some(claims) = self.decode_with_jwks(token, &kid, &jwks)? {
            return Ok(claims);
        }
        let jwks = self.refresh_jwks().await?;
        self.decode_with_jwks(token, &kid, &jwks)?
            .ok_or_else(|| AuthActionError::TokenInvalid("matching public key not found".into()))
    }

    /// Verify the Bearer token from an Authorization header value.
    /// Returns `None` on missing / invalid — never errors.
    pub async fn verify_request(&self, authorization: Option<&str>) -> Option<Claims> {
        let header = authorization?;
        if !header.starts_with("Bearer ") {
            return None;
        }
        self.verify_token(header[7..].trim()).await.ok()
    }

    async fn get_jwks(&self) -> Result<Arc<JwkSet>, AuthActionError> {
        {
            let g = self.cache.read().await;
            if let Some(ref j) = *g { return Ok(Arc::clone(j)); }
        }
        self.refresh_jwks().await
    }

    async fn refresh_jwks(&self) -> Result<Arc<JwkSet>, AuthActionError> {
        let jwks: JwkSet = reqwest::get(&self.jwks_uri).await
            .map_err(|e| AuthActionError::JwksFetch(e.to_string()))?
            .json().await
            .map_err(|e| AuthActionError::JwksFetch(e.to_string()))?;
        let jwks = Arc::new(jwks);
        *self.cache.write().await = Some(Arc::clone(&jwks));
        Ok(jwks)
    }

    fn decode_with_jwks(&self, token: &str, kid: &str, jwks: &JwkSet)
        -> Result<Option<Claims>, AuthActionError>
    {
        let jwk = match jwks.find(kid) { Some(k) => k, None => return Ok(None) };

        let decoding_key = match &jwk.algorithm {
            AlgorithmParameters::RSA(rsa) =>
                DecodingKey::from_rsa_components(&rsa.n, &rsa.e)
                    .map_err(|e| AuthActionError::TokenInvalid(e.to_string()))?,
            _ => return Err(AuthActionError::TokenInvalid("unsupported key type".into())),
        };

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);

        match decode::<Claims>(token, &decoding_key, &validation) {
            Ok(d) => Ok(Some(d.claims)),
            Err(e) => {
                if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::ExpiredSignature) {
                    Err(AuthActionError::TokenExpired)
                } else {
                    Err(AuthActionError::TokenInvalid(e.to_string()))
                }
            }
        }
    }
}
