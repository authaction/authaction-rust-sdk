use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthActionError {
    #[error("token has expired")]
    TokenExpired,

    #[error("token is invalid: {0}")]
    TokenInvalid(String),

    #[error("JWKS fetch failed: {0}")]
    JwksFetch(String),
}
