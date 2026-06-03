use thiserror::Error;

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum Error {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("missing Bearer token")]
    TokenMissing,
    #[error("token has expired")]
    TokenExpired,
    #[error("token is invalid: {0}")]
    TokenInvalid(String),
    #[error("JWKS endpoint unavailable: {0}")]
    JwksUnavailable(String),
}
