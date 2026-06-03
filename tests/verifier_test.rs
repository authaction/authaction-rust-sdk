use authaction::Verifier;
use httpmock::prelude::*;

fn mock_jwks_server() -> (MockServer, String) {
    let server = MockServer::start();
    // Minimal JWKS — no keys. Used to test missing-kid path.
    let jwks = r#"{"keys":[]}"#;
    server.mock(|when, then| {
        when.method(GET).path("/.well-known/jwks.json");
        then.status(200).body(jwks);
    });
    let uri = format!("{}{}", server.base_url(), "/.well-known/jwks.json");
    (server, uri)
}

#[tokio::test]
async fn verify_request_returns_none_on_missing_header() {
    let (_srv, uri) = mock_jwks_server();
    let v = Verifier::new("acme.eu.authaction.com", "https://api.acme.com")
        .with_jwks_uri(&uri);
    assert!(v.verify_request(None).await.is_none());
}

#[tokio::test]
async fn verify_request_returns_none_on_non_bearer_scheme() {
    let (_srv, uri) = mock_jwks_server();
    let v = Verifier::new("acme.eu.authaction.com", "https://api.acme.com")
        .with_jwks_uri(&uri);
    assert!(v.verify_request(Some("Basic dXNlcjpwYXNz")).await.is_none());
}

#[tokio::test]
async fn verify_token_returns_invalid_on_malformed_jwt() {
    let (_srv, uri) = mock_jwks_server();
    let v = Verifier::new("acme.eu.authaction.com", "https://api.acme.com")
        .with_jwks_uri(&uri);
    let result = v.verify_token("not.a.jwt").await;
    assert!(result.is_err());
    assert!(matches!(result, Err(authaction::AuthActionError::TokenInvalid(_))));
}

#[tokio::test]
async fn verify_token_returns_invalid_when_jwks_returns_empty_keyset() {
    let (_srv, uri) = mock_jwks_server();
    let v = Verifier::new("acme.eu.authaction.com", "https://api.acme.com")
        .with_jwks_uri(&uri);
    // A valid JWT structure but with an unknown kid — will fail key lookup
    // after the "no kid in header" check since decode_header needs a valid b64 structure
    let result = v.verify_token("eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2lkIn0.eyJzdWIiOiJ1In0.sig").await;
    assert!(result.is_err());
}
