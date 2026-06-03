mod claims;
mod client;
mod config;
mod error;
mod jwks;

pub use claims::TokenPayload;
pub use client::Client;
pub use config::Config;
pub use error::Error;

// ── Test helpers ──────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod test_helpers {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};

    pub const TEST_DOMAIN: &str = "acme.eu.authaction.com";
    pub const TEST_AUDIENCE: &str = "https://api.acme.com";
    pub const TEST_KID: &str = "test-key-1";

    // Pre-generated RSA 2048 private key (PKCS8 PEM, no passphrase).
    const TEST_PRIVATE_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCeRIKECcmwNxu2
k+hwzlGw7BycWGhjPPn1Fi5jewk0WbxMlZ802tZojOLXHoIpaM8BdxrQsbmCOB+4
Jyhmg3kLgESrNZmEI0lNB/MJdRgl/f8qBZZkhyUHJ0DpbIj28bmn16tBkoflI4sI
HRX33OPHIvVSGgs9EN6PA792gB2uVpi6Mt0Z36/vQuhug8vUCyEMrSrDx/SOG3lw
hg55R8+xxYuKP9PSzKsYCV29rT1HhOVa9t1Dikg0uV8xqOrlU0PaASh/9hdDWM9w
RciUIWeZIgxmEhacRoTaX0k0EEpH//UAk8sEldXYwnYgJGcsog0K++tEscnFHUPZ
g0B/WNGlAgMBAAECggEAAVmWP2gR91XQ/7KtReEMo1SwPcknQslvXF7PEHwpLPAj
Agg4rmu7bnLdMHaLJ61ELsAEU4lgirLN2nVDC/TNIIL8kvVHFPB0HJsXwJnmFdTf
y0z25m6cqz3zeMo7NNgE/GCDjnCghhzSf8Q3vsB8lONAcm3UcLXnIBMpG+ql1inV
fl8YizzKeVy0RUtLBZAIK1vxGvpe/VPhVRjADdaZSU2YUPQutmuxTvlRJ++F6hC8
Y8xwAIIaIPtrcDIsGoEBVf2uiGNpymWJKyDCwE9uGC4m2mUZQ0u3gRttLIaYDBh1
i/gwq30gZf+P4Qsu/19i4+4x5x0XdilHV9JMiZl8FQKBgQDN8tVb0bD26Ov4GJao
hmqU+RHt7BZzjADCupgmQBx9bsHcT/UnhpT99S7ow0ZWxGknpU/AA1I3dHdq881q
mzWMYgVpnXlU0xlWtpdqoQVfUW+cD21RElG29dWrPFVxYhX2YWJp7S8yja+CnIle
6O61QCW8FvfZnRHPODeyVmyPpwKBgQDEuzA0pl57loP8s4zST281zQePxSghbrNe
yvUqW6zd/BW4IrUSms0Yc6A8iIRHVI57D339N+2VhWMxU49XrebVsiLj8opqmNtg
m3z2awMd+5ATlH2LMn698dmhpzwwDYZSsLdE2EurerhUyEVf8C0KQH5VDEw42znv
xo3LkrOd0wKBgHzABYGS6VEHEji8HDaFBXar0LJ/+bGQMr3B7XvuBdPtDTz4qhWB
LisPI5UXBDp2ywOa3U4ANQMmZ1e/ysQytCMPFRw+qUo6fPTLsbiDRQ/R8ntj1OHw
6NKc4wrQhykhMxCFOOnVJGvI63GAhK2bB01/R9xBRWzp+em9se8y7putAoGAYDb8
WIOVafQvEQPvN1xKE5H2xMWz3sX5S78PMGwtm1OSe7/dtv+mlvLVx0UtDIW6OU1W
XOVheOMHpDQtwr/2SUUZ80nHkGK5yAHDl/C2UY+a4ziYPd+wRM1nlrvnn8i9jOuI
dk8ikvct96kK5OTd4kmwf3/IN3ZgW3hMGOfimKkCgYEAtsPX1cP6xBJRBWfnWaJx
/B8wBM9GX1eSazTihu1+jRfjxn0RLH+TIU7skDIMEgi+ArnkEREbfXFapq7Pc2UR
WtMrOKkXqXyYIVbu3jtNZhDeGb8g/3Ulld4PtM1kZNtBnuvDRyYbV+2D/eSMuJJz
c82j2dQYRENTmhl4sUJDieE=
-----END PRIVATE KEY-----";

    // Pre-computed JWK components (n, e) for the key above.
    const TEST_JWK_N: &str = "nkSChAnJsDcbtpPocM5RsOwcnFhoYzz59RYuY3sJNFm8TJWfNNrWaIzi1x6CKWjPAXca0LG5gjgfuCcoZoN5C4BEqzWZhCNJTQfzCXUYJf3_KgWWZIclBydA6WyI9vG5p9erQZKH5SOLCB0V99zjxyL1UhoLPRDejwO_doAdrlaYujLdGd-v70LoboPL1AshDK0qw8f0jht5cIYOeUfPscWLij_T0syrGAldva09R4TlWvbdQ4pINLlfMajq5VND2gEof_YXQ1jPcEXIlCFnmSIMZhIWnEaE2l9JNBBKR__1AJPLBJXV2MJ2ICRnLKINCvvrRLHJxR1D2YNAf1jRpQ";
    const TEST_JWK_E: &str = "AQAB";

    /// Build the JWKS JSON body for the test key.
    pub fn jwks_body() -> String {
        serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "kid": TEST_KID,
                "n":   TEST_JWK_N,
                "e":   TEST_JWK_E,
                "use": "sig",
                "alg": "RS256"
            }]
        })
        .to_string()
    }

    /// Sign a JWT with the test RSA private key and the given `kid`.
    pub fn make_jwt(claims: serde_json::Value, kid: &str) -> String {
        let key = EncodingKey::from_rsa_pem(TEST_PRIVATE_KEY_PEM.as_bytes())
            .expect("test key must be valid");
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());
        encode(&header, &claims, &key).expect("JWT encoding must not fail in tests")
    }
}
