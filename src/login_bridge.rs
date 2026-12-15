//! Login bridge: sign hosted MCP users in with your own login.
//!
//! When your API sits behind your own login rather than an OpenID provider,
//! add two routes (authorize and token, revoke optional) and let
//! [`LoginBridge`] do the protocol: it checks AuthAction's requests, makes
//! the one-time code, signs the identity assertion and shapes every answer.
//! It keeps no state, so it runs on serverless functions; set
//! [`LoginBridgeConfig::use_once`] to also refuse a code or client assertion
//! used twice.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use hkdf::Hkdf;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::RngCore;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const CODE_SECONDS: i64 = 60;
const ASSERTION_SECONDS: i64 = 120;
const CLIENT_ASSERTION_MAX_AGE: i64 = 300;
const CALLBACK_PATH: &str = "/oauth2/login/callback";

/// Called with every code and client assertion id and its expiry (unix
/// seconds); return `false` when the id was already seen.
pub type UseOnce = Arc<dyn Fn(&str, i64) -> bool + Send + Sync>;

/// Configures a [`LoginBridge`].
#[derive(Clone)]
pub struct LoginBridgeConfig {
    /// Your AuthAction tenant domain, e.g. `acme.eu.authaction.com`.
    pub domain: String,
    /// Issuer of your identity assertions: add it in AuthAction as a trusted issuer.
    pub issuer: String,
    /// Your RSA private key, PEM (PKCS#8 or PKCS#1).
    pub private_key_pem: String,
    /// Your token route's public URL, exactly as entered in AuthAction.
    pub token_url: String,
    /// Your revoke route's public URL, if you have one.
    pub revoke_url: Option<String>,
    /// Key id for your JWKS. Defaults to the key's thumbprint.
    pub key_id: Option<String>,
    /// Hosts AuthAction may send people back to, besides `domain`.
    pub callback_hosts: Vec<String>,
    pub use_once: Option<UseOnce>,
    /// Your tenant's JWKS, instead of fetching it. For tests.
    pub tenant_jwks: Option<Value>,
}

impl LoginBridgeConfig {
    pub fn new(domain: &str, issuer: &str, private_key_pem: &str, token_url: &str) -> Self {
        Self {
            domain: domain.into(),
            issuer: issuer.into(),
            private_key_pem: private_key_pem.into(),
            token_url: token_url.into(),
            revoke_url: None,
            key_id: None,
            callback_hosts: vec![],
            use_once: None,
            tenant_jwks: None,
        }
    }
}

/// The person your login signed in. `sub` is your stable id for them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeUser {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl BridgeUser {
    pub fn new(sub: &str) -> Self {
        Self { sub: sub.into(), email: None, email_verified: false, name: None }
    }
}

/// The credential your API accepts. `expires_in` in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeCredential {
    pub access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// A checked authorize request, to keep while the person signs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeRequest {
    pub redirect_uri: String,
    pub state: String,
    pub code_challenge: String,
}

/// An answer to send back to AuthAction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeResponse {
    pub status: u16,
    pub headers: Vec<(&'static str, &'static str)>,
    pub body: String,
}

/// A request the bridge refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct LoginBridgeError {
    pub error: &'static str,
    pub message: String,
    pub status: u16,
}

fn refuse(error: &'static str, message: impl Into<String>, status: u16) -> LoginBridgeError {
    LoginBridgeError { error, message: message.into(), status }
}

#[derive(Serialize, Deserialize)]
struct Code {
    user: BridgeUser,
    cc: String,
    ru: String,
    aud: String,
    jti: String,
    exp: i64,
}

/// The protocol side of a login bridge.
pub struct LoginBridge {
    cfg: LoginBridgeConfig,
    client_id: String,
    callback_hosts: HashSet<String>,
    encoding_key: EncodingKey,
    jwk: Value,
    code_key: Aes256Gcm,
    tenant_jwks: RwLock<Option<JwkSet>>,
    http: reqwest::Client,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl LoginBridge {
    pub fn new(cfg: LoginBridgeConfig) -> Result<Self, String> {
        let domain = cfg.domain.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string();
        let client_id = format!("https://{domain}");
        let key = RsaPrivateKey::from_pkcs8_pem(&cfg.private_key_pem)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(&cfg.private_key_pem))
            .map_err(|e| format!("private_key_pem is not an RSA private key: {e}"))?;
        let pkcs8 = key.to_pkcs8_der().map_err(|e| e.to_string())?;
        let encoding_key = EncodingKey::from_rsa_der(&rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(&key).map_err(|e| e.to_string())?.as_bytes().to_vec());
        let n = B64.encode(key.n().to_bytes_be());
        let e = B64.encode(key.e().to_bytes_be());
        let kid = cfg.key_id.clone().unwrap_or_else(|| {
            B64.encode(Sha256::digest(format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#).as_bytes()))
        });
        let jwk = json!({ "kty": "RSA", "n": n, "e": e, "kid": kid, "alg": "RS256", "use": "sig" });
        // The code is encrypted with a key derived from the signing key, so
        // there is no second secret to keep.
        let mut okm = [0u8; 32];
        Hkdf::<Sha256>::new(Some(client_id.as_bytes()), pkcs8.as_bytes())
            .expand(b"authaction login bridge code", &mut okm)
            .map_err(|e| e.to_string())?;
        let tenant_jwks = match &cfg.tenant_jwks {
            Some(v) => Some(serde_json::from_value::<JwkSet>(v.clone()).map_err(|e| format!("tenant_jwks: {e}"))?),
            None => None,
        };
        let mut callback_hosts: HashSet<String> = cfg.callback_hosts.iter().map(|h| h.to_lowercase()).collect();
        callback_hosts.insert(domain.to_lowercase());
        Ok(Self {
            client_id,
            callback_hosts,
            encoding_key,
            jwk,
            code_key: Aes256Gcm::new_from_slice(&okm).map_err(|e| e.to_string())?,
            tenant_jwks: RwLock::new(tenant_jwks),
            http: reqwest::Client::new(),
            clock: Arc::new(now),
            cfg,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// The client_id AuthAction uses: your tenant's URL.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Checks the request AuthAction sent to your authorize route.
    pub fn parse_authorize(&self, query: &HashMap<String, String>) -> Result<AuthorizeRequest, LoginBridgeError> {
        let get = |k: &str| query.get(k).map(String::as_str).unwrap_or("");
        if get("client_id") != self.client_id {
            return Err(refuse("invalid_request", "Unknown client_id", 400));
        }
        let redirect = get("redirect_uri");
        let ok = reqwest::Url::parse(redirect).ok().map_or(false, |u| {
            let host = match u.port() {
                Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
                None => u.host_str().unwrap_or("").to_string(),
            };
            u.scheme() == "https"
                && self.callback_hosts.contains(&host.to_lowercase())
                && u.path() == CALLBACK_PATH
                && u.query().is_none()
                && u.fragment().is_none()
                && u.username().is_empty()
        });
        if !ok {
            return Err(refuse("invalid_request", "redirect_uri is not an AuthAction callback for this tenant", 400));
        }
        if get("response_type") != "code" {
            return Err(refuse("unsupported_response_type", "response_type must be code", 400));
        }
        let challenge = get("code_challenge");
        let valid = challenge.len() == 43 && challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if get("code_challenge_method") != "S256" || !valid {
            return Err(refuse("invalid_request", "PKCE with S256 is required", 400));
        }
        if get("state").is_empty() {
            return Err(refuse("invalid_request", "state is required", 400));
        }
        Ok(AuthorizeRequest { redirect_uri: redirect.into(), state: get("state").into(), code_challenge: challenge.into() })
    }

    /// After your login: the URL to redirect the person to, with a one-time code.
    pub fn complete_authorize(&self, request: &AuthorizeRequest, user: &BridgeUser) -> String {
        assert!(!user.sub.is_empty(), "user.sub is required");
        let mut jti = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut jti);
        let code = Code {
            user: user.clone(),
            cc: request.code_challenge.clone(),
            ru: request.redirect_uri.clone(),
            aud: self.client_id.clone(),
            jti: B64.encode(jti),
            exp: (self.clock)() + CODE_SECONDS,
        };
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let plain = serde_json::to_vec(&code).expect("serializable");
        let sealed = self
            .code_key
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: self.client_id.as_bytes() })
            .expect("encrypt");
        let mut out = nonce.to_vec();
        out.extend(sealed);
        with_params(&request.redirect_uri, &[("code", &B64.encode(out)), ("state", &request.state)])
    }

    /// Where to send the person when your login fails or they cancel.
    pub fn deny_authorize(&self, request: &AuthorizeRequest, error: &str) -> String {
        with_params(&request.redirect_uri, &[("error", error), ("state", &request.state)])
    }

    /// Your token route: pass the form body; send back what it returns.
    ///
    /// `issue` issues your API credential for someone who just signed in;
    /// `refresh` exchanges one of your refresh tokens, returning `None` when
    /// it is no longer valid (AuthAction then ends the person's MCP session).
    pub async fn token<I, FI, R, FR>(&self, form: &HashMap<String, String>, issue: I, refresh: R) -> BridgeResponse
    where
        I: FnOnce(BridgeUser) -> FI,
        FI: Future<Output = BridgeCredential>,
        R: FnOnce(String) -> FR,
        FR: Future<Output = Option<(BridgeUser, BridgeCredential)>>,
    {
        let get = |k: &str| form.get(k).map(String::as_str).unwrap_or("");
        let result = async {
            self.authenticate_client(form, &self.cfg.token_url).await?;
            match get("grant_type") {
                "authorization_code" => {
                    let code = self.open_code(get("code"))?;
                    let challenge = B64.encode(Sha256::digest(get("code_verifier").as_bytes()));
                    let same = challenge.len() == code.cc.len()
                        && challenge.bytes().zip(code.cc.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
                    if !same || get("redirect_uri") != code.ru {
                        return Err(refuse("invalid_grant", "PKCE or redirect_uri does not match", 400));
                    }
                    self.once(&format!("code:{}", code.jti), code.exp)?;
                    let credential = issue(code.user.clone()).await;
                    Ok(self.answer(&code.user, &credential))
                }
                "refresh_token" => match refresh(get("refresh_token").to_string()).await {
                    Some((user, credential)) => Ok(self.answer(&user, &credential)),
                    None => Err(refuse("invalid_grant", "The refresh token is no longer valid", 400)),
                },
                _ => Err(refuse("unsupported_grant_type", "Use authorization_code or refresh_token", 400)),
            }
        }
        .await;
        result.unwrap_or_else(|e| error_response(&e))
    }

    /// Your revoke route (optional): revoke the refresh token in your app.
    pub async fn revoke<F, Fut>(&self, form: &HashMap<String, String>, revoke: F) -> BridgeResponse
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = ()>,
    {
        let Some(url) = self.cfg.revoke_url.clone() else {
            return error_response(&refuse("invalid_request", "revoke_url is not configured", 400));
        };
        if let Err(e) = self.authenticate_client(form, &url).await {
            return error_response(&e);
        }
        if let Some(t) = form.get("token").filter(|t| !t.is_empty()) {
            revoke(t.clone()).await;
        }
        BridgeResponse { status: 200, headers: vec![("Cache-Control", "no-store")], body: String::new() }
    }

    /// Your public key: serve it as JSON at your trusted issuer's JWKS URL.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [self.jwk.clone()] })
    }

    /// RFC 7523: AuthAction signs with your tenant's key, for this URL.
    async fn authenticate_client(&self, form: &HashMap<String, String>, audience: &str) -> Result<(), LoginBridgeError> {
        let assertion = form.get("client_assertion").map(String::as_str).unwrap_or("");
        if form.get("client_assertion_type").map(String::as_str) != Some(JWT_BEARER) || assertion.is_empty() {
            return Err(refuse("invalid_client", "A client assertion is required", 401));
        }
        if form.get("client_id").map_or(false, |id| *id != self.client_id) {
            return Err(refuse("invalid_client", "Unknown client", 401));
        }
        let denied = |why: String| refuse("invalid_client", format!("Client assertion refused: {why}"), 401);
        let header = jsonwebtoken::decode_header(assertion).map_err(|e| denied(e.to_string()))?;
        let key = self.tenant_key(header.kid.as_deref()).await.map_err(denied)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.client_id]);
        validation.set_audience(&[audience]);
        validation.sub = Some(self.client_id.clone());
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
        let claims = jsonwebtoken::decode::<Value>(assertion, &key, &validation).map_err(|e| denied(e.to_string()))?.claims;
        let iat = claims["iat"].as_i64().ok_or_else(|| denied("iat is required".into()))?;
        if (self.clock)() - iat > CLIENT_ASSERTION_MAX_AGE {
            return Err(denied("iat is too old".into()));
        }
        let jti = claims["jti"].as_str().filter(|j| !j.is_empty()).ok_or_else(|| denied("jti is required".into()))?;
        self.once(&format!("client:{jti}"), claims["exp"].as_i64().unwrap_or(0)).map_err(|e| denied(e.message))
    }

    async fn tenant_key(&self, kid: Option<&str>) -> Result<DecodingKey, String> {
        if self.tenant_jwks.read().await.is_none() {
            let set = self
                .http
                .get(format!("{}/.well-known/jwks.json", self.client_id))
                .send()
                .await
                .and_then(reqwest::Response::error_for_status)
                .map_err(|e| e.to_string())?
                .json::<JwkSet>()
                .await
                .map_err(|e| e.to_string())?;
            *self.tenant_jwks.write().await = Some(set);
        }
        let guard = self.tenant_jwks.read().await;
        let set = guard.as_ref().expect("loaded");
        let jwk = match kid {
            Some(k) => set.find(k),
            None => set.keys.first(),
        }
        .ok_or_else(|| "signing key not found".to_string())?;
        DecodingKey::from_jwk(jwk).map_err(|e| e.to_string())
    }

    fn once(&self, id: &str, expires_at: i64) -> Result<(), LoginBridgeError> {
        match &self.cfg.use_once {
            Some(f) if !f(id, expires_at) => Err(refuse("invalid_grant", "Already used", 400)),
            _ => Ok(()),
        }
    }

    fn open_code(&self, code: &str) -> Result<Code, LoginBridgeError> {
        let invalid = || refuse("invalid_grant", "The code is invalid or expired", 400);
        let raw = B64.decode(code).map_err(|_| invalid())?;
        if raw.len() < 12 + 16 {
            return Err(invalid());
        }
        let plain = self
            .code_key
            .decrypt(Nonce::from_slice(&raw[..12]), Payload { msg: &raw[12..], aad: self.client_id.as_bytes() })
            .map_err(|_| invalid())?;
        let code: Code = serde_json::from_slice(&plain).map_err(|_| invalid())?;
        if code.aud != self.client_id || (self.clock)() > code.exp {
            return Err(invalid());
        }
        Ok(code)
    }

    fn answer(&self, user: &BridgeUser, credential: &BridgeCredential) -> BridgeResponse {
        let now = (self.clock)();
        let mut jti = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut jti);
        let mut claims = json!({
            "iss": self.cfg.issuer, "aud": self.client_id, "sub": user.sub,
            "jti": B64.encode(jti), "iat": now, "exp": now + ASSERTION_SECONDS,
        });
        if let Some(email) = &user.email {
            claims["email"] = json!(email);
            claims["email_verified"] = json!(user.email_verified);
        }
        if let Some(name) = &user.name {
            claims["name"] = json!(name);
        }
        let mut header = Header::new(Algorithm::RS256);
        header.kid = self.jwk["kid"].as_str().map(str::to_string);
        let assertion = jsonwebtoken::encode(&header, &claims, &self.encoding_key).expect("sign");
        let mut cred = serde_json::to_value(credential).expect("serializable");
        if credential.expires_in == Some(0) {
            cred.as_object_mut().map(|m| m.remove("expires_in"));
        }
        json_response(200, json!({ "assertion": assertion, "credential": cred }))
    }
}

fn error_response(e: &LoginBridgeError) -> BridgeResponse {
    json_response(e.status, json!({ "error": e.error, "error_description": e.message }))
}

fn json_response(status: u16, body: Value) -> BridgeResponse {
    BridgeResponse {
        status,
        headers: vec![("Content-Type", "application/json"), ("Cache-Control", "no-store")],
        body: body.to_string(),
    }
}

fn with_params(url: &str, params: &[(&str, &str)]) -> String {
    let mut u = reqwest::Url::parse(url).expect("checked URL");
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in params {
            q.append_pair(k, v);
        }
    }
    u.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    const DOMAIN: &str = "acme.eu.authaction.com";
    const CLIENT_ID: &str = "https://acme.eu.authaction.com";
    const TOKEN_URL: &str = "https://app.example.com/authaction/token";
    const REVOKE_URL: &str = "https://app.example.com/authaction/revoke";
    const CALLBACK: &str = "https://acme.eu.authaction.com/oauth2/login/callback";

    struct Keys {
        bridge: String,
        tenant: RsaPrivateKey,
        other: RsaPrivateKey,
        other_pem: String,
    }

    fn keys() -> &'static Keys {
        static K: OnceLock<Keys> = OnceLock::new();
        K.get_or_init(|| {
            let mut rng = rand::thread_rng();
            let gen = |rng: &mut rand::rngs::ThreadRng| RsaPrivateKey::new(rng, 2048).unwrap();
            let bridge = gen(&mut rng);
            let other = gen(&mut rng);
            Keys {
                bridge: bridge.to_pkcs8_pem(Default::default()).unwrap().to_string(),
                tenant: gen(&mut rng),
                other_pem: other.to_pkcs8_pem(Default::default()).unwrap().to_string(),
                other,
            }
        })
    }

    fn tenant_jwks() -> Value {
        let k = &keys().tenant;
        json!({ "keys": [{ "kty": "RSA", "kid": "tenant-1", "alg": "RS256", "use": "sig",
            "n": B64.encode(k.n().to_bytes_be()), "e": B64.encode(k.e().to_bytes_be()) }] })
    }

    fn bridge_with(pem: &str, hosts: Vec<String>) -> LoginBridge {
        let seen = Arc::new(Mutex::new(HashSet::<String>::new()));
        let mut cfg = LoginBridgeConfig::new(DOMAIN, "https://app.example.com", pem, TOKEN_URL);
        cfg.revoke_url = Some(REVOKE_URL.into());
        cfg.callback_hosts = hosts;
        cfg.tenant_jwks = Some(tenant_jwks());
        cfg.use_once = Some(Arc::new(move |id: &str, _| seen.lock().unwrap().insert(id.to_string())));
        LoginBridge::new(cfg).unwrap()
    }

    fn bridge() -> LoginBridge {
        bridge_with(&keys().bridge, vec![])
    }

    #[derive(Default)]
    struct A<'a> {
        aud: Option<&'a str>,
        iss: Option<&'a str>,
        sub: Option<&'a str>,
        key: Option<&'a RsaPrivateKey>,
        exp: Option<i64>,
    }

    fn assertion(a: A) -> String {
        let iss = a.iss.unwrap_or(CLIENT_ID);
        let key = a.key.unwrap_or(&keys().tenant);
        let der = rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_der(key).unwrap();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("tenant-1".into());
        let mut jti = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut jti);
        let claims = json!({ "iss": iss, "sub": a.sub.unwrap_or(iss), "aud": a.aud.unwrap_or(TOKEN_URL),
            "jti": B64.encode(jti), "iat": now(), "exp": a.exp.unwrap_or(now() + 60) });
        jsonwebtoken::encode(&header, &claims, &EncodingKey::from_rsa_der(der.as_bytes())).unwrap()
    }

    fn authorize(verifier: &str, over: &[(&str, &str)]) -> HashMap<String, String> {
        let mut q: HashMap<String, String> = [
            ("client_id", CLIENT_ID.to_string()),
            ("redirect_uri", CALLBACK.to_string()),
            ("response_type", "code".into()),
            ("state", "st-1".into()),
            ("code_challenge", B64.encode(Sha256::digest(verifier.as_bytes()))),
            ("code_challenge_method", "S256".into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        for (k, v) in over {
            q.insert(k.to_string(), v.to_string());
        }
        q
    }

    fn query(url: &str) -> HashMap<String, String> {
        reqwest::Url::parse(url).unwrap().query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
    }

    fn user() -> BridgeUser {
        BridgeUser { sub: "user-42".into(), email: Some("p@example.com".into()), email_verified: true, name: Some("Pat".into()) }
    }

    fn sign_in(b: &LoginBridge, u: &BridgeUser) -> (String, String, String) {
        let mut r = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut r);
        let verifier = B64.encode(r);
        let redirect = b.complete_authorize(&b.parse_authorize(&authorize(&verifier, &[])).unwrap(), u);
        let code = query(&redirect)["code"].clone();
        (verifier, code, redirect)
    }

    async fn exchange(b: &LoginBridge, code: &str, verifier: &str, over: &[(&str, &str)], issued: &Mutex<Vec<BridgeUser>>) -> BridgeResponse {
        let mut form: HashMap<String, String> = [
            ("grant_type", "authorization_code".to_string()),
            ("code", code.into()),
            ("code_verifier", verifier.into()),
            ("redirect_uri", CALLBACK.into()),
            ("client_id", CLIENT_ID.into()),
            ("client_assertion_type", JWT_BEARER.into()),
            ("client_assertion", assertion(A::default())),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        for (k, v) in over {
            form.insert(k.to_string(), v.to_string());
        }
        b.token(
            &form,
            |u| async move {
                issued.lock().unwrap().push(u);
                BridgeCredential { access_token: "api-at-1".into(), expires_in: Some(900), refresh_token: Some("api-rt-1".into()) }
            },
            |rt| async move { refresh(&rt) },
        )
        .await
    }

    fn refresh(rt: &str) -> Option<(BridgeUser, BridgeCredential)> {
        (rt == "api-rt-1").then(|| {
            (user(), BridgeCredential { access_token: "api-at-2".into(), expires_in: Some(900), refresh_token: Some("api-rt-2".into()) })
        })
    }

    fn body(r: &BridgeResponse) -> Value {
        serde_json::from_str(&r.body).unwrap()
    }

    fn decode_assertion(b: &LoginBridge, jwt: &str) -> Value {
        let set: JwkSet = serde_json::from_value(b.jwks()).unwrap();
        let mut v = Validation::new(Algorithm::RS256);
        v.set_issuer(&["https://app.example.com"]);
        v.set_audience(&[CLIENT_ID]);
        jsonwebtoken::decode::<Value>(jwt, &DecodingKey::from_jwk(&set.keys[0]).unwrap(), &v).unwrap().claims
    }

    #[tokio::test]
    async fn end_to_end_sign_in_with_an_assertion_authaction_can_verify() {
        let b = bridge();
        let issued = Mutex::new(vec![]);
        let (verifier, code, redirect) = sign_in(&b, &user());
        assert!(redirect.starts_with(&format!("{CALLBACK}?")));
        assert_eq!(query(&redirect)["state"], "st-1");
        let r = exchange(&b, &code, &verifier, &[], &issued).await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(r.headers.contains(&("Cache-Control", "no-store")));
        assert_eq!(body(&r)["credential"], json!({ "access_token": "api-at-1", "expires_in": 900, "refresh_token": "api-rt-1" }));
        assert_eq!(*issued.lock().unwrap(), vec![user()]);
        let claims = decode_assertion(&b, body(&r)["assertion"].as_str().unwrap());
        assert_eq!(claims["sub"], "user-42");
        assert_eq!(claims["email_verified"], true);
        assert!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap() <= 300);
        assert!(!claims["jti"].as_str().unwrap().is_empty());
    }

    #[test]
    fn jwks_is_public_only() {
        let k = &bridge().jwks()["keys"][0];
        assert!(k.get("d").is_none());
        assert_eq!(k.as_object().unwrap().len(), 6);
    }

    #[test]
    fn refuses_bad_authorize() {
        let b = bridge();
        let http = format!("http://{DOMAIN}/oauth2/login/callback");
        let path = format!("{CLIENT_ID}/somewhere");
        for over in [
            ("client_id", "https://evil.example.com"),
            ("redirect_uri", "https://evil.example.com/oauth2/login/callback"),
            ("redirect_uri", path.as_str()),
            ("redirect_uri", http.as_str()),
            ("code_challenge_method", "plain"),
            ("state", ""),
            ("response_type", "token"),
        ] {
            assert!(b.parse_authorize(&authorize(&"v".repeat(43), &[over])).is_err(), "{over:?} accepted");
        }
        let cb = "https://login.acme.com/oauth2/login/callback";
        let custom = bridge_with(&keys().bridge, vec!["login.acme.com".into()]);
        assert_eq!(custom.parse_authorize(&authorize("v", &[("redirect_uri", cb)])).unwrap().redirect_uri, cb);
        let req = b.parse_authorize(&authorize("v", &[])).unwrap();
        let q = query(&b.deny_authorize(&req, "access_denied"));
        assert_eq!((q["error"].as_str(), q["state"].as_str()), ("access_denied", "st-1"));
    }

    #[tokio::test]
    async fn refuses_wrong_verifier_reuse_redirect_change_foreign_and_expired_codes() {
        let b = bridge();
        let issued = Mutex::new(vec![]);
        let (_, code, _) = sign_in(&b, &user());
        assert_eq!(exchange(&b, &code, &"x".repeat(43), &[], &issued).await.status, 400);

        let (v, code, _) = sign_in(&b, &user());
        assert_eq!(exchange(&b, &code, &v, &[], &issued).await.status, 200);
        let again = exchange(&b, &code, &v, &[], &issued).await;
        assert_eq!((again.status, body(&again)["error"].clone()), (400, json!("invalid_grant")));

        let (v, code, _) = sign_in(&b, &user());
        let changed = [("redirect_uri", "https://login.acme.com/oauth2/login/callback")];
        assert_eq!(exchange(&b, &code, &v, &changed, &issued).await.status, 400);

        let (v, code, _) = sign_in(&bridge_with(&keys().other_pem, vec![]), &user());
        assert_eq!(exchange(&b, &code, &v, &[], &issued).await.status, 400);

        let (v, code, _) = sign_in(&b, &user());
        let later = bridge().with_clock(|| now() + 120);
        let expired = exchange(&later, &code, &v, &[], &issued).await;
        assert_eq!((expired.status, body(&expired)["error"].clone()), (400, json!("invalid_grant")));
        assert_eq!(issued.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn refuses_bad_client_assertions() {
        let other = "https://other.eu.authaction.com";
        let cases: Vec<(&str, String)> = vec![
            ("none", String::new()),
            ("audience", assertion(A { aud: Some("https://elsewhere.example.com"), ..A::default() })),
            ("key", assertion(A { key: Some(&keys().other), ..A::default() })),
            ("tenant", assertion(A { iss: Some(other), ..A::default() })),
            ("issuer", assertion(A { iss: Some(other), sub: Some(CLIENT_ID), ..A::default() })),
            ("subject", assertion(A { sub: Some(other), ..A::default() })),
            ("expired", assertion(A { exp: Some(now() - 120), ..A::default() })),
        ];
        for (what, a) in cases {
            let b = bridge();
            let issued = Mutex::new(vec![]);
            let (v, code, _) = sign_in(&b, &user());
            let r = exchange(&b, &code, &v, &[("client_assertion", a.as_str())], &issued).await;
            assert_eq!((r.status, body(&r)["error"].clone()), (401, json!("invalid_client")), "{what}: {}", r.body);
            assert!(issued.lock().unwrap().is_empty(), "{what}");
        }
    }

    #[tokio::test]
    async fn refuses_a_replayed_client_assertion() {
        let b = bridge();
        let issued = Mutex::new(vec![]);
        let a = assertion(A::default());
        let (v, code, _) = sign_in(&b, &user());
        assert_eq!(exchange(&b, &code, &v, &[("client_assertion", a.as_str())], &issued).await.status, 200);
        let (v, code, _) = sign_in(&b, &user());
        assert_eq!(exchange(&b, &code, &v, &[("client_assertion", a.as_str())], &issued).await.status, 401);
    }

    #[tokio::test]
    async fn refresh_and_invalid_grant() {
        let b = bridge();
        let form = |rt: &str, grant: &str| -> HashMap<String, String> {
            [
                ("grant_type", grant.to_string()),
                ("refresh_token", rt.to_string()),
                ("client_id", CLIENT_ID.to_string()),
                ("client_assertion_type", JWT_BEARER.to_string()),
                ("client_assertion", assertion(A::default())),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect()
        };
        let issue = |_u: BridgeUser| async { unreachable!() };
        let ok = b.token(&form("api-rt-1", "refresh_token"), issue, |rt| async move { refresh(&rt) }).await;
        assert_eq!(ok.status, 200);
        assert_eq!(body(&ok)["credential"]["access_token"], "api-at-2");
        assert_eq!(decode_assertion(&b, body(&ok)["assertion"].as_str().unwrap())["sub"], "user-42");
        let gone = b.token(&form("api-rt-old", "refresh_token"), issue, |rt| async move { refresh(&rt) }).await;
        assert_eq!((gone.status, body(&gone)["error"].clone()), (400, json!("invalid_grant")));
        let pw = b.token(&form("x", "password"), issue, |rt| async move { refresh(&rt) }).await;
        assert_eq!(body(&pw)["error"], "unsupported_grant_type");
    }

    #[tokio::test]
    async fn revoke_only_for_an_authenticated_call() {
        let b = bridge();
        let revoked = Mutex::new(Vec::<String>::new());
        let form = |aud: &str| -> HashMap<String, String> {
            [
                ("token", "api-rt-1".to_string()),
                ("client_id", CLIENT_ID.to_string()),
                ("client_assertion_type", JWT_BEARER.to_string()),
                ("client_assertion", assertion(A { aud: Some(aud), ..A::default() })),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect()
        };
        let r = b.revoke(&form(TOKEN_URL), |t| async { revoked.lock().unwrap().push(t) }).await;
        assert_eq!(r.status, 401);
        assert!(revoked.lock().unwrap().is_empty());
        let r = b.revoke(&form(REVOKE_URL), |t| async { revoked.lock().unwrap().push(t) }).await;
        assert_eq!(r.status, 200);
        assert_eq!(*revoked.lock().unwrap(), vec!["api-rt-1".to_string()]);
    }

    #[tokio::test]
    async fn email_verified_only_when_your_app_says_so() {
        let b = bridge();
        let issued = Mutex::new(vec![]);
        let u = BridgeUser { email: Some("x@example.com".into()), ..BridgeUser::new("u") };
        let (v, code, _) = sign_in(&b, &u);
        let r = exchange(&b, &code, &v, &[], &issued).await;
        assert_eq!(decode_assertion(&b, body(&r)["assertion"].as_str().unwrap())["email_verified"], false);
    }
}
