use std::collections::HashMap;

use serde_json::Value;

/// Verified claims extracted from an AuthAction JWT access token.
#[derive(Debug, Clone)]
pub struct TokenPayload {
    /// Subject — the user or M2M client identifier.
    pub sub: String,
    /// Issuer.
    pub iss: String,
    /// Audience values (may be one or many).
    pub aud: Vec<String>,
    /// Expiry time (Unix seconds).
    pub exp: i64,
    /// Issued-at time (Unix seconds).
    pub iat: i64,
    /// Space-separated list of granted OAuth2 scopes.
    pub scope: String,
    /// Additional claims not covered by the standard fields above.
    pub extra: HashMap<String, Value>,
}

impl TokenPayload {
    /// Reports whether the token includes the given OAuth2 scope.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.split_whitespace().any(|s| s == scope)
    }
}

const STANDARD_CLAIMS: &[&str] = &["sub", "iss", "aud", "exp", "iat", "nbf", "jti", "scope"];

pub(crate) fn from_map(mut map: HashMap<String, Value>) -> TokenPayload {
    let sub = take_string(&mut map, "sub");
    let iss = take_string(&mut map, "iss");
    let scope = take_string(&mut map, "scope");
    let exp = take_i64(&mut map, "exp");
    let iat = take_i64(&mut map, "iat");

    let aud = match map.remove("aud") {
        Some(Value::String(s)) => vec![s],
        Some(Value::Array(arr)) => arr
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => vec![],
    };

    for key in STANDARD_CLAIMS {
        map.remove(*key);
    }

    TokenPayload {
        sub,
        iss,
        aud,
        exp,
        iat,
        scope,
        extra: map,
    }
}

fn take_string(map: &mut HashMap<String, Value>, key: &str) -> String {
    match map.remove(key) {
        Some(Value::String(s)) => s,
        _ => String::new(),
    }
}

fn take_i64(map: &mut HashMap<String, Value>, key: &str) -> i64 {
    map.remove(key)
        .and_then(|v| v.as_f64())
        .map(|f| f as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload_with_scope(scope: &str) -> TokenPayload {
        TokenPayload {
            sub: "u1".into(),
            iss: "https://example.com".into(),
            aud: vec!["aud".into()],
            exp: 9999999999,
            iat: 1000000000,
            scope: scope.into(),
            extra: HashMap::new(),
        }
    }

    #[test]
    fn has_scope_exact_match() {
        assert!(payload_with_scope("read:items").has_scope("read:items"));
    }

    #[test]
    fn has_scope_multi_space_separated() {
        assert!(payload_with_scope("openid profile read:items").has_scope("read:items"));
        assert!(payload_with_scope("openid profile read:items").has_scope("openid"));
    }

    #[test]
    fn has_scope_missing() {
        assert!(!payload_with_scope("read:items").has_scope("write:items"));
    }

    #[test]
    fn has_scope_empty_scope_field() {
        assert!(!payload_with_scope("").has_scope("read:items"));
    }

    #[test]
    fn has_scope_no_partial_match() {
        assert!(!payload_with_scope("read:itemsfoo").has_scope("read:items"));
    }

    #[test]
    fn from_map_standard_fields() {
        let mut map = HashMap::new();
        map.insert("sub".into(), Value::String("user-1".into()));
        map.insert(
            "iss".into(),
            Value::String("https://acme.eu.authaction.com".into()),
        );
        map.insert("aud".into(), Value::String("https://api.acme.com".into()));
        map.insert("exp".into(), Value::from(9999999999_i64));
        map.insert("iat".into(), Value::from(1000000000_i64));
        map.insert("scope".into(), Value::String("openid profile".into()));

        let p = from_map(map);
        assert_eq!(p.sub, "user-1");
        assert_eq!(p.iss, "https://acme.eu.authaction.com");
        assert_eq!(p.aud, vec!["https://api.acme.com"]);
        assert_eq!(p.scope, "openid profile");
        assert!(p.extra.is_empty());
    }

    #[test]
    fn from_map_array_audience() {
        let mut map = HashMap::new();
        map.insert(
            "aud".into(),
            Value::Array(vec![
                Value::String("https://api.acme.com".into()),
                Value::String("https://other.com".into()),
            ]),
        );
        let p = from_map(map);
        assert_eq!(p.aud, vec!["https://api.acme.com", "https://other.com"]);
    }

    #[test]
    fn from_map_extra_claims_preserved() {
        let mut map = HashMap::new();
        map.insert("sub".into(), Value::String("u1".into()));
        map.insert("org_id".into(), Value::String("org-abc".into()));
        map.insert(
            "roles".into(),
            Value::Array(vec![Value::String("admin".into())]),
        );

        let p = from_map(map);
        assert_eq!(p.extra["org_id"], Value::String("org-abc".into()));
        assert!(p.extra.contains_key("roles"));
    }

    #[test]
    fn from_map_standard_claims_not_in_extra() {
        let mut map = HashMap::new();
        for key in STANDARD_CLAIMS {
            map.insert((*key).to_string(), Value::String("x".into()));
        }
        let p = from_map(map);
        assert!(p.extra.is_empty());
    }
}
