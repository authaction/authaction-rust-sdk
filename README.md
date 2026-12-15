# authaction-rust-sdk

AuthAction JWT verification SDK for Rust. Works with **Actix-web** and any async Rust framework.

## Installation

```toml
[dependencies]
authaction = "0.2"

# With Actix-web extractor
authaction = { version = "0.2", features = ["actix"] }
```

## Quick start

```rust
use authaction::Verifier;

let verifier = Verifier::new("myapp.eu.authaction.com", "https://api.myapp.com");

match verifier.verify_token("your.jwt.token").await {
    Ok(claims)  => println!("sub: {}", claims.sub),
    Err(e)      => eprintln!("invalid: {e}"),
}

// From Authorization header — returns None on missing/invalid
let claims = verifier.verify_request(Some("Bearer your.token")).await;
```

## Actix-web extractor

```rust
use actix_web::{web, App, HttpServer};
use authaction::{Verifier, actix::AuthenticatedUser};

async fn protected(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(json!({ "sub": user.claims.sub }))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let verifier = Verifier::new("myapp.eu.authaction.com", "https://api.myapp.com");
    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(verifier.clone()))
            .route("/protected", web::get().to(protected))
    })
    .bind("0.0.0.0:8080")?.run().await
}
```

## Hosted MCP: choose endpoints in code

AuthAction can host an MCP server for your API. Rust frameworks do not
expose their route tables, so record each tool next to the route that
serves it; everything else stays private.

```rust
use authaction::hosted_mcp::{Registry, Tool};
use serde_json::json;

let mut tools = Registry::new();

let app = Router::new()
    .route("/orders/:id", get(get_order))
    .route("/orders", post(create_order));
tools.add(Tool::get("getOrder", "/orders/:id").description("Get one order").hide_response_fields(&["card"]));
tools.add(
    Tool::post("createOrder", "/orders")
        .input(json!({ "type": "object", "properties": { "item": { "type": "string" } } })),
);

tools.export_if_requested(); // before serving
```

`{id}` (axum 0.8, actix) and `:id` (axum 0.7) both work. Other options:
`read_only`, `enabled`, `input_in("field", "query")`.

Write the manifest at build time and push it from CI:

```bash
AUTHACTION_MCP_EXPORT=mcp-manifest.json cargo run
npx @authaction/cli hosted-mcp sync orders --manifest mcp-manifest.json
```

## Login bridge: hosted MCP with your own login

When your API sits behind your own login rather than an OpenID provider,
add a login bridge: routes in your app that sign the person in with the
login you already have and hand AuthAction the credential your API
already accepts. Nothing changes in your API. Enable the feature:

```toml
authaction = { version = "0.2", features = ["login-bridge"] }
```

```rust
use authaction::login_bridge::{BridgeCredential, BridgeUser, LoginBridge, LoginBridgeConfig};

let mut cfg = LoginBridgeConfig::new(
    "acme.eu.authaction.com",                 // your AuthAction tenant
    "https://app.example.com",                // add as a trusted issuer
    &std::env::var("BRIDGE_PRIVATE_KEY")?,    // RSA, PEM
    "https://app.example.com/authaction/token",
);
cfg.revoke_url = Some("https://app.example.com/authaction/revoke".into()); // optional
let bridge = LoginBridge::new(cfg)?;

// GET /authaction/authorize, after your login
let request = bridge.parse_authorize(&query)?;
let redirect_to = bridge.complete_authorize(&request, &BridgeUser {
    sub: user.id.to_string(), email: Some(user.email), email_verified: user.email_verified, name: None,
});

// POST /authaction/token (form body)
let response = bridge.token(&form,
    |user| async move { api_tokens.issue(&user.sub).await },          // your API's credential
    |refresh_token| async move { api_tokens.refresh(&refresh_token).await }, // Some((user, credential)) or None
).await;
// send response.status, response.headers, response.body

// POST /authaction/revoke (optional), GET /.well-known/jwks.json
bridge.revoke(&form, |token| async move { api_tokens.revoke(&token).await }).await;
bridge.jwks();
```

Then in AuthAction add the trusted issuer (your issuer and JWKS URL), a
login bridge connection with your URLs, and pick the connection on your
hosted MCP server.

Every call to your token and revoke routes is signed by your AuthAction
tenant's key, so there is no shared secret. Sign-in uses PKCE. The bridge
keeps no state, so it runs on serverless functions; to also refuse a code
used twice, set `use_once` backed by your store.

## Error types

```rust
use authaction::AuthActionError;

match verifier.verify_token(token).await {
    Err(AuthActionError::TokenExpired)      => { /* exp in the past */ }
    Err(AuthActionError::TokenInvalid(msg)) => { /* bad signature / claims */ }
    Err(AuthActionError::JwksFetch(msg))    => { /* network error */ }
    Ok(claims) => { /* use claims */ }
}
```

## Environment variables

```bash
AUTHACTION_DOMAIN=your-tenant.eu.authaction.com
AUTHACTION_AUDIENCE=https://api.your-app.com
```

## License

MIT
