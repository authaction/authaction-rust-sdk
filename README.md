# authaction-rust-sdk

AuthAction JWT verification SDK for Rust. Works with **Actix-web** and any async Rust framework.

## Installation

```toml
[dependencies]
authaction = "0.1"

# With Actix-web extractor
authaction = { version = "0.1", features = ["actix"] }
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
