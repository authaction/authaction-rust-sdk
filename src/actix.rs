//! Actix-web `FromRequest` extractor for AuthAction JWT verification.
//!
//! # Example
//!
//! ```rust,no_run
//! use actix_web::{web, App, HttpServer};
//! use authaction::{Verifier, actix::AuthenticatedUser};
//!
//! async fn protected(user: AuthenticatedUser) -> impl actix_web::Responder {
//!     actix_web::HttpResponse::Ok().json(serde_json::json!({ "sub": user.claims.sub }))
//! }
//!
//! #[actix_web::main]
//! async fn main() -> std::io::Result<()> {
//!     let verifier = Verifier::new("myapp.eu.authaction.com", "https://api.myapp.com");
//!     HttpServer::new(move || {
//!         App::new()
//!             .app_data(web::Data::new(verifier.clone()))
//!             .route("/protected", web::get().to(protected))
//!     })
//!     .bind("0.0.0.0:8080")?
//!     .run()
//!     .await
//! }
//! ```

use std::future::{ready, Future, Ready};
use std::pin::Pin;

use actix_web::{dev::Payload, error, web, FromRequest, HttpRequest};

use crate::verifier::{Claims, Verifier};

/// Actix-web request extractor. Adding it as a handler parameter automatically
/// validates the Bearer JWT and injects the decoded claims.
/// Returns `401 Unauthorized` if the token is missing or invalid.
pub struct AuthenticatedUser {
    pub claims: Claims,
}

impl FromRequest for AuthenticatedUser {
    type Error = actix_web::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> Self::Future {
        let req = req.clone();
        Box::pin(async move {
            let verifier = req
                .app_data::<web::Data<Verifier>>()
                .ok_or_else(|| error::ErrorInternalServerError("Verifier not configured"))?;

            let auth_header = req
                .headers()
                .get("Authorization")
                .and_then(|v| v.to_str().ok());

            let claims = verifier
                .verify_request(auth_header)
                .await
                .ok_or_else(|| error::ErrorUnauthorized("Unauthorized"))?;

            Ok(AuthenticatedUser { claims })
        })
    }
}
