//! The userinfo endpoint (OpenID Connect Core 1.0, section 5.3).
//!
//! The access token carries who logged in (see [`AccessTokenState`]), so this needs no state: it
//! decodes the token, checks it hasn't expired, and returns the same claims the ID token has.

use openidconnect::{UserInfoClaims, core::CoreGenderClaim};
use serde::Deserialize;
use topcoat::{
    context::{Cx, app_context},
    router::{
        HeaderValue,
        content::{Form, Json},
        error::unauthorized,
        header::{AUTHORIZATION, WWW_AUTHENTICATE},
        request::headers,
        response::response_headers,
        route,
    },
};

use crate::{AccessTokenState, MyAdditionalClaims, State, user_claims};

type MyUserInfoClaims = UserInfoClaims<MyAdditionalClaims, CoreGenderClaim>;

/// A token sent in the form body (RFC 6750 section 2.2), or in the query string on a GET.
#[derive(Deserialize)]
struct TokenParameter {
    access_token: Option<String>,
}

#[route([GET, POST] "/userinfo")]
async fn userinfo(
    cx: &Cx,
    parameter: Option<Form<TokenParameter>>,
) -> topcoat::Result<Json<MyUserInfoClaims>> {
    let state: &State = app_context(cx);

    let token = bearer_token(cx).or(parameter.and_then(|Form(p)| p.access_token));
    let Some(token) = token else {
        // No credentials at all: RFC 6750 section 3.1 says to send no error code.
        response_headers(cx).append(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return Err(unauthorized().into());
    };
    let access_token = AccessTokenState::decode(&token)
        .filter(|access_token| access_token.exp > chrono::Utc::now().timestamp());
    let Some(access_token) = access_token else {
        response_headers(cx).append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Bearer error="invalid_token""#),
        );
        return Err(unauthorized().into());
    };

    let (standard_claims, additional_claims) =
        user_claims(state, &access_token.user_to_log_in).await;
    Ok(Json(UserInfoClaims::new(
        standard_claims,
        additional_claims,
    )))
}

/// The token from an `Authorization: Bearer <token>` header (RFC 6750 section 2.1).
fn bearer_token(cx: &Cx) -> Option<String> {
    let value = headers(cx).get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim().to_string())
}
