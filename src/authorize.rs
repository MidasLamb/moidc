//! The authorization endpoint (OpenID Connect Core 1.0, section 3.1.2).
//!
//! moidc keeps no server-side state: everything the token endpoint needs goes into the code
//! (see [`CodeState`]), and who is logged in is remembered in a session cookie in the browser.

use std::collections::HashMap;

use chrono::Utc;
use openidconnect::url::Url;
use serde::{Deserialize, Serialize};
use topcoat::{
    context::{Cx, app_context},
    router::{
        HeaderValue,
        content::Form,
        error::{SeeOther, bad_request, see_other},
        header::{COOKIE, SET_COOKIE},
        query_params,
        request::headers,
        response::response_headers,
        route,
    },
};

use crate::{CodeState, State, decode_state, encode_state};

/// The parameters of an authorization request. Every field is optional so that moidc can answer
/// a bad request with a proper OAuth error instead of a bare 400.
#[query_params]
#[derive(Debug, Clone, Default)]
pub(crate) struct AuthorizeQuery {
    pub(crate) response_type: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) state: Option<String>,
    pub(crate) code_challenge: Option<String>,
    pub(crate) code_challenge_method: Option<String>,
    pub(crate) redirect_uri: Option<String>,
    pub(crate) scope: Option<String>,
    pub(crate) nonce: Option<String>,
    pub(crate) login_hint: Option<String>,
    pub(crate) prompt: Option<String>,
    pub(crate) request: Option<String>,
    pub(crate) request_uri: Option<String>,
}

impl AuthorizeQuery {
    /// The parameters the login form passes back to `/authorize`. `login_hint` comes from the
    /// form itself, and `prompt` has done its job once the form is shown.
    pub(crate) fn into_hashmap(self) -> HashMap<&'static str, String> {
        [
            ("response_type", self.response_type),
            ("client_id", self.client_id),
            ("state", self.state),
            ("code_challenge", self.code_challenge),
            ("code_challenge_method", self.code_challenge_method),
            ("redirect_uri", self.redirect_uri),
            ("scope", self.scope),
            ("nonce", self.nonce),
        ]
        .into_iter()
        .filter_map(|(k, v)| Some((k, v?)))
        .collect()
    }
}

const SESSION_COOKIE: &str = "moidc_session";

#[tracing::instrument(skip_all)]
#[route([GET, POST] "/authorize")]
async fn authorize(cx: &Cx, request: Option<Form<AuthorizeQuery>>) -> topcoat::Result<SeeOther> {
    let state: &State = app_context(cx);
    let auth = request.map(|Form(auth)| auth).unwrap_or_default();

    // Without a usable redirect_uri there is nowhere to send an error, so show one instead.
    let Some(redirect_uri) = auth.redirect_uri.as_deref() else {
        return Err(bad_request("redirect_uri is missing").into());
    };
    let Ok(redirect_uri) = Url::parse(redirect_uri) else {
        return Err(bad_request("redirect_uri is not a valid URL").into());
    };
    let Some(client_id) = auth.client_id.clone() else {
        return Err(bad_request("client_id is missing").into());
    };
    let error = |error: &str, description: &str| {
        error_redirect(&redirect_uri, error, description, auth.state.as_deref())
    };

    match auth.response_type.as_deref() {
        None => return Ok(error("invalid_request", "response_type is missing")),
        Some("code") => {}
        Some(_) => {
            return Ok(error(
                "unsupported_response_type",
                "moidc only supports the code flow",
            ));
        }
    }
    if auth.request.is_some() {
        return Ok(error(
            "request_not_supported",
            "moidc doesn't support request objects",
        ));
    }
    if auth.request_uri.is_some() {
        return Ok(error(
            "request_uri_not_supported",
            "moidc doesn't support request_uri",
        ));
    }

    let prompt_none = auth
        .prompt
        .as_deref()
        .is_some_and(|prompt| prompt.split(' ').any(|p| p == "none"));

    let session = match auth.login_hint.clone() {
        // A login_hint skips the form: that counts as logging in now.
        Some(login_hint) => Session {
            user: login_hint,
            auth_time: Utc::now().timestamp(),
        },
        // prompt=none forbids showing the login form: use the session, if there is one. That is
        // not a new login, so the original auth_time carries over (OIDC Core section 2).
        None if prompt_none => match session(cx) {
            Some(session) => session,
            None => return Ok(error("login_required", "no user is logged in")),
        },
        None => {
            let mut url = state.base_url().await.join("form").unwrap();
            for (k, v) in auth.into_hashmap() {
                url.query_pairs_mut().append_pair(k, &v);
            }
            return Ok(see_other(url));
        }
    };

    let code = CodeState {
        nonce: auth.nonce.clone(),
        user_to_log_in: session.user.clone(),
        client_id,
        auth_time: session.auth_time,
    }
    .to_url_query_parameter();

    set_session(cx, &session);

    let mut url = redirect_uri;
    url.query_pairs_mut().append_pair("code", &code);
    if let Some(state) = &auth.state {
        url.query_pairs_mut().append_pair("state", state);
    }
    Ok(see_other(url))
}

/// Send the user back to the client with an error (RFC 6749 section 4.1.2.1).
fn error_redirect(
    redirect_uri: &Url,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> SeeOther {
    let mut url = redirect_uri.clone();
    url.query_pairs_mut()
        .append_pair("error", error)
        .append_pair("error_description", description);
    if let Some(state) = state {
        url.query_pairs_mut().append_pair("state", state);
    }
    see_other(url)
}

/// Who logged in last in this browser, and when: kept in a cookie, so moidc stays stateless.
#[derive(Serialize, Deserialize)]
struct Session {
    user: String,
    /// In seconds since the epoch.
    auth_time: i64,
}

/// The session from this browser's cookie, if it has one.
fn session(cx: &Cx) -> Option<Session> {
    headers(cx)
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|cookie| {
            cookie
                .trim()
                .strip_prefix(SESSION_COOKIE)?
                .strip_prefix('=')
        })
        .and_then(decode_state)
}

fn set_session(cx: &Cx, session: &Session) {
    let cookie = format!(
        "{SESSION_COOKIE}={}; Path=/; HttpOnly; SameSite=Lax",
        encode_state(session)
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response_headers(cx).append(SET_COOKIE, value);
    }
}
