use rsa::RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use std::{collections::HashMap, sync::Arc};
use topcoat::router::RouterBuilderDiscoverExt;
use topcoat::router::tower::TowerLayer;

use chrono::{Duration, Utc};
use openidconnect::{
    AccessToken, Audience, AuthUrl, EmptyAdditionalProviderMetadata, EmptyExtraTokenFields,
    EndUserEmail, EndUserUsername, IdToken, IdTokenClaims, IdTokenFields, IssuerUrl, JsonWebKeyId,
    JsonWebKeySetUrl, Nonce, ResponseTypes, Scope, StandardClaims, StandardTokenResponse,
    SubjectIdentifier, TokenUrl, UserInfoUrl,
    core::{
        CoreClaimName, CoreClientAuthMethod, CoreGenderClaim, CoreJsonWebKey, CoreJsonWebKeySet,
        CoreJsonWebKeyType, CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm,
        CoreProviderMetadata, CoreResponseType, CoreRsaPrivateSigningKey,
        CoreSubjectIdentifierType, CoreTokenType,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned, ser::SerializeMap};
use tokio::sync::Mutex;
use topcoat::{
    context::{Cx, app_context},
    router::{
        Router, StatusCode,
        content::{Form, Json},
        route,
    },
};

use crate::settings::PerUserSettings;

mod authorize;
mod form;
pub mod settings;
mod userinfo;

struct InnerState {
    settings: settings::Settings,
    rsa_private_key: RsaPrivateKey,
}

#[derive(Clone)]
struct State(Arc<Mutex<InnerState>>);

impl State {
    async fn allow_setting_edits(&self) -> bool {
        let inner = self.0.lock().await;
        inner.settings.allow_setting_edits
    }

    async fn base_url(&self) -> openidconnect::url::Url {
        let inner = self.0.lock().await;
        inner.settings.base_url.clone()
    }

    async fn rsa_private_key(&self) -> RsaPrivateKey {
        let inner = self.0.lock().await;
        inner.rsa_private_key.clone()
    }

    async fn per_user_settings(&self) -> HashMap<String, PerUserSettings> {
        let inner = self.0.lock().await;
        inner.settings.per_user_settings.clone()
    }

    async fn set_base_url(&self, base_url: openidconnect::url::Url) {
        let mut inner = self.0.lock().await;
        inner.settings.base_url = base_url
    }
}

pub async fn generate_router(settings: settings::Settings) -> Router {
    use tower_http::trace::TraceLayer;

    let private = tokio::fs::read_to_string(
        std::env::var("MOIDC_PRIVATE_KEY_PATH").unwrap_or("./private-key.pem".to_string()),
    )
    .await
    .unwrap();

    let rsa_private_key = RsaPrivateKey::from_pkcs8_pem(&private).unwrap();

    let state = State(Arc::new(Mutex::new(InnerState {
        settings,
        rsa_private_key,
    })));

    Router::builder()
        .app_context(state)
        .discover()
        .layer(TowerLayer::new(TraceLayer::new_for_http()))
        .build()
}

#[derive(Deserialize)]
struct SetSettings {
    base_url: Option<openidconnect::url::Url>,
}

#[route(POST "/settings")]
async fn set_settings(
    cx: &Cx,
    topcoat::router::content::Json(set_settings): topcoat::router::content::Json<SetSettings>,
) -> topcoat::Result<StatusCode> {
    let state: &State = app_context(cx);
    if !state.allow_setting_edits().await {
        return Ok(StatusCode::FORBIDDEN);
    }

    if let Some(base_url) = set_settings.base_url {
        state.set_base_url(base_url).await
    }
    Ok(StatusCode::OK)
}

#[route(POST "/token")]
async fn token_handler(
    cx: &Cx,
    Form(token_request): Form<TokenRequest>,
) -> topcoat::Result<(StatusCode, Json<serde_json::Value>)> {
    let state: &State = app_context(cx);

    match token_handler_int(state, token_request).await {
        Ok(response) => Ok((StatusCode::OK, Json(serde_json::to_value(response)?))),
        Err(TokenError(error, description)) => Ok((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": error, "error_description": description })),
        )),
    }
}

/// An error response from the token endpoint (RFC 6749 section 5.2): the code and a description.
struct TokenError(&'static str, &'static str);

/// Only what moidc reads: it doesn't check the client, the redirect_uri or PKCE.
#[derive(Debug, Deserialize)]
struct TokenRequest {
    code: Option<String>,
    grant_type: Option<String>,
}

/// How long an access token works at the userinfo endpoint.
const ACCESS_TOKEN_LIFETIME: Duration = Duration::hours(1);

#[derive(Debug, Deserialize)]
struct MyAdditionalClaims {
    groups: Vec<String>,
}

impl openidconnect::AdditionalClaims for MyAdditionalClaims {}

impl serde::Serialize for MyAdditionalClaims {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("groups", &self.groups)?;
        map.end()
    }
}

type MyIdTokenClaims = IdTokenClaims<MyAdditionalClaims, CoreGenderClaim>;
type MyIdTokenFields = IdTokenFields<
    MyAdditionalClaims,
    EmptyExtraTokenFields,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
    CoreJsonWebKeyType,
>;
type MyIdToken = IdToken<
    MyAdditionalClaims,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm,
    CoreJsonWebKeyType,
>;
type MyTokenResponse = StandardTokenResponse<MyIdTokenFields, CoreTokenType>;

/// Namespace for deriving subject identifiers. Don't change it: that would change every `sub`.
const SUBJECT_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0x6d6f_6964_632d_5375_6273_6a65_6374_4e53);

/// Derive a stable subject identifier from the user's email.
///
/// Pass the email with any `+...` suffix already stripped (the same value as the `email` claim),
/// so `alice+g.admins@example.com` and `alice@example.com` are the same user and differ only in
/// groups. The email is trimmed and lowercased first, then hashed into a UUIDv5.
fn stable_subject(email: &str) -> SubjectIdentifier {
    let normalized = email.trim().to_lowercase();
    SubjectIdentifier::new(
        uuid::Uuid::new_v5(&SUBJECT_NAMESPACE, normalized.as_bytes())
            .as_hyphenated()
            .to_string(),
    )
}

/// The `kid` of moidc's signing key: derived from the key, so it changes when the key does.
fn key_id(key: &RsaPrivateKey) -> JsonWebKeyId {
    JsonWebKeyId::new(
        uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, &key.n().to_bytes_be())
            .as_hyphenated()
            .to_string(),
    )
}

type MyStandardClaims = StandardClaims<CoreGenderClaim>;

/// The claims moidc knows about a user, shared by the ID token and the userinfo endpoint.
///
/// `login_hint` is what the user logged in with. A `+...` suffix is stripped for the email (and
/// so for `sub`), and each `+g.<name>` part adds the group `<name>` on top of the groups from the
/// per-user settings.
async fn user_claims(state: &State, login_hint: &str) -> (MyStandardClaims, MyAdditionalClaims) {
    let (first, domain) = login_hint.split_once('@').unwrap_or((login_hint, ""));
    let (normal_email, additional_things) = first.split_once('+').unwrap_or((first, ""));
    let email = format!("{}@{}", normal_email, domain);
    let mut groups = state
        .per_user_settings()
        .await
        .get(&email)
        .map(|pus| pus.groups.clone())
        .unwrap_or_default();
    for additional in additional_things.split('+') {
        if let Some(group_name) = additional.strip_prefix("g.") {
            groups.push(group_name.to_string());
        }
    }

    let standard_claims = StandardClaims::new(stable_subject(&email))
        .set_preferred_username(Some(EndUserUsername::new(email.clone())))
        .set_email(Some(EndUserEmail::new(email)))
        .set_email_verified(Some(true));
    (standard_claims, MyAdditionalClaims { groups })
}

/// Encode a value as base64url JSON: how moidc keeps codes and access tokens stateless.
fn encode_state(value: &impl Serialize) -> String {
    use base64::prelude::*;
    BASE64_URL_SAFE.encode(serde_json::to_string(value).unwrap())
}

/// The reverse of [`encode_state`]. `None` if `s` isn't something moidc handed out.
fn decode_state<T: DeserializeOwned>(s: &str) -> Option<T> {
    use base64::prelude::*;
    let bytes = BASE64_URL_SAFE.decode(s).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// What an access token carries, so the userinfo endpoint needs no server-side state.
///
/// Like codes, access tokens are unsigned: moidc does no real authentication anyway.
#[derive(Debug, Serialize, Deserialize)]
struct AccessTokenState {
    user_to_log_in: String,
    client_id: String,
    /// When the token stops working, in seconds since the epoch.
    exp: i64,
}

impl AccessTokenState {
    fn encode(&self) -> String {
        encode_state(self)
    }

    fn decode(s: &str) -> Option<Self> {
        decode_state(s)
    }
}

#[tracing::instrument(skip(state))]
async fn token_handler_int(
    state: &State,
    token_request: TokenRequest,
) -> Result<MyTokenResponse, TokenError> {
    match token_request.grant_type.as_deref() {
        Some("authorization_code") => {}
        None => return Err(TokenError("invalid_request", "grant_type is missing")),
        Some(_) => {
            return Err(TokenError(
                "unsupported_grant_type",
                "moidc only supports the authorization_code grant",
            ));
        }
    }
    let Some(code) = token_request.code else {
        return Err(TokenError("invalid_request", "code is missing"));
    };
    let Some(code_state) = CodeState::from_url_query_parameter(&code) else {
        return Err(TokenError("invalid_grant", "code was not issued by moidc"));
    };

    let rsa_private_key = state.rsa_private_key().await;
    let secret_document = rsa_private_key
        .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
        .unwrap();

    let base_url = state.base_url().await;

    let access_token = AccessToken::new(
        AccessTokenState {
            user_to_log_in: code_state.user_to_log_in.clone(),
            client_id: code_state.client_id.clone(),
            exp: (Utc::now() + ACCESS_TOKEN_LIFETIME).timestamp(),
        }
        .encode(),
    );

    let (standard_claims, additional_claims) = user_claims(state, &code_state.user_to_log_in).await;

    let token_claims = MyIdTokenClaims::new(
        IssuerUrl::from_url(base_url.clone()),
        vec![Audience::new(code_state.client_id)],
        Utc::now() + Duration::seconds(300),
        Utc::now(),
        standard_claims,
        additional_claims,
    );

    let token_claims = token_claims
        .set_nonce(code_state.nonce.map(Nonce::new))
        .set_auth_time(chrono::DateTime::from_timestamp(code_state.auth_time, 0));

    let id_token = MyIdToken::new(
        token_claims,
        &CoreRsaPrivateSigningKey::from_pem(&secret_document, Some(key_id(&rsa_private_key)))
            .expect("Invalid RSA private key"),
        CoreJwsSigningAlgorithm::RsaSsaPssSha256,
        Some(&access_token),
        Some(&openidconnect::AuthorizationCode::new(code)),
    )
    .expect("signing the ID token failed");

    let mut token_response = MyTokenResponse::new(
        access_token,
        CoreTokenType::Bearer,
        MyIdTokenFields::new(Some(id_token), EmptyExtraTokenFields {}),
    );
    token_response.set_expires_in(ACCESS_TOKEN_LIFETIME.to_std().ok().as_ref());

    tracing::warn!(?token_response, "Sending the token response!");

    Ok(token_response)
}

/// What a code carries, so the token endpoint needs no server-side state.
///
/// Because nothing is stored, moidc can't notice a code being used twice: the conformance suite's
/// code reuse tests are expected to fail (see `conformance/expected-failures.json`).
#[derive(Debug, Serialize, Deserialize)]
struct CodeState {
    nonce: Option<String>,
    user_to_log_in: String,
    client_id: String,
    /// When the user logged in, in seconds since the epoch: the ID token's `auth_time`.
    #[serde(default)]
    auth_time: i64,
}

impl CodeState {
    fn from_url_query_parameter(s: &str) -> Option<Self> {
        decode_state(s)
    }

    fn to_url_query_parameter(&self) -> String {
        encode_state(self)
    }
}

#[route(GET "/.well-known/jwks")]
async fn jwks(cx: &Cx) -> topcoat::Result<Json<CoreJsonWebKeySet>> {
    let state: &State = app_context(cx);
    let rsa_private = state.rsa_private_key().await;

    let key = CoreJsonWebKey::new_rsa(
        rsa_private.n().to_bytes_be(),
        rsa_private.e().to_bytes_be(),
        Some(key_id(&rsa_private)),
    );

    let jwks = CoreJsonWebKeySet::new(vec![key]);

    Ok(Json(jwks))
}

#[route(GET "/.well-known/openid-configuration")]
async fn well_known_openid_configuration(cx: &Cx) -> topcoat::Result<Json<CoreProviderMetadata>> {
    let state: &State = app_context(cx);
    Ok(inner_well_known_openid_configuration(state).await.unwrap())
}

async fn inner_well_known_openid_configuration(
    state: &State,
) -> anyhow::Result<Json<CoreProviderMetadata>> {
    let base_url = &state.base_url().await;

    let provider_metadata = CoreProviderMetadata::new(
        // Parameters required by the OpenID Connect Discovery spec.
        IssuerUrl::from_url(base_url.clone()),
        AuthUrl::from_url(base_url.join("authorize")?),
        JsonWebKeySetUrl::from_url(base_url.join(".well-known/jwks")?),
        vec![
            // Recommended: support the code flow.
            ResponseTypes::new(vec![CoreResponseType::Code]),
        ],
        // `sub` is the same for every client (see `stable_subject`), so it's a public identifier.
        vec![CoreSubjectIdentifierType::Public],
        // Support the RS256 signature algorithm.
        vec![CoreJwsSigningAlgorithm::RsaSsaPssSha256],
        EmptyAdditionalProviderMetadata {},
    )
    // Specify the token endpoint (required for the code flow).
    .set_token_endpoint(Some(TokenUrl::from_url(base_url.join("token")?)))
    .set_userinfo_endpoint(Some(UserInfoUrl::from_url(base_url.join("userinfo")?)))
    .set_scopes_supported(Some(
        ["openid", "email", "profile"]
            .map(|s| Scope::new(s.to_string()))
            .to_vec(),
    ))
    .set_request_parameter_supported(Some(false))
    .set_request_uri_parameter_supported(Some(false))
    .set_token_endpoint_auth_methods_supported(Some(vec![
        CoreClientAuthMethod::ClientSecretBasic,
        CoreClientAuthMethod::ClientSecretPost,
    ]))
    .set_claims_supported(Some(
        [
            "sub",
            "email",
            "email_verified",
            "preferred_username",
            "groups",
        ]
        .map(|c| CoreClaimName::new(c.to_string()))
        .to_vec(),
    ));

    Ok(Json(provider_metadata))
}

#[cfg(test)]
mod tests {
    use super::stable_subject;

    #[test]
    fn subject_is_stable_and_normalized() {
        let a = stable_subject("alice@example.com");
        assert_eq!(a, stable_subject("alice@example.com"));
        assert_eq!(a, stable_subject("  Alice@Example.COM "));
        assert_ne!(a, stable_subject("bob@example.com"));
    }
}
