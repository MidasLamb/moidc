use rsa::RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use std::future::Future;
use std::{collections::HashMap, sync::Arc};
use topcoat::router::RouterBuilderDiscoverExt;
use topcoat::router::tower::TowerLayer;

use chrono::{Duration, Utc};
use openidconnect::{
    AccessToken, Audience, AuthUrl, EmptyAdditionalProviderMetadata, EmptyExtraTokenFields,
    EndUserEmail, IdToken, IdTokenClaims, IdTokenFields, IssuerUrl, JsonWebKeySetUrl, Nonce,
    ResponseTypes, StandardClaims, StandardTokenResponse, SubjectIdentifier, TokenUrl,
    core::{
        CoreGenderClaim, CoreJsonWebKey, CoreJsonWebKeySet, CoreJsonWebKeyType,
        CoreJweContentEncryptionAlgorithm, CoreJwsSigningAlgorithm, CoreProviderMetadata,
        CoreResponseType, CoreRsaPrivateSigningKey, CoreSubjectIdentifierType, CoreTokenType,
    },
};
use serde::{Deserialize, Serialize, ser::SerializeMap};
use tokio::sync::Mutex;
use topcoat::{
    context::{Cx, app_context},
    router::{
        Router, StatusCode,
        content::{Form, Json},
        error::{SeeOther, see_other},
        page, query_params, route,
    },
    view::{View, view},
};

use crate::settings::PerUserSettings;

pub mod settings;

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

#[page("/form")]
async fn form(cx: &Cx) -> topcoat::Result<impl View> {
    let state: &State = app_context(cx);
    let auth = query_params::<AuthorizeQuery>(cx).unwrap().clone();

    let action = state.base_url().await.join("authorize").unwrap();
    let mut hidden_keys = String::new();
    for (k, v) in auth.into_hashmap() {
        hidden_keys.push_str(&format!(
            r#"
             <div class="form-example">
                <input type="text" name="{k}" id="{k}" value="{v}" />
              </div>
        "#
        ))
    }

    Ok(view! {
        <form action=(action.to_string()) method="get">
             <div class="form-example">
                <label for="login_hint">"Enter the login_hint (email):"</label>
                <input type="email" name="login_hint" id="login_hint" required="true" />
              </div>
              <div style="display:none">
                  (hidden_keys)
              </div>
              <div class="form-example">
                <input type="submit" value="Subscribe!" />
              </div>
        </form>

    })
}

#[route(POST "/token")]
async fn token_handler(cx: &Cx, f: Form<TokenRequest>) -> topcoat::Result<Json<MyTokenResponse>> {
    let state: &State = app_context(cx);

    Ok(token_handler_int(state, f).await.unwrap())
}

#[derive(Debug, Deserialize)]
struct TokenRequest {
    code: String,
    code_verifier: Option<String>,
    grant_type: Option<String>,
    redirect_uri: Option<String>,
}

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

#[tracing::instrument(skip(state))]
async fn token_handler_int(
    state: &State,
    Form(token_request): Form<TokenRequest>,
) -> anyhow::Result<Json<MyTokenResponse>> {
    let secret_document = state
        .rsa_private_key()
        .await
        .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
        .unwrap();

    let base_url = state.base_url().await;

    let code_state = CodeState::from_url_query_parameter(&token_request.code);

    let access_token = AccessToken::new("some_secret".to_string());

    let email = code_state.user_to_log_in;
    let (first, domain) = email.split_once('@').unwrap();
    let (normal_email, additional_things) = first.split_once('+').unwrap_or((first, ""));
    let reconstructed_email = format!("{}@{}", normal_email, domain);
    let mut groups = state
        .per_user_settings()
        .await
        .get(&reconstructed_email)
        .map(|pus| pus.groups.clone())
        .unwrap_or(vec![]);
    for additional in additional_things.split('+') {
        if let Some(group_name) = additional.strip_prefix("g.") {
            groups.push(group_name.to_string());
        }
    }

    let token_claims = MyIdTokenClaims::new(
        IssuerUrl::from_url(base_url.clone()),
        vec![Audience::new(code_state.client_id)],
        Utc::now() + Duration::seconds(300),
        Utc::now(),
        StandardClaims::new(SubjectIdentifier::new(
            // TODO: Make this some hash of the username? That way it's constant for the user
            uuid::Uuid::new_v4().as_hyphenated().to_string(),
        ))
        .set_email(Some(EndUserEmail::new(reconstructed_email)))
        .set_email_verified(Some(true)),
        MyAdditionalClaims { groups },
    );

    let token_claims = token_claims.set_nonce(Some(Nonce::new(code_state.nonce)));

    let id_token = MyIdToken::new(
        token_claims,
        &CoreRsaPrivateSigningKey::from_pem(&secret_document, None)
            .expect("Invalid RSA private key"),
        CoreJwsSigningAlgorithm::RsaSsaPssSha256,
        Some(&access_token),
        Some(&openidconnect::AuthorizationCode::new(token_request.code)),
    )?;

    let token_response = MyTokenResponse::new(
        access_token,
        CoreTokenType::Bearer,
        MyIdTokenFields::new(Some(id_token), EmptyExtraTokenFields {}),
    );

    tracing::warn!(?token_response, "Sending the token response!");

    Ok(Json(token_response))
}

#[query_params(error = bad_request)]
#[derive(Debug, Clone)]
struct AuthorizeQuery {
    response_type: String,
    client_id: String,
    state: String,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    redirect_uri: String,
    scope: String,
    nonce: String,
    login_hint: Option<String>,
}

impl AuthorizeQuery {
    fn into_hashmap(self) -> HashMap<&'static str, String> {
        let mut h = HashMap::new();
        h.insert("response_type", self.response_type);
        h.insert("client_id", self.client_id);
        h.insert("state", self.state);
        if let Some(code_challenge) = self.code_challenge {
            h.insert("code_challenge", code_challenge);
        }
        if let Some(code_challenge_method) = self.code_challenge_method {
            h.insert("code_challenge_method", code_challenge_method);
        }
        h.insert("redirect_uri", self.redirect_uri);
        h.insert("scope", self.scope);
        h.insert("nonce", self.nonce);
        if let Some(login_hint) = self.login_hint {
            h.insert("login_hint", login_hint);
        }
        h
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CodeState {
    nonce: String,
    user_to_log_in: String,
    client_id: String,
}

impl CodeState {
    fn from_url_query_parameter(s: &str) -> Self {
        use base64::prelude::*;
        let b = BASE64_URL_SAFE.decode(s).unwrap();
        let s = String::from_utf8(b).unwrap();
        serde_json::from_str(&s).unwrap()
    }

    fn to_url_query_parameter(&self) -> String {
        let json = serde_json::to_string(&self).unwrap();
        use base64::prelude::*;
        let b = BASE64_URL_SAFE.encode(json.as_bytes());
        b
    }
}

#[tracing::instrument(skip_all)]
#[route(GET "/authorize")]
async fn authorize(cx: &Cx) -> topcoat::Result<SeeOther> {
    let state: &State = app_context(cx);
    let auth = query_params::<AuthorizeQuery>(cx).unwrap().clone();
    // Do something and redirect back, with a code!
    // In order to be stateless, we must pass some state along here, so we can
    // give a proper response once they call to exchange the token for proper idtoken etc.
    // * Nonce
    // * The login_hint user we're logging in
    // * Code challenge method?

    // We must also pass along some state back immediately here:
    // * State
    let Some(login_hint) = auth.login_hint else {
        let hm = auth.into_hashmap();
        let mut url = state.base_url().await.join("form").unwrap();

        for (k, v) in hm {
            url.query_pairs_mut().append_pair(k, &v);
        }
        return Ok(see_other(url));
    };
    let code = CodeState {
        nonce: auth.nonce,
        user_to_log_in: login_hint,
        client_id: auth.client_id,
    }
    .to_url_query_parameter();
    Ok(see_other(format!(
        "{}?state={}&code={}&session_state=1234",
        auth.redirect_uri, auth.state, code
    )))
}

#[route(GET "/.well-known/jwks")]
async fn jwks(cx: &Cx) -> topcoat::Result<Json<CoreJsonWebKeySet>> {
    let state: &State = app_context(cx);
    let rsa_private = state.rsa_private_key().await;

    let key = CoreJsonWebKey::new_rsa(
        rsa_private.n().to_bytes_be(),
        rsa_private.e().to_bytes_be(),
        None,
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
        vec![CoreSubjectIdentifierType::Pairwise],
        // Support the RS256 signature algorithm.
        vec![CoreJwsSigningAlgorithm::RsaSsaPssSha256],
        EmptyAdditionalProviderMetadata {},
    )
    // Specify the token endpoint (required for the code flow).
    .set_token_endpoint(Some(TokenUrl::from_url(base_url.join("token")?)));

    Ok(Json(provider_metadata))
}
