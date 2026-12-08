use std::{collections::HashMap, sync::Arc};

use anyhow::anyhow;
use moidc::{generate_router, settings::Settings};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreIdTokenClaims, CoreProviderMetadata,
};
use openidconnect::reqwest::async_http_client;
use openidconnect::url;
use openidconnect::{
    AccessTokenHash, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, RedirectUrl, Scope, TokenResponse,
};
use rand::distributions::DistString;
use topcoat::{
    context::{Cx, app_context},
    router::{query_params, route},
};

#[query_params]
#[derive(Debug, Clone)]
struct CodeQuery {
    code: String,
}

#[route(GET "/")]
async fn handle_redirect(cx: &Cx) -> topcoat::Result<()> {
    let tx: &Arc<tokio::sync::mpsc::UnboundedSender<CodeQuery>> = app_context(cx);
    let code_query = query_params::<CodeQuery>(cx).unwrap().clone();
    tracing::warn!("RECEIVED!");
    tx.send(code_query).unwrap();
    Ok(())
}

/// Start a moidc instance on a random port and return its base URL.
async fn start_moidc() -> url::Url {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .try_init();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url =
        url::Url::parse(&format!("http://localhost:{}", addr.port())).expect("should be valid url");
    let app = generate_router(Settings {
        base_url: base_url.clone(),
        port: addr.port(),
        per_user_settings: HashMap::new(),
        allow_setting_edits: true,
    })
    .await;

    tokio::spawn(async move {
        topcoat::serve_until(listener, app, std::future::pending())
            .await
            .unwrap();
    });

    base_url
}

/// Run a full authorization code flow against moidc with the given `login_hint` and return the
/// verified ID token claims.
async fn login(base_url: &url::Url, login_hint: &str) -> anyhow::Result<CoreIdTokenClaims> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<CodeQuery>();
    let our_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let our_addr = our_listener.local_addr().unwrap();

    let router = topcoat::router::Router::builder()
        .route(handle_redirect)
        .app_context(Arc::new(tx))
        .build();
    tokio::spawn(async move {
        topcoat::serve_until(our_listener, router, std::future::pending())
            .await
            .unwrap();
    });

    // Use OpenID Connect Discovery to fetch the provider metadata.
    let provider_metadata = CoreProviderMetadata::discover_async(
        IssuerUrl::from_url(base_url.clone()),
        async_http_client,
    )
    .await?;

    let client_id = rand::distributions::Alphanumeric.sample_string(&mut rand::thread_rng(), 32);
    let client = CoreClient::from_provider_metadata(
        provider_metadata,
        ClientId::new(client_id),
        Some(ClientSecret::new("client_secret".to_string())),
    )
    .set_redirect_uri(RedirectUrl::new(format!(
        "http://localhost:{}",
        our_addr.port()
    ))?);

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

    let (auth_url, _csrf_token, nonce) = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("read".to_string()))
        .add_scope(Scope::new("write".to_string()))
        .set_pkce_challenge(pkce_challenge)
        .url();

    let encoded_hint: String =
        url::form_urlencoded::byte_serialize(login_hint.as_bytes()).collect();
    let full_url = format!("{}&login_hint={}", auth_url, encoded_hint);
    println!("Auth URL: {}", full_url);

    reqwest::get(full_url).await.unwrap();

    let re = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
        .await
        .unwrap()
        .unwrap();

    let token_response = client
        .exchange_code(AuthorizationCode::new(re.code))
        .set_pkce_verifier(pkce_verifier)
        .request_async(async_http_client)
        .await?;

    tracing::warn!(token_response = ?token_response, "Got the token response");

    let id_token = token_response
        .id_token()
        .ok_or_else(|| anyhow!("Server did not return an ID token"))?;

    tracing::warn!(id_token = ?id_token, "ID token response");

    let claims = id_token
        .claims(&client.id_token_verifier(), &nonce)?
        .clone();
    tracing::warn!(claims = ?claims, "Claims");

    // Verify the access token hash to ensure that the access token hasn't been substituted for
    // another user's.
    if let Some(expected_access_token_hash) = claims.access_token_hash() {
        let actual_access_token_hash =
            AccessTokenHash::from_token(token_response.access_token(), &id_token.signing_alg()?)?;
        if actual_access_token_hash != *expected_access_token_hash {
            return Err(anyhow!("Invalid access token"));
        }
    }

    Ok(claims)
}

#[tokio::test]
async fn test_client() -> anyhow::Result<()> {
    let base_url = start_moidc().await;
    let user_to_log_in = "bob_the_builder@mailing.com";

    let claims = login(&base_url, user_to_log_in).await?;

    println!(
        "User {} with e-mail address {} has authenticated successfully",
        claims.subject().as_str(),
        claims
            .email()
            .map(|email| email.as_str())
            .unwrap_or("<not provided>"),
    );

    assert_eq!(claims.email().unwrap().as_str(), user_to_log_in);
    Ok(())
}

#[tokio::test]
async fn test_stable_sub() -> anyhow::Result<()> {
    let base_url = start_moidc().await;

    let bob_1 = login(&base_url, "bob_the_builder@mailing.com").await?;
    let bob_2 = login(&base_url, "bob_the_builder@mailing.com").await?;
    assert_eq!(
        bob_1.subject(),
        bob_2.subject(),
        "same user should get the same sub"
    );

    let alice = login(&base_url, "alice@mailing.com").await?;
    assert_ne!(
        bob_1.subject(),
        alice.subject(),
        "different users should get different subs"
    );

    // Plus-addressing only adds groups, so it's still the same user.
    let bob_admin = login(&base_url, "bob_the_builder+g.admins@mailing.com").await?;
    assert_eq!(bob_1.subject(), bob_admin.subject());
    assert_eq!(
        bob_admin.email().unwrap().as_str(),
        "bob_the_builder@mailing.com"
    );

    Ok(())
}
