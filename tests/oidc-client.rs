use std::{collections::HashMap, sync::Arc};

use anyhow::anyhow;
use moidc::{generate_router, settings::Settings};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreIdTokenClaims, CoreProviderMetadata, CoreUserInfoClaims,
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

struct Login {
    claims: CoreIdTokenClaims,
    userinfo: CoreUserInfoClaims,
    access_token: String,
}

/// Run a full authorization code flow against moidc with the given `login_hint`, then call the
/// userinfo endpoint with the access token. The client checks that userinfo's `sub` matches the
/// ID token's.
async fn login(base_url: &url::Url, login_hint: &str) -> anyhow::Result<Login> {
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

    let userinfo: CoreUserInfoClaims = client
        .user_info(
            token_response.access_token().clone(),
            Some(claims.subject().clone()),
        )?
        .request_async(async_http_client)
        .await?;

    Ok(Login {
        claims,
        userinfo,
        access_token: token_response.access_token().secret().clone(),
    })
}

#[tokio::test]
async fn test_client() -> anyhow::Result<()> {
    let base_url = start_moidc().await;
    let user_to_log_in = "bob_the_builder@mailing.com";

    let Login {
        claims, userinfo, ..
    } = login(&base_url, user_to_log_in).await?;

    println!(
        "User {} with e-mail address {} has authenticated successfully",
        claims.subject().as_str(),
        claims
            .email()
            .map(|email| email.as_str())
            .unwrap_or("<not provided>"),
    );

    assert_eq!(claims.email().unwrap().as_str(), user_to_log_in);
    assert_eq!(userinfo.subject(), claims.subject());
    assert_eq!(userinfo.email().unwrap().as_str(), user_to_log_in);
    Ok(())
}

#[tokio::test]
async fn test_stable_sub() -> anyhow::Result<()> {
    let base_url = start_moidc().await;

    let bob_1 = login(&base_url, "bob_the_builder@mailing.com")
        .await?
        .claims;
    let bob_2 = login(&base_url, "bob_the_builder@mailing.com")
        .await?
        .claims;
    assert_eq!(
        bob_1.subject(),
        bob_2.subject(),
        "same user should get the same sub"
    );

    let alice = login(&base_url, "alice@mailing.com").await?.claims;
    assert_ne!(
        bob_1.subject(),
        alice.subject(),
        "different users should get different subs"
    );

    // Plus-addressing only adds groups, so it's still the same user.
    let bob_admin = login(&base_url, "bob_the_builder+g.admins@mailing.com")
        .await?
        .claims;
    assert_eq!(bob_1.subject(), bob_admin.subject());
    assert_eq!(
        bob_admin.email().unwrap().as_str(),
        "bob_the_builder@mailing.com"
    );

    Ok(())
}

#[tokio::test]
async fn test_userinfo() -> anyhow::Result<()> {
    let base_url = start_moidc().await;
    let userinfo_url = base_url.join("userinfo")?;
    let http = reqwest::Client::new();

    let bob = login(&base_url, "bob_the_builder+g.admins@mailing.com").await?;

    // Bearer header on GET, and the token in a POST form body: both return the same claims,
    // including moidc's `groups`.
    let via_header: serde_json::Value = serde_json::from_str(
        &http
            .get(userinfo_url.clone())
            .bearer_auth(&bob.access_token)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?,
    )?;
    let via_body: serde_json::Value = serde_json::from_str(
        &http
            .post(userinfo_url.clone())
            .form(&[("access_token", &bob.access_token)])
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?,
    )?;
    assert_eq!(via_header, via_body);
    assert_eq!(via_header["sub"], bob.claims.subject().as_str());
    assert_eq!(via_header["email"], "bob_the_builder@mailing.com");
    assert_eq!(via_header["groups"], serde_json::json!(["admins"]));

    // No token, or one moidc didn't hand out: 401 with a Bearer challenge.
    let no_token = http.get(userinfo_url.clone()).send().await?;
    assert_eq!(no_token.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(no_token.headers()["www-authenticate"], "Bearer");

    let bogus = http
        .get(userinfo_url)
        .bearer_auth("not-a-moidc-token")
        .send()
        .await?;
    assert_eq!(bogus.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(
        bogus.headers()["www-authenticate"],
        r#"Bearer error="invalid_token""#
    );

    Ok(())
}

#[tokio::test]
async fn test_protocol_errors() -> anyhow::Result<()> {
    let base_url = start_moidc().await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let authorize = |query: &[(&str, &str)]| {
        let mut url = base_url.join("authorize").unwrap();
        url.query_pairs_mut().extend_pairs(query);
        http.get(url).send()
    };
    let location = |response: &reqwest::Response| {
        url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap()
    };
    let param = |url: &url::Url, name: &str| {
        url.query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    let base = [
        ("client_id", "client"),
        ("redirect_uri", "http://client.example/cb"),
        ("state", "xyz"),
    ];

    // A missing response_type goes back to the client as an OAuth error, with the state.
    let response = authorize(&base).await?;
    let url = location(&response);
    assert_eq!(url.host_str(), Some("client.example"));
    assert_eq!(param(&url, "error").as_deref(), Some("invalid_request"));
    assert_eq!(param(&url, "state").as_deref(), Some("xyz"));

    // Request objects aren't supported, and say so.
    let mut query = base.to_vec();
    query.extend([
        ("response_type", "code"),
        ("request", "eyJhbGciOiJub25lIn0.e30."),
    ]);
    let url = location(&authorize(&query).await?);
    assert_eq!(
        param(&url, "error").as_deref(),
        Some("request_not_supported")
    );

    // prompt=none with nobody logged in can't show the form.
    let mut query = base.to_vec();
    query.extend([("response_type", "code"), ("prompt", "none")]);
    let url = location(&authorize(&query).await?);
    assert_eq!(param(&url, "error").as_deref(), Some("login_required"));

    // Logging in (no nonce: it's optional in the code flow) sets a session cookie, after which
    // prompt=none succeeds.
    let mut query = base.to_vec();
    query.extend([
        ("response_type", "code"),
        ("login_hint", "alice@example.com"),
    ]);
    let response = authorize(&query).await?;
    let code = param(&location(&response), "code").expect("a code");
    let cookie = response.headers()["set-cookie"]
        .to_str()?
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut url = base_url.join("authorize")?;
    url.query_pairs_mut()
        .extend_pairs(&base)
        .append_pair("response_type", "code")
        .append_pair("prompt", "none");
    // Wait past a second boundary first: auth_time has one-second resolution, and the
    // prompt=none code must keep the original login's auth_time rather than take a new one.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let response = http.get(url).header("cookie", cookie).send().await?;
    let silent_code = param(&location(&response), "code").expect("a code from the session");

    // The token endpoint answers bad requests with OAuth errors instead of a 500.
    let token_url = base_url.join("token")?;
    let token = |form: Vec<(&'static str, String)>| http.post(token_url.clone()).form(&form).send();
    let bad_code = token(vec![
        ("grant_type", "authorization_code".into()),
        ("code", "not-a-moidc-code".into()),
    ])
    .await?;
    assert_eq!(bad_code.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: serde_json::Value = serde_json::from_str(&bad_code.text().await?)?;
    assert_eq!(body["error"], "invalid_grant");

    let bad_grant = token(vec![("grant_type", "password".into())]).await?;
    let body: serde_json::Value = serde_json::from_str(&bad_grant.text().await?)?;
    assert_eq!(body["error"], "unsupported_grant_type");

    // A good code gets an expires_in, and an ID token with auth_time and no nonce.
    let exchange = |code: String| async {
        let response = token(vec![
            ("grant_type", "authorization_code".into()),
            ("code", code),
        ])
        .await?
        .error_for_status()?;
        let body: serde_json::Value = serde_json::from_str(&response.text().await?)?;
        let id_token = body["id_token"].as_str().unwrap().to_string();
        let payload = id_token.split('.').nth(1).unwrap();
        use base64::prelude::*;
        let claims: serde_json::Value =
            serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(payload)?)?;
        anyhow::Ok((body, claims))
    };
    let (body, claims) = exchange(code).await?;
    assert_eq!(body["expires_in"], 3600);
    assert!(claims["auth_time"].is_i64());
    assert!(claims.get("nonce").is_none());

    // prompt=none reused the session, so the user didn't log in again: same auth_time.
    let (_, silent_claims) = exchange(silent_code).await?;
    assert_eq!(silent_claims["auth_time"], claims["auth_time"]);

    Ok(())
}
