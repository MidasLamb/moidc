//! The login page shown when `/authorize` is called without a `login_hint`.

use topcoat::{
    context::{Cx, app_context},
    router::{page, query_params},
    view::{View, view},
};

use crate::{State, authorize::AuthorizeQuery};

const FORM_CSS: &str = include_str!("form.css");

#[page("/form")]
async fn form(cx: &Cx) -> topcoat::Result<impl View> {
    let state: &State = app_context(cx);
    let auth = query_params::<AuthorizeQuery>(cx).unwrap().clone();

    let action = state.base_url().await.join("authorize").unwrap();
    let client_id = auth.client_id.clone().unwrap_or_default();
    let hidden_fields = auth.into_hashmap();

    Ok(view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1" />
                <title>"Sign in · moidc"</title>
                <style>(FORM_CSS)</style>
            </head>
            <body>
                <main class="card">
                    <h1>"Sign in"</h1>
                    <p class="subtitle">
                        "to " <code>(client_id)</code> " with moidc"
                    </p>
                    <form action=(action.to_string()) method="get">
                        for (name, value) in hidden_fields {
                            <input type="hidden" name=(name) value=(value) />
                        }
                        <label for="login_hint">"Email"</label>
                        <input
                            type="email"
                            name="login_hint"
                            id="login_hint"
                            placeholder="alice@example.com"
                            autocomplete="email"
                            autofocus=""
                            required=""
                        />
                        <p class="hint">
                            "Add " <code>"+g.<group>"</code> " before the @ to get extra groups, e.g. "
                            <code>"alice+g.admins@example.com"</code> "."
                        </p>
                        <button type="submit">"Sign in"</button>
                    </form>
                    <p class="warning">"Mock provider for development: no password is checked."</p>
                </main>
            </body>
        </html>
    })
}
