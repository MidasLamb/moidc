# MOIDC
Mocked OpenID Connect (OIDC) server for testing purposes.

# Primary use case
When you're developing an application that uses OIDC for authentication, you might not want to rely on a real OIDC provider for testing.
MOIDC allows you to mock the OIDC flow, enabling you to test your application without needing a real OIDC server.
You won't have to provision any users, every user is logged in without requiring a password.

# WARNING
THIS IS NOT A REAL OIDC SERVER. IT IS INTENDED FOR TESTING PURPOSES ONLY.
SINCE THERE IS NO ACTUAL AUTHENTICATION HAPPENING.

# Features
* passwordless logins
* will redirect immediately if `login_hint` is provided
* reuses the current session with `prompt=none`, for silent logins

# Reusing a session with `prompt=none`
Every login, through the form or with a `login_hint`, also sets a `moidc_session` cookie in the
browser. An authorization request with `prompt=none` uses that cookie to log the same user in again
without showing the form: moidc redirects straight back to your `redirect_uri` with a code. This is
how silent logins work, for example renewing tokens in a hidden iframe or checking whether the user
is still logged in.

```
http://localhost:3000/authorize?response_type=code&client_id=my-app&redirect_uri=http://localhost:8080/callback&scope=openid&state=xyz&prompt=none
```

- The ID token keeps the `auth_time` of the original login, since the user didn't log in again.
- If the browser has no session, moidc redirects back with `error=login_required` (and your
  `state`) instead of showing the form, as the spec requires.
- A `login_hint` takes precedence: `prompt=none&login_hint=bob@example.com` logs in as bob.
- Without `prompt=none`, a request with no `login_hint` still shows the form, so switching users
  works as before.
- The session lives only in the cookie: moidc itself stays stateless. There's no logout endpoint,
  so clear the cookie to end the session.

# Running
## Configuration
MOIDC can be configured using environment variables. The following variables are available:
- `MOIDC_BASE_URL`: The base URL where the OIDC server is reachable. I.e. if your proxying this, set this to the url of the proxy.
- `MOIDC_PORT`: The port on which the OIDC server should listen. Defaults to `3000`.

### As part of a docker compose setup
```yaml
services:
  moidc:
    image: ghcr.io/midaslamb/moidc:latest
    ports:
      - 3000:3000
    environment:
      - MOIDC_BASE_URL=http://localhost:3000/ # The url where the OIDC server is reachable
      - MOIDC_PORT=3000 # The port on which the OIDC server should listen
```

### With Nix
The flake's default package is the `moidc` binary. Builds of `main` for `x86_64-linux` and
`aarch64-linux` are pushed to the [`moidc` Cachix cache](https://moidc.cachix.org), so you don't have
to compile it yourself. Enable the cache once per machine:

```sh
cachix use moidc
```

or in GitHub Actions, after installing Nix:

```yaml
- uses: cachix/cachix-action@v16
  with:
    name: moidc
```

Then add moidc to your flake's inputs and use `moidc.packages.${system}.default`:

```nix
inputs.moidc.url = "github:MidasLamb/moidc";
```

Don't override moidc's own inputs, for example with `inputs.moidc.inputs.nixpkgs.follows = "nixpkgs"`.
That produces a different build, which isn't in the cache.

# Conformance testing
`conformance/run.sh` runs the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite)'s
Basic OP certification plan against moidc, all in Docker:

```sh
./conformance/run.sh          # run the plan, then stop the containers
KEEP=1 ./conformance/run.sh   # keep them running to browse the results at https://localhost.emobix.co.uk:8443
```

It uses static clients and fills in moidc's login form automatically. The suite version is
pinned in `conformance/docker-compose.yml` and `run.sh` (`SUITE_TAG`).

The run passes when every result is either a pass or listed, with the reason, in
`conformance/expected-failures.json` or `conformance/expected-skips.json`. Those cover what moidc
leaves out on purpose: it keeps no state (so it can't detect a reused code), does no client or
redirect_uri checks, and only knows a user's email.
