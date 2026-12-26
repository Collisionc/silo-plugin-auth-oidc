# OpenID Connect Sign-in Plugin for Silo

First-party [Silo](https://github.com/Silo-Server/silo-server) plugin that lets
people sign in with an OpenID Connect provider, such as Authelia, authentik,
Pocket ID, Keycloak, Kanidm, Zitadel, Tinyauth, or Google.

The plugin talks to the provider and returns facts about the person: a stable
account key, username, email, whether the provider verified the email, display
name, groups, picture URL, and the Silo role its group rules assign. Silo
decides what to do with them: it links or creates the account, applies the
role, and manages sessions. The plugin holds no Silo account logic.

## What it does

- Discovers the provider from its issuer and requires the discovery document's
  `issuer` to match the setting exactly. A trailing slash is significant
  (authentik's issuer has one).
- Sends PKCE S256 and a nonce on every sign-in, whatever the provider
  advertises.
- Uses pushed authorization requests (PAR, RFC 9126) when the provider's
  discovery document has a `pushed_authorization_request_endpoint`, unless
  **Pushed authorization requests** is set to Never. The plugin posts the
  sign-in request to that endpoint, authenticated as Silo the same way as at
  the token endpoint, and sends the browser to the provider with only
  `client_id` and the returned `request_uri`, so the browser can neither read
  nor change the request. A failed push fails the sign-in start: the plugin
  never retries it in the browser URL, and the push never follows a redirect.
  The provider's `request_uri` lives briefly (60 seconds in Keycloak), so
  reloading the provider's login page after it expires shows the provider's
  error page, and the person starts again from Silo. Some providers also
  consume the `request_uri` on the first request (Pocket ID v2.19.3 does), so
  there reloading the provider's login page fails even before it expires.
  Discovery is cached for an hour, so a provider that starts or stops
  offering PAR is picked up within the hour, or at once when the settings are
  saved.
- Validates the ID token: signature, `iss`, `aud` and `azp`, `exp`, `iat`,
  `nbf`, and `nonce`. It accepts RS256/384/512, PS256/384/512,
  ES256/384/512, EdDSA, and the post-quantum ML-DSA-44/65/87 (FIPS 204, with
  the JOSE identifiers of RFC 9964). HS256 (signed with the client secret) is
  refused unless the operator turns on **Allow HS256 ID tokens** under
  **Advanced**. The token's `alg` is checked against that list before any key
  is used, and a JWKS key that names an `alg` verifies only that algorithm.
  ML-DSA tokens are several kilobytes (ML-DSA-87 signatures alone are about
  6 KB encoded); with **Sign out at the provider**, the ID token travels in
  the sign-out URL, so a proxy in front of the provider must accept long URLs.
- Caches discovery and signing keys in memory and refetches the keys when a
  token names an unknown key ID, at most once every 10 seconds. JWKS entries
  the plugin cannot parse, such as an Ed448 key or an RSA key above 8192 bits,
  are skipped rather than failing the whole set. The connection test lists
  skipped signing keys once the provider advertises an algorithm the plugin
  accepts (it leaves out encryption keys). A token is refused with the skipped
  key named when its `kid` points to that key, or when it has no `kid` and no
  key the plugin parsed can verify it.
- Always calls userinfo when the provider has an endpoint and merges it over
  the ID token claims, because Authelia 4.39 and Zitadel put profile, email,
  and group claims only there. Userinfo never overrides `iss`, `sub`, `tid`,
  `oid`, or the other token claims.
- Keys accounts by the exact issuer, `|`, and `sub`. For Microsoft Entra ID it
  uses tenant ID `|` object ID, because Entra's `sub` differs per application.
- Passes `email_verified` through unchanged: true, false, or unset. It is
  always unset when the email claim is mapped to a claim other than `email`,
  because `email_verified` describes only the standard claim.
- Applies two group rules at every sign-in and re-check: **allowed groups**
  (people in none are refused) and **admin groups** (members get the Silo
  admin role, everyone else the user role).
- Reports the person's complete group membership so Silo can map provider
  groups to access groups. Group ids are the claim values exactly as the
  provider sent them, such as a Keycloak path with its leading `/`; a group
  sent as an object needs its `id` (or SCIM `value`), and its label becomes
  the name. When the groups claim is missing, malformed, or replaced by an
  Entra overage reference, it reports the membership as unknown rather than
  empty. Changing the issuer, client ID, or groups claim tells Silo the
  group ids may mean something else, and Silo asks an administrator to check
  its rules. When
  Silo needs an account's groups and a re-check brings no groups claim, it
  answers that it cannot check instead of confirming the account.
- Answers Silo's account re-checks by redeeming the stored refresh token,
  then re-applies the group rules. It keeps a refresh token only when
  **Request offline access** is on and the provider granted `offline_access`
  (Google: see the next point).
  Without one, or once a refresh token is past its lifetime, it reports that
  it cannot check, and Silo gives the sessions an absolute age limit instead.
- Uses Google's own method for offline access when the issuer is exactly
  `https://accounts.google.com`. Google does not list the `offline_access`
  scope and documents `access_type=offline` for refresh tokens, so the
  plugin sends that instead of the scope and keeps the refresh token Google
  returns. Google documents a refresh token only at the first code exchange,
  so an ordinary repeat sign-in without one leaves the stored refresh token
  in place. The plugin requests `consent` on linking sign-ins and whenever
  **Prompt** is set to consent. Google ends refresh tokens after six months
  without use and documents no rotation, so there **Refresh token lifetime**
  counts from the last successful refresh. A refresh whose answer the plugin
  lost leaves revocations detectable, on the premise that Google does not
  rotate; if it did, a refusal after a lost answer would sign the person
  out. See [Google](#google).
- Accepts Google ID tokens whose `iss` is `accounts.google.com`, a form
  Google documents for its own tokens ("Always `https://accounts.google.com`
  or `accounts.google.com`"), and keys the account by
  `https://accounts.google.com` either way. Every other issuer must match
  exactly.
- Checks the stored ID token's issuer, audience and authorized party before
  redeeming a refresh token or sending a logout hint. Changing the issuer
  or client leaves the previous grant unused. Restoring the original
  settings lets Silo check the account again if the grant is still valid.
- Treats a refused refresh token as a revocation only while the token is
  known to be inside its lifetime, from the provider's `refresh_expires_in`
  (with Google's issuer, Google's `refresh_token_expires_in`), the
  `exp` of a JWT refresh token, or the **Refresh token lifetime**
  setting. Providers refuse expired and revoked tokens with the same
  `invalid_grant` error, so without a lifetime a refusal only reports that
  the account cannot be checked. A refusal at or after the **Refresh token
  absolute lifetime**, or after a refresh whose answer was lost (except with
  Google, as above), also counts as expiry. A refused or expired token is
  dropped from Silo, so it is never presented again.
- Loads the provider's discovery document and signing keys before it decides
  whether enough time is left to redeem a refresh token, so a slow provider
  cannot make it spend a rotated token it has no time to hand back.
- Builds the provider logout URL for web sign-out when the operator turns it
  on and the provider has an `end_session_endpoint`.
- Serves the login-button icon from its own public `/assets/` route.

There is no option to skip TLS verification. For a provider with a private
certificate authority, paste the CA certificate into **Custom CA certificate**.

## Setup

1. Install the plugin in Silo and open its settings.
2. At the provider, create a confidential client for Silo. Register the
   redirect URI shown on Silo's Sign-in settings page, which has the form
   `https://<silo>/api/v2/auth/oauth/<installation id>/callback`.
3. Under **Provider connection**, enter the issuer URL, client ID, and client
   secret. Run the connection test.
4. If the provider sends groups, set **Allowed groups** and **Admin groups**
   under **Access rules**.
5. To let Silo re-check accounts at the provider, turn on **Request offline
   access**. Silo keeps the refresh token only when the provider grants
   `offline_access`. Some providers (Keycloak, Kanidm) also issue refresh
   tokens without it, but those end with the browser session, and the
   provider's refusal would sign the person out of Silo. Turning offline
   access off stops new grants. Silo can still re-check an account with its
   stored token until the next sign-in. Without a usable refresh token the
   sessions have an absolute age limit. Google uses `access_type=offline`
   instead of the `offline_access` scope (see [Google](#google)).
6. Make the provider's refresh-token lifetime longer than Silo's re-check
   interval (12 hours by default) plus about an hour. Silo re-checks an
   account when its session refreshes, and an hourly task re-checks accounts
   that still have live sessions, API keys or Audiobookshelf sessions.
   Providers refuse expired and revoked refresh tokens with the same error.
   Unless the provider reports the lifetime, enter it as **Refresh token
   lifetime**; within it, a refusal signs the person out of Silo. Authelia
   never reports it. Keycloak reports it for offline tokens only when
   **Offline Session Max Limited** is on; otherwise enter the realm's
   **Offline Session Idle** (30 days by default). The setting is the
   per-token lifetime, counted from when the token was issued or last
   renewed; if several limits apply, enter the shortest. A value longer than
   the real one signs people out when their tokens merely expire. With a
   blank value or `0`, only a provider lifetime hint lets the plugin identify
   revocations. If the provider also caps refresh tokens at
   a fixed age from sign-in (Zitadel's **Refresh Token Expiration**), enter
   that cap as **Refresh token absolute lifetime**, or active people are
   signed out when it ends.
7. If you turn on **Sign out at the provider**, register Silo's sign-in page
   as a post-logout redirect URI at the provider. Keycloak and Zitadel refuse
   the sign-out otherwise.

### Settings

| Group | Key | Default | Notes |
|---|---|---|---|
| Button label | `display_name.value` | Single sign-on | The provider's name, such as `authentik`. Silo shows it on the login button and in sentences such as "Connect authentik", so leave out "Sign in with". |
| Button icon | `icon_url_path.value` | `sso.png` | `sso.png` or `sso.svg`, served from the plugin's `/assets/` route. Silo uses the default until the setting is saved. The Apple apps do not draw SVG icons. |
| Provider connection | `issuer_url` | | Exact issuer, https only. |
| | `client_id`, `client_secret` | | The secret is stored encrypted by Silo. |
| | `token_endpoint_auth_method` | `client_secret_basic` | Or `client_secret_post`. |
| | `pushed_authorization` | `when_supported` | `when_supported` uses PAR when the provider offers it. `always` fails sign-in when the provider does not; use it when the provider requires PAR for Silo's client. `never` sends the request in the browser URL. Blank means `when_supported`. |
| | `scopes` | `openid profile email` | `openid` is always sent. |
| | `request_groups_scope` | off | Adds `groups`. |
| | `request_offline_access` | off | Adds `offline_access`. Re-checks need it granted. With Google's issuer it sends `access_type=offline` instead. |
| | `refresh_token_lifetime` | blank (unknown) | The provider's per-token refresh-token lifetime: whole days (`30d`, at most `9999d`), or hours and minutes (`12h`, `90m`, `1h30m`). Needed unless the provider reports it. Blank or `0` means unknown. |
| | `refresh_token_max_lifetime` | blank (none) | The provider's absolute refresh-token cap counted from sign-in, in the same format. A refusal at or after it counts as expiry. Blank or `0` means none. |
| | `prompt` | provider default | `login`, `select_account`, or `consent`. A prompt Silo sends (`login` when linking, `select_account` to switch accounts) replaces it. Google linking and Login require a fresh signed `auth_time`. See [Google](#google) for prerequisites and consent. |
| | `provider_logout` | off | End the provider session on web sign-out. Register Silo's sign-in page as a post-logout redirect URI. |
| | `ca_pem` | | Extra trusted CA certificates. |
| | `allow_hs256` | off | Accept HS256 ID tokens. |
| Claim mapping | `username`, `email`, `display_name`, `groups`, `picture` | `preferred_username`, `email`, `name`, `groups`, `picture` | Claim paths; dots walk into nested objects. |
| | `subject` | `auto` | `auto`, `standard` (iss + sub), or `entra` (tid + oid). |
| Access rules | `allowed_groups`, `admin_groups` | empty | One group per line. Commas are part of the name. |

Changing the account key setting after people have signed in disconnects their
Silo accounts from the provider.

### Provider notes

| Provider | Issuer | Groups |
|---|---|---|
| Authelia | `https://auth.example` | Offers PAR; with `require_pushed_authorization_requests` on the client, set **Pushed authorization requests** to Always. Turn on the groups scope. Groups and email arrive only through userinfo. No logout endpoint. Refresh tokens need offline access and consent. The default refresh-token lifespan is 90 minutes, so most re-checks would find the token expired: add a custom lifespan under `identity_providers.oidc.lifespans.custom` with a longer `refresh_token`, set it as the client's `lifespan`, and enter the same value as **Refresh token lifetime**. Authelia does not report the lifetime. |
| authentik | `https://auth.example/application/o/<slug>/` (trailing slash) | Sent with the `profile` scope. `email_verified` is always false. Set a signing key on the provider (RSA, ECDSA, Ed25519, or ML-DSA; the plugin cannot verify Ed448), or allow HS256. |
| Pocket ID | `https://id.example` | Turn on the groups scope. Pocket ID offers PAR. v2.9.0 refuses the push when **Client authentication** is HTTP Basic (`client_secret_basic`), because its PAR endpoint ignores Basic credentials when the form carries `client_id`, which every push does. It answers with an error the connection test cannot tell apart from a refused test redirect URI, so the test passes as not confirmed. v2.19.3 accepts the push. To fix a refused sign-in, upgrade Pocket ID, or choose Form body (`client_secret_post`), or set **Pushed authorization requests** to Never. |
| Keycloak | `https://kc.example/realms/<realm>` | Offers PAR; when the client's **Pushed Authorization Request Required** is on, set **Pushed authorization requests** to Always. Add a group membership mapper. Full paths such as `/silo-users` match `silo-users`. Keep `offline_access` among the client's optional scopes. Offline tokens report their lifetime only when the realm's **Offline Session Max Limited** is on; otherwise enter the realm's **Offline Session Idle** (`30d` by default) as **Refresh token lifetime**. Without it, Silo cannot tell a revoked token from an expired one, so a person removed at Keycloak keeps their Silo sessions and API keys until Silo's absolute age limit. With offline access on, Keycloak 26 does not reuse its browser session for the next sign-in and asks for the password again. For provider sign-out, add Silo's sign-in page to **Valid post logout redirect URIs**. |
| Kanidm | `https://idm.example/oauth2/openid/<client>` | Turn on the groups scope and add it to the scope map. Groups arrive as `name@domain` and UUIDs; `silo-users` matches `silo-users@domain`. Leave offline access off: Kanidm refuses scopes missing from the scope map, and the refresh tokens it issues without `offline_access` are not kept, so sessions get Silo's absolute age limit. `preferred_username` is the SPN `name@domain`; Silo uses the part before the `@` (such as `bob`) as a new account's username. |
| Zitadel | `https://zitadel.example` | Does not offer PAR, so sign-in uses the browser URL. Add scope `urn:zitadel:iam:org:projects:roles` and set the groups claim to `urn:zitadel:iam:org:project:roles`; role keys are the groups. Zitadel reports no refresh-token lifetime: enter its **Refresh Token Idle Expiration** (30 days by default) as **Refresh token lifetime** and its **Refresh Token Expiration** (90 days by default) as **Refresh token absolute lifetime**. The latter counts from sign-in however often the token rotates; without it, people are signed out of Silo when it ends. For provider sign-out, add Silo's sign-in page to the application's **Post Logout URIs**. |
| Tinyauth | `https://tinyauth.example` | Turn on the groups scope; groups come from its LDAP backend. No logout endpoint. `sub` is derived from the username, so renaming a user in the directory disconnects their Silo account. |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant id>/v2.0` | Group object IDs. Single-tenant issuers only. |
| Google | `https://accounts.google.com` | No groups claim. See [Google](#google) below. |

### Google

**Who can sign in.** Google sends no groups claim, so a rule on group names
admits no one. Without group rules, everyone the Google Cloud project admits
can sign in. With user type External that is anyone with a Google Account;
Testing status limits it to the listed test users only if Silo asks for more
than `openid`, `email` and `profile`. Silo creates an account for each new
person unless **Create accounts on first sign-in**, which is on by default, is
off for this provider. In a project of a Google Cloud organization, user type
Internal admits only that organization's members. Personal admits only the
Google Account that created the application, and cannot be changed to another
type later.

**Setup.** Leave **Request the groups scope** off: Google refuses every
sign-in that asks for the `groups` scope. Google offers no PAR and no logout
endpoint. Give Silo a Google Cloud project of its own, not only a client ID of
its own: Google keeps consent per project, and revoking any app's access in a
project ends the refresh tokens of every client in it, which the plugin reads
as a revocation.

**Linking and Login.** Google [cannot force a new Google Account login](https://developers.google.com/identity/siwg/security-bundle#authentication_time).
To support linking or **Prompt** set to Login, publish and verify the Google
app and enable **Session age claims** in its security settings. Silo requests
account selection and the signed `auth_time` claim. The person must sign in
to Google after starting the flow in Silo. If a Google session is already
open, use a browser session signed out of Google. A missing or older
`auth_time` prevents linking or a requested fresh login. Ordinary sign-in
and Switch account work without this setting.

**Offline access.** Turn on **Request offline access** to send
`access_type=offline`. Leave **Prompt** blank for ordinary sign-ins. Google
asks for consent when the requested permissions need it. If a repeat sign-in
returns no refresh token, Silo keeps the one it has. Linking always asks for
consent with offline access on because a previous link may have been removed
while Google still remembers the grant.

Google can remember consent even when Silo has no working refresh token.
This can happen after enabling offline access, reinstalling the plugin,
changing clients, linking an account administratively, an incomplete first
sign-in, or losing a token. The plugin cannot inspect the stored token
when starting sign-in. If the old token has stopped working, its next
refusal inside the configured lifetime can end even a newly opened session.

For those accounts, set **Prompt** to Consent until everyone affected has
signed in again, then clear it. This also asks for consent when switching
accounts. Explicit consent replaces the previous grant. If Google still
returns no refresh token, Silo drops the old token and applies its session
age limit.

Silo counts a refusal as unsupported, not as a revocation, when it lost the
answer to the re-check before it, for example because the plugin stopped
during that check.

**Lifetimes.** Enter `180d` as **Refresh token lifetime**: Google ends refresh
tokens after six months without use, and with Google the plugin counts the
lifetime from the last successful refresh, so a refusal within it counts as a
revocation for as long as the account is re-checked. On a revocation Silo ends
the person's sessions and deletes their API keys. With the lifetime blank, a
refusal counts as a revocation only if Google reported a lifetime for the
token. Otherwise each session ends at Silo's age limit, counted from the
sign-in that opened it, so a session already older than that ends at its next
refresh. An account without password sign-in also loses its API keys and
Audiobookshelf sessions once that long has passed since its last Google
sign-in or successful re-check.

Leave **Refresh token absolute lifetime** blank unless the project is External,
in Testing, and requests more than `openid`, `email` and `profile` or their
Google userinfo equivalents. In that case set it to `7d` because
[Google expires those grants seven days after consent](https://support.google.com/cloud/answer/15549945?hl=en).
Silo remembers the cap on Google grants when it saves or re-checks them.
After publishing or reducing scopes, keep the cap until Silo has replaced or
dropped all affected tokens. An older grant may have gone unchecked during
the transition.

**Token limits.** Google keeps at most 100 refresh tokens per Google Account
and client ID, and has a larger limit per account across all clients; past
either, it drops the oldest without warning. A token dropped within the
lifetime reads as a revocation and signs the person out.

**Restrictions.** Google can refuse a refresh because a Workspace
administrator restricted a service Silo asks for (`admin_policy_enforced`),
because the Google Cloud project is limited to one organization
(`org_internal`) or, by one public report, because the account is restricted
(`access_denied`). The plugin then answers that it cannot check the account,
so its sessions end at Silo's age limit, and keeps the token in case the
restriction is lifted. If Google has revoked the token by then, the next
refusal counts as a revocation within **Refresh token lifetime**.

For clients requesting the Cloud Platform scope, a
[Google Cloud session policy](https://developers.google.com/identity/protocols/oauth2#expiration)
can require a new login. When Google returns `invalid_grant` with
`invalid_rapt` or `rapt_required`, Silo drops the token and applies its
session age limit. Sign in again with consent to restore account checks.

## Dependency Model

This repository consumes `github.com/Silo-Server/silo-plugin-sdk` as a normal
Go module dependency. CI and release builds run with `GOWORK=off` and expect
the SDK version in [go.mod](go.mod) to resolve from a published semver tag.
To work on the SDK and plugin together, use a local `go.work` file.

## Development

```sh
make test       # go test ./...
make vet
make lint       # golangci-lint
make build      # ./plugin
make build-all  # dist/plugin-<os>-<arch> for darwin/arm64, freebsd/amd64, freebsd/arm64, linux/amd64, linux/arm64
```

`internal/oidctest` runs an in-process OpenID provider over TLS for the tests.
It covers the quirks listed above: userinfo-only claims, group claim shapes,
key rotation, every accepted signature algorithm including HS256 and
ML-DSA, refresh token rotation, missing endpoints, a PAR endpoint with
single-use, expiring request URIs, and Google's offline access as Google
documents it (`access_type=offline`, refresh tokens only with consent, no
new refresh token on refresh).

The ID token algorithms the plugin knows live in one table,
`signatureAlgorithms` in `internal/oidc/algorithms.go`. Parsing, the accepted
list, key selection, the connection test, and refusal messages all read it.
To accept another algorithm that go-jose verifies with a key from the
provider's JWKS, add its row; `TestEveryAlgorithmVerifies` then fails until
`newSigningKey` in `internal/oidctest` can make a key for it and
`keyTypeFits` in `internal/oidc/client.go` has a case for that key's type. An algorithm
verified with the client secret, such as HS384 or HS512, needs more than a
row: a longer minimum secret than HS256's 32 bytes, a label and description
for the `allow_hs256` setting that name it (keep the key, or saved values are
lost), and client-secret signing for it in the test provider.

To try a build against a Silo server, upload the binary on the server's plugin
page; Silo reads the manifest with `./plugin manifest`.

## Releases

Releases are signed with GitHub artifact attestations. [CONTRIBUTING.md](CONTRIBUTING.md#release)
describes how maintainers cut a release and how to verify a downloaded binary.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for eligibility and validation.
Maintainers and eligible contributors can submit bug fixes without a new issue.

## License

`silo-plugin-auth-oidc` is licensed under `AGPL-3.0-or-later`. See
[LICENSE](LICENSE).
