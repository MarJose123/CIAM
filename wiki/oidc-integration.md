# OIDC provider and relying-application contract

[API and JWT validation](api-jwt-validation.md) · [Security deployment requirements](security-deployment.md) · [Docker deployment](deployment.md)

## Provider status

The provider uses `league/oauth2-server` for OAuth authorization-code processing, PKCE validation, client credentials, token persistence, and signing, with `ajgarlag/openid-connect-provider-bundle` for OIDC discovery, ID tokens, JWKS formatting, and end-session support. The application adds Symfony integration for UserInfo, local-account claims, PKCE policy, consent, issuer and API-audience claims, and overlapping public signing keys. Authorization Code with `S256` PKCE and confidential-client credentials are enabled; implicit and password grants are disabled.

This is an implementation milestone, not an OIDC certification. On 2026-12-20, OpenID Foundation suite `release-v5.3.4` ran the `oidcc-config-certification-test-plan` against the local Caddy HTTPS issuer. `oidcc-discovery-endpoint-verification[client_registration=static_client][server_metadata=discovery]` passed with 33 successes, 0 failures, and 0 warnings; a repeat standalone run also finished `PASSED`. A separate `oidcc-ensure-request-with-valid-pkce-succeeds[client_registration=static_client][client_auth_type=client_secret_basic][response_mode=default][response_type=code][server_metadata=discovery]` run finished `PASSED` with 46 successes, 0 failures, and 0 warnings, using a dedicated local test account and client. These targeted results do not establish full Basic OP conformance or certification. For this authorization-code flow, the provider returns the optional display name as `name` from UserInfo only when the client requests and the user grants `profile`; scope-derived `profile` and `email` claims are not placed in the ID token when an access token is issued. The display name is mutable and must never be used as the durable identity key; use `iss` + `sub`. Client credentials are OAuth machine-to-machine tokens and do not represent a human OIDC login or produce an ID token.

The OpenID Foundation `release-v5.3.4` `oidcc-basic-certification-test-plan` was attempted against the local Caddy HTTPS issuer on 2026-12-20 using a dedicated static test client and account. The plan contained 35 modules; `oidcc-server`, `oidcc-response-type-missing`, and `oidcc-userinfo-get` were interrupted and recorded as failed when their authorization requests omitted PKCE and the provider returned HTTP 400. The provider intentionally requires `S256` PKCE for every authorization-code request; the suite runner stopped after these three interruptions, so the remaining 32 modules did not run. This is an unresolved compatibility gap between the Basic OP profile and this provider's stricter PKCE policy, not a passing conformance result. Do not weaken the PKCE requirement without an explicit product decision; agree on a PKCE-compatible conformance profile before production.

An independent AI-assisted OIDC source review on 2026-12-20 found no blocker-level defect in the inspected authorization-code, PKCE, claims, UserInfo, JWKS, and disabled-account paths. It identified a key-selection interoperability caveat: the installed provider bundle currently omits `kid` from ID-token headers, and the Basic OP ID-token-`kid` module was not reached. Access tokens do contain `kid`; until the bundle behavior is changed and externally verified, consumers must tolerate an ID token without `kid` by attempting signature validation against the issuer's published RSA keys with an explicit `RS256` allowlist. The review also prompted stronger internal assertions for ID-token `azp`, `iat`, and `exp`, plus explicit documentation and tests for public discovery CORS behavior. This source review and targeted passing modules do not replace full Basic OP testing.

## Live endpoints

| Purpose | Endpoint | Notes |
|---|---|---|
| Discovery metadata | `GET /.well-known/openid-configuration` | Issuer and absolute endpoint URLs derive from the request origin; advertised scopes come from `league_oauth2_server.scopes.available`. |
| Authorization | `GET /authorize` | Requires an active IdP session, a registered redirect URI, `response_type=code`, and `code_challenge_method=S256`; consent is shown at `GET /oidc/consent/{ticket}` when required. |
| Token exchange | `POST /token` | Authorization Code with PKCE, refresh-token, and confidential-client credentials grants. |
| Token revocation | `POST /revoke` | RFC 7009 form-encoded endpoint; registered clients authenticate, and unknown/already-revoked tokens receive the same `200` response. |
| User claims | `GET` or `POST /userinfo` | Requires a bearer token with the `openid` scope; returns `name` only when `profile` was granted and `email` only when `email` was granted. |
| Public keys | `GET /.well-known/jwks.json` | Publishes the active key and any configured retiring public keys. The bundle route `GET /jwks` also remains available. |
| End session | `GET` or `POST /end-session` | The provider bundle endpoint; verify redirect behavior in the relying-party integration before using it. |

The consent page uses a random, single-use authorization ticket stored in the authenticated Symfony session, bound to the account and validated authorization parameters, and valid for ten minutes. State-changing consent submissions require Symfony CSRF protection. Login, required MFA, and consent use the same Symfony session, enabling SSO across registered clients.

Approved consent is persisted by Doctrine per account and client and covers only the scopes approved. A later authorization request skips consent only when every requested scope is already granted; requesting any additional scope requires consent again. `prompt=consent` always shows the consent page even for previously approved scopes. These persistent grants are separate from the short-lived, session-bound authorization tickets.

On 2026-12-20, an isolated headless Edge `159.0.4402.72` browser run exercised Authorization Code with `S256` PKCE against the local Docker issuer. For an account with MFA enabled, an invalid challenge code returned to the MFA screen without losing the pending authorization; a fresh TOTP code resumed the flow to the registered callback with an authorization code and the original `state`. The browser did not redeem that code; token exchange and independent JWKS validation remain covered by the functional API-consumer tests. This is browser-flow evidence, not a Basic OP conformance result or certification.

## Identity, claims, scopes, and validation

- Identify a person by the exact pair `iss` + `sub`, never by email. `sub` is a random, stable, non-reassignable 256-bit account identifier. Do not expose it as an email or other mutable profile field.
- The issuer (`iss`) is the canonical request origin (`scheme` + host); it must be identical in discovery, ID tokens, and access tokens. Configure trusted hosts and reverse-proxy headers so public requests resolve to the canonical HTTPS origin.
- ID tokens are signed using the provider's configured asymmetric key. Access tokens are short-lived signed JWTs (`5` minutes) with `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `scopes`, and a `kid` matching JWKS. Their `aud` contains the configured API resource audience and the OAuth client identifier. Set `OIDC_API_AUDIENCE` to the stable resource identifier expected by relying APIs; its default is `urn:centralized-identity:api`.
- The canonical global scope allowlist is `league_oauth2_server.scopes.available` in `config/packages/league_oauth2_server.yaml`. It currently contains `openid`, `profile`, `email`, `api:read`, `api:write`, and `offline_access`; discovery and the generated OpenAPI scope lists derive from this same configuration. For browser-mediated `/authorize`, requested scope names must be comma-delimited; validated scopes are converted to League's internal space-delimited representation. Every requested scope is checked against the global allowlist and the client's explicit scope set. The whole request is rejected if any scope is empty, unknown, or disallowed; no scope is silently dropped. `profile` authorizes the optional `name` claim; `email` authorizes `email`. API authorization must validate the configured `iss`, API resource `aud`, expiry, signature/key, and required scope. Do not accept an ID token as an API bearer token.
- `offline_access` must be included in the requested scope and in the registered client's scope list. The user must approve it through consent before the Authorization Code exchange returns a refresh token. `access_type=offline` is also accepted as a checked compatibility alias: the provider adds `offline_access` only for an active registered client that allows it. Prefer requesting the standard `offline_access` scope directly. Unsupported prompt values are rejected; `prompt=consent` is supported.
- Consumers must validate ID-token signature and an explicit algorithm allowlist (never `none`), exact `iss`, expected `aud` and `azp` where applicable, `exp`, `iat`, `nbf` when present, and the original `nonce`. Validate authorization `state` at the relying party and send the original PKCE verifier to `/token`.
- UserInfo requires a valid bearer access token and returns the same `sub` as the ID token. Do not infer identity from unverified claims. A service-client token is not a user token and is rejected by UserInfo.
- JWKS responses publish `kid`, RSA modulus, and exponent. Access tokens include a `kid` matching JWKS. The installed OIDC provider bundle currently omits `kid` from ID-token headers; when an ID token has no `kid`, consumers must try the issuer's published RSA keys using an explicit `RS256` allowlist and validate the signature, rather than assuming every token has a key ID. The Basic OP ID-token-`kid` check remains unverified. Cache keys for the published interval and refresh on an unknown access-token key. Private signing keys must remain outside source control and be supplied through a secret manager or protected mounted file.

## Client provisioning and flows

Client registration is administrator-controlled; there is no public dynamic registration. Use the bundle's CLI and specify only the grants and scopes a client needs. Public browser/native clients use PKCE and no client secret:

```bash
php bin/console league:oauth2-server:create-client "Example Web" example-web \
  --public \
  --redirect-uri='https://app.example.test/oidc/callback' \
  --grant-type=authorization_code \
  --grant-type=refresh_token \
  --scope=openid \
  --scope=profile \
  --scope=email \
  --scope=offline_access
```

Only add `offline_access` to browser clients that need refresh tokens. Clients without that scope receive no refresh token, even if they have the refresh-token grant enabled.

Confidential service clients use `client_credentials`; the generated secret is shown once, must be stored in a secret manager, and is stored hashed in the IdP database:

```bash
php bin/console league:oauth2-server:create-client "Orders Service" orders-service \
  --grant-type=client_credentials \
  --scope=api:read
```

The client credentials token request must use HTTP Basic client authentication (or an approved body authentication method) over TLS. Always set exact redirect URIs and explicit grants/scopes. Never use wildcard redirects, the disabled password/implicit flows, or the interactive browser client as a confidential service.

Trusted administrators can inspect registered clients with `php bin/console league:oauth2-server:list-clients`, update one with `php bin/console league:oauth2-server:update-client <identifier>` (including redirect URI, grant, scope, and activation changes), or delete one with `php bin/console league:oauth2-server:delete-client <identifier>`. Replace `<identifier>` with the registered client identifier; the `create-client` command and examples are shown above. Run these commands only in a trusted administrative environment.

## Signing-key overlap

`OIDC_PREVIOUS_PUBLIC_KEYS` is an optional JSON list of retiring public-key PEM contents; leave it unset or empty when no overlap is required. During rotation, deploy the new current private/public pair and include the previous public key in this list. Keep the prior public key published for at least the maximum token lifetime plus JWKS cache propagation, then remove it only after all tokens signed by it have expired. Never put a retiring private key in this setting or source control.

Authorization-code and refresh-token records are persisted. Refresh tokens expire after `30` days; access tokens expire after `5` minutes. `POST /revoke` follows RFC 7009: public clients identify themselves with `client_id`, confidential clients authenticate with HTTP Basic or `client_secret_post`, and a successfully authenticated request returns an empty `200` response for unknown, expired, revoked, or newly revoked tokens. Revoking a refresh token also revokes its associated stored access-token state. Machine endpoints such as `/token` and `/revoke` retain JSON protocol errors; authorization errors use a branded page, and a return link is shown only when the callback URI is registered and the user explicitly follows it.

Revocation cannot make an already-issued access token disappear from relying APIs that validate JWT signatures offline. The provider-side token record is revoked and provider endpoints reject the token, but offline consumers may continue accepting it until the five-minute `exp`; keep that access-token lifetime short and enforce the documented issuer, audience, expiry, signature, and scope checks.

## Runtime requirements and verification

Both local and production Compose pass `OIDC_API_AUDIENCE`, `OIDC_CORS_ORIGINS`, and `OIDC_PREVIOUS_PUBLIC_KEYS` to the app; their defaults are `urn:centralized-identity:api`, `[]`, and `[]`, respectively.

Set `OAUTH_PRIVATE_KEY`, `OAUTH_PUBLIC_KEY`, `OAUTH_PASSPHRASE`, `OAUTH_ENCRYPTION_KEY`, and `OIDC_API_AUDIENCE` through deployment secrets/configuration. Configure `OIDC_CORS_ORIGINS` as a JSON list of exact canonical web origins (for example `https://app.example.test`) for token, UserInfo, and JWKS browser access; CORS does not allow credentials, and unlisted origins receive no access on those endpoints. The provider bundle intentionally exposes public discovery metadata with `Access-Control-Allow-Origin: *` and no credentials so browser clients can retrieve it; this public metadata endpoint is the explicit CORS exception. Production also requires `APP_SECRET`, `IDP_MFA_ENCRYPTION_KEY`, `DATABASE_URL`, `MAILER_DSN`, a persistent Redis Messenger transport for normal asynchronous work, a supervised consumer, the Doctrine failed-message transport and a redrive procedure, explicit `TRUSTED_HOSTS` / `TRUSTED_PROXIES` / `TRUSTED_FORWARDED_FOR_HEADER` / `TRUSTED_FORWARDED_PROTO_HEADER`, and a shared rate-limiter backend when multiple replicas are used. See [security deployment requirements](security-deployment.md).

Run the integration coverage against an isolated PostgreSQL test database with `vendor/bin/phpunit --configuration=phpunit.dist.xml tests/Functional/Oidc/OidcProviderTest.php`. It covers discovery/JWKS and scope parity, authorization code with PKCE and consent, safe authorization errors, offline grants and refresh gating, nonce/signature/stable-subject claims, cross-client SSO, UserInfo, client credentials, audience/scope separation, RFC 7009 client authentication and idempotent revocation, disabled-account code/refresh rejection, invalid verifier/redirect rejection, code reuse, CORS allowlisting, and missing-PKCE rejection. No downstream relying applications are included in this repository.

The representative API-consumer validation test can be run with `vendor/bin/phpunit --configuration=phpunit.dist.xml tests/Functional/Oidc/OidcProviderTest.php --filter testApiConsumerValidatesAuthorizationCodeAccessTokenFromJwks`. It obtains a real Authorization Code+PKCE access token, fetches `/.well-known/jwks.json`, selects the RSA key by `kid`, and independently validates its signature with `lcobucci/jwt` plus issuer, configured API audience, expiry, and required `api:read` scope; it also rejects tampering, an unknown `kid`, wrong issuer/audience, missing scope, and an expired token at a controlled validation time. User identity remains the pair `iss` + `sub`. This is a representative consumer test, not a downstream application or conformance certification.