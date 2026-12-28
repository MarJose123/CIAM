# Centralized Identity and Access Management

A centralized identity provider (IdP) built with Symfony. It owns locally managed accounts and authentication, hosts the sign-in experience, and provides OpenID Connect (OIDC) single sign-on for registered applications. Relying applications authenticate users through the IdP instead of maintaining duplicate IdP credentials.

![Centralized Identity and Access Management project banner](assets/github-social-preview.png)

> **Project status:** This project is under active development and is not an OpenID Foundation-certified provider. Optional Google, Facebook, GitHub, and Microsoft browser sign-in is implemented as OAuth2 provider login, not as OIDC-certified integrations. See the [OIDC provider status](wiki/oidc-integration.md#provider-status) for current independent test evidence and known gaps.

## What it provides

- Centralized local account signup with structured given and family names, email verification, administrator invitation and provisioning, account lifecycle management, and self-service display-name updates; browser signup uses one combined Terms and Privacy acknowledgement, with versioned consent recorded when approved policies are configured.
- IdP-hosted, responsive Twig journeys for email-first sign-in, signup, MFA, recovery, and OIDC consent, styled with Tailwind CSS.
- Optional Google, Facebook, GitHub, and Microsoft browser sign-in, available only when each provider is fully configured.
- Symfony Workflow-based account lifecycle transitions, Symfony Security authentication, and CSRF-protected state-changing forms.
- TOTP multi-factor authentication with recovery codes, plus email-based account recovery.
- OIDC Authorization Code with `S256` PKCE for first-party sign-in and delegated API access, plus confidential `client_credentials` for server-to-server integrations; implicit and password grants are disabled.
- A versioned YAML API scope catalog that maps exact scope IDs to resource audiences, actions, operation IDs, and consent descriptions; tokens can carry explicitly granted scopes for multiple API resources.
- Short-lived signed access tokens, OIDC discovery and JWKS, scope-aware UserInfo, persisted consent, optional consented refresh tokens for delegated clients, RFC 7009 revocation, and authenticated per-request RFC 7662 introspection for API resource servers.
- Separate organization-owned consumer OAuth clients, operator-managed first-party OIDC clients, and protected API resource registrations with independent resource-server credentials.
- Maizzle-authored transactional email HTML compiled to Twig templates, with plain-text alternatives and asynchronous delivery.
- Local and production Docker Compose configurations; the local stack includes Mailpit for email testing.

## Architecture and technology

The IdP is a modular Symfony application backed by Doctrine and PostgreSQL. League OAuth2 Server and the Symfony OIDC provider bundle provide the OAuth/OIDC protocol foundations; the application integrates identity claims, UserInfo, consent, and account lifecycle behavior. Applications should identify users by the stable OIDC `iss` + `sub` pair, not by email.

| Area | Technology |
|---|---|
| Runtime | PHP 8.5+, Symfony 8.2 |
| Persistence | Doctrine ORM and PostgreSQL across local, production, and test deployments |
| Browser UI | Symfony Security, Twig, Tailwind CSS 4 |
| OIDC/OAuth | League OAuth2 Server and Symfony OIDC provider bundle |
| Email | Maizzle build pipeline, Symfony Twig, Messenger, and Mailer |
| Local/production deployment | Docker Compose, ServerSideUp PHP `v5.2.9`, S6 Overlay |

See [architecture](wiki/architecture.md) for the component overview and [OIDC integration](wiki/oidc-integration.md) for protocol details and client guidance.

### OAuth and API integration roles

- **API resources** are the protected APIs in `config/packages/ciam_scope_registry.yaml`. The checked-in `app_a` and `app_b` entries are catalog examples; this repository does not contain those downstream web applications or API implementations.
- **Consumer OAuth clients** represent an organization's existing or custom integration application. An organization owner registers the client and grants it exact enabled scopes; the client is separate from the API it calls and cannot edit the resource catalog.
- **App A web sign-in** uses the separately operator-managed `app_a_web` OIDC client. It defaults to `openid profile email` with Authorization Code + PKCE `S256`; its exact callback URI list is supplied as deployment-specific YAML and the checked-in base list is empty. These identity scopes do not authorize API calls.
- **API authorization** is enforced by each downstream resource server, which is not implemented here. It validates the JWT locally and introspects every protected request with its own resource-server credential: invalid/inactive tokens map to `401`, active tokens without the API's exact audience/scope/operation map to `403`, and unavailable introspection fails closed as `503`.

The public API catalog is available at `GET /.well-known/ciam-scope-registry.json`. See the [OIDC contract](wiki/oidc-integration.md), [API validation contract](wiki/api-jwt-validation.md), and [resource onboarding guide](wiki/deployment.md#protected-api-resource-rollout) for full details.

## Getting started

Docker Compose is the documented local development environment. Requirements and full setup instructions are in the [Docker deployment guide](wiki/deployment.md). On a fresh checkout, bootstrap Composer dependencies using the root `.env.dev.example`, then invoke the Symfony command `app:dev:env:init` as described in the guide to create the ignored root `.env.dev` and local OAuth keys. The command refuses to overwrite an existing `.env.dev` or signing key; preserve existing local secrets. Before generating Symfony secrets-vault keys, confirm `.env.dev` has `APP_ENV=dev`; the vault key pair is separate from the application and OAuth keys. Symfony uses the public key to encrypt values added with `secrets:set` (such as database or mailer credentials) and the private key to decrypt them at runtime. After initialization, run all normal local Compose commands with `--env-file .env.dev`.

### Environment files

The tracked root `.env` provides safe, non-sensitive Symfony Dotenv base defaults. Local Docker explicitly uses the ignored `.env.dev` generated from `.env.dev.example`; tests explicitly load `.env.test` with test-only package overrides under `when@test`; production uses secret-managed `.env.prod`. These environment files remain separate, and the shared `.env` is not a replacement for them.

- **Local development:** Use `.env.dev.example` as the bootstrap template for the initial image build and dependency setup. Then run `app:dev:env:init` as shown below to generate the ignored `.env.dev` and local signing keys; do not copy the example directly because the initializer creates local secrets and protects existing files. Confirm `.env.dev` has `APP_ENV=dev`, then generate the separate Symfony vault keys with `secrets:generate-keys` as shown below.
- **Production:** Create the ignored `.env.prod` from the production template, then replace its placeholders with deployment-specific values and securely provision secrets before starting Compose. Confirm `.env.prod` has `APP_ENV=prod` and follow the [deployment guide](wiki/deployment.md#production-deployment) to create the production Symfony vault keys; never commit the production decryption key:

  ```sh
  cp -n .env.prod.example .env.prod
  chmod 600 .env.prod
  ```

  Never load or deploy `.env.prod.example`; use `--env-file .env.prod` for production Compose commands and never reuse local secrets.
- **Tests:** Run PHPUnit with `docker/local/test/compose.yaml`. The test bootstrap explicitly loads root `.env.test`; test-only package overrides are scoped under `when@test`. The stack creates a separate PostgreSQL test database in temporary container storage and does not use or modify the development database or its volumes. Use a database name ending in `_test`.

### Start locally with Docker

Docker Engine and the Docker Compose plugin (`docker compose`) are required. From the project root, use `.env.dev.example` as the bootstrap template to build the local image, install dependencies, and initialize a fresh local `.env.dev`; then run Composer auto-scripts, start PostgreSQL, Mailpit, and Redis, migrate the database, and start the stack:

```sh
docker compose --env-file .env.dev.example -f docker/local/compose.yaml -f docker/local/compose.override.yaml build
docker compose --env-file .env.dev.example -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint composer app install --no-interaction --prefer-dist --no-progress --no-scripts
docker compose --env-file .env.dev.example -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint php app bin/console app:dev:env:init
docker compose --env-file .env.dev -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint php app bin/console secrets:generate-keys
docker compose --env-file .env.dev -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint composer app run-script auto-scripts
docker compose --env-file .env.dev -f docker/local/compose.yaml -f docker/local/compose.override.yaml up -d --wait database mailer redis
docker compose --env-file .env.dev -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint php app bin/console doctrine:migrations:migrate --no-interaction
docker compose --env-file .env.dev -f docker/local/compose.yaml -f docker/local/compose.override.yaml up --wait
```

The app is available at `http://localhost:8080`, Mailpit at `http://localhost:8025`, and PostgreSQL uses host port `5433` by default. See the [full Docker deployment guide](wiki/deployment.md) for details.

Both examples configure Terms and Privacy using only `IDENTITY_TERMS_POLICY_URL` and `IDENTITY_PRIVACY_POLICY_URL`, with `https://example.invalid/terms` and `https://example.invalid/privacy` placeholders. Browser signup, invitation acceptance, and social-registration completion require one combined acknowledgement linking to both validated destinations; consent records an internal URL fingerprint without requiring policy text, identifiers, or versions. Replace the placeholder URLs in the ignored root `.env.dev` or `.env.prod` with owner-approved destinations before deployment; see the [deployment guide](wiki/deployment.md#production-deployment) for details.

## Development and tests

The PHPUnit suite uses PostgreSQL only. On a fresh checkout, install the PHP and frontend dependencies first; the runner uses the repository's `vendor/` directory and generated frontend/email assets:

```sh
composer install --no-interaction --prefer-dist --no-progress --no-scripts
pnpm install --frozen-lockfile
```

Use PHP 8.5 with Composer 2 and the `ctype`, `iconv`, `openssl`, `pdo_pgsql`, and `redis` extensions; use the Node.js 24.15.0 / pnpm 12.29.0 versions used by CI. From the repository root, build the test assets and run the complete suite in its dedicated PHP 8.5 CLI container. Compose waits for PostgreSQL, prepares the schema and bootstrap data, and uses a fresh database in `tmpfs`:

```sh
pnpm run build
pnpm run build:emails
docker compose -f docker/local/test/compose.yaml up --build --exit-code-from phpunit
```

The `up` command returns PHPUnit's exit status. After the run, including a failed run, remove the test containers and network with:

```sh
docker compose -f docker/local/test/compose.yaml down
```

The test bootstrap rejects non-PostgreSQL URLs and database names that do not end in `_test`. The mounted project makes `.env.test` available to standard `Dotenv::bootEnv()`; the test database has no named volume and is discarded with the Compose stack. Do not point host-based tests at the application database or production data. See the [deployment guide](wiki/deployment.md#postgresql-test-suite) for details.

The PHP tests cover identity lifecycle, browser journeys, console commands, persistence and migration behavior, mocked social-provider flows (no real provider credentials), OIDC provider behavior, token validation against published JWKS, and the published CIAM conformance vectors. The [OIDC guide](wiki/oidc-integration.md) describes the scope and limitations of external interoperability checks. Build prerequisites and Docker-based development instructions are in the [deployment guide](wiki/deployment.md).

The optional [k6 performance guide](tests/Performance/README.md) documents a Docker mock smoke test and a local live-CIAM profile. The mock checks the load-test harness only; local live results describe the local environment and are not production-sized capacity evidence.

## Documentation

- [Architecture](wiki/architecture.md)
- [Accounts and onboarding](wiki/accounts-onboarding.md)
- [Hosted authentication, MFA, and recovery](wiki/hosted-authentication.md)
- [OIDC and SSO integration](wiki/oidc-integration.md)
- [API and JWT validation](wiki/api-jwt-validation.md), including development-only generated API documentation and Bruno collection guidance
- [Language-neutral CIAM conformance vectors](wiki/ciam-conformance-vectors.json)
- [k6 performance and local live-CIAM guide](tests/Performance/README.md)
- [Security and operations](wiki/security-deployment.md)
- [Docker deployment](wiki/deployment.md)
- [Transactional email](wiki/transactional-email.md)

## Security

This project handles credentials, recovery flows, MFA, and signing keys. Do not include passwords, tokens, private keys, or personal data in bug reports. Review [security and operations](wiki/security-deployment.md) before deploying; production requires HTTPS, externally managed secrets, trusted host/proxy configuration, and operational procedures for keys, backups, and queued email.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Contributors retain their copyright unless a separate written assignment is agreed; project contributions are distributed under MIT. Do not submit secrets or production data.

## License

Project-authored material is licensed under the [MIT License](LICENSE) (`MIT`). MIT permits commercial use, modification, and redistribution, provided the copyright and permission notices are included in copies or substantial portions. Third-party components remain subject to their own license terms and notices.

The MIT License does not grant the project owner exclusive rights to contributor code or prevent others from using that code commercially under MIT. Any future separate licensing offer can cover only code and rights for which the licensor has sufficient ownership or authorization; no such exclusive rights are claimed here.
