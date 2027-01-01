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

Docker Compose is the documented local development environment. Requirements and full setup instructions are in the [Docker deployment guide](wiki/deployment.md). From a fresh checkout, run `bin/setup-ciam`; this thin launcher installs Composer dependencies without running Symfony auto-scripts, then invokes `php bin/console app:setup`. Pass `local` or `prod` to select an environment directly. Setup initializes a selected environment only when its target file (`.env.dev` or `.env.prod`) is absent. If that file already exists, setup exits with instructions to edit it manually and does not migrate or change its contents, vault, or OAuth keys. For a new environment, setup displays a table of every environment variable and its current status with secret values masked, then prompts for unresolved required values and supported optional values; press Enter at an optional prompt to keep its current/template value or leave it blank. Local setup creates `.env.dev` from `.env.dev.example` and generates local OAuth keys. Passwords, passphrases, tokens, DSNs, and other secret-like answers are stored through `php bin/console secrets:set` in the selected Symfony vault, not written in plaintext to `.env.dev` or `.env.prod`; the first vault write creates its keys if needed. The Terms and Privacy URLs are optional for local setup and keep their `https://example.invalid/terms` and `https://example.invalid/privacy` placeholders unless you configure them yourself. After population, setup asks whether to start the local Docker support services; the app remains stopped until you start the full stack, which runs migrations before app readiness. Production setup creates a protected `.env.prod` and rejects remaining placeholders; an affirmative Docker choice validates and builds the image but does not start production services. Source production secret answers from the approved secret manager. Secure the generated production vault decryption key in that manager and never commit it. Use `--env-file .env.dev` for normal local Compose commands.

You can pass `local` or `prod` to `bin/setup-ciam` to skip the initial environment choice; without an argument, setup asks interactively. The launcher runs in Symfony's `dev` environment, loads `.env.dev` explicitly when present, and disables automatic dotenv loading for first-time setup, so `.env.local` cannot override the selected development configuration. For direct Console invocation on a fresh checkout, use `APP_ENV=dev APP_DEBUG=1 APP_RUNTIME_OPTIONS='{"disable_dotenv":true}' php bin/console app:setup`; an existing `.env.dev` or `.env.prod` causes setup to stop and request manual editing instead.

When social settings are present, setup asks whether to configure them. Answer yes or press Enter to review each provider setting; pressing Enter at an individual optional prompt preserves its current value. Social sign-in is enabled only when that provider's `*_ENABLED` value is `1`. Answer no explicitly to skip those prompts and set every provider `*_ENABLED` flag to `0`.

### Environment files

`app:setup` quotes and escapes non-secret answers for Dotenv syntax before writing them to `.env.dev` or `.env.prod`; passwords, passphrases, tokens, DSNs, and other secret-like values go into the selected Symfony vault.

The tracked root `.env` provides safe, non-sensitive Symfony Dotenv base defaults. Local Docker explicitly uses the ignored `.env.dev` generated from `.env.dev.example`; tests explicitly load `.env.test` with test-only package overrides under `when@test`; production uses the ignored `.env.prod` for non-secret Compose settings and the Symfony vault for secrets. These environment files remain separate, and the shared `.env` is not a replacement for them.

- **Local development:** Run `bin/setup-ciam local` after installing Composer dependencies. It creates `.env.dev` from `.env.dev.example` only when `.env.dev` is absent; if it exists, setup stops and instructs you to edit it manually without changing the environment file, vault, or OAuth keys. For a new environment, setup generates local signing keys and prompts for unresolved required values and supported optional values. Press Enter at an optional prompt to keep its current/template value or leave it blank; secret inputs are hidden and written into the Symfony vault. The optional `IDENTITY_TERMS_POLICY_URL` and `IDENTITY_PRIVACY_POLICY_URL` keep their example placeholders unless you configure them yourself. The optional Docker step starts the database, Mailpit, and Redis only. Setup creates the local vault keys on its first secret write; confirm `.env.dev` has `APP_ENV=dev` before using the vault.
- **Production:** Run `bin/setup-ciam prod` after installing Composer dependencies. It creates the ignored `.env.prod` with mode `600` only when the file is absent; if it exists, setup stops and instructs you to edit it manually without changing the environment file or vault. For a new environment, setup prompts for required and optional values from the approved secret manager. Press Enter at an optional prompt to keep its current/template value or leave it blank; secret inputs are hidden and stored in the production Symfony vault. Confirm `.env.prod` has `APP_ENV=prod`; securely transfer the production vault decryption key to the approved secret manager and never commit it. Never load or deploy `.env.prod.example`; use `--env-file .env.prod` for production Compose commands and never reuse local secrets. The optional Docker step validates the Compose configuration and builds the image without starting production services.
- **Tests:** Run PHPUnit with `docker/test/phpunit/compose.yaml`. The test bootstrap explicitly loads root `.env.test`; test-only package overrides are scoped under `when@test`. The stack creates a separate PostgreSQL test database in temporary container storage and does not use or modify the development database or its volumes. Use a database name ending in `_test`.

### Start locally with Docker

Docker Engine and the Docker Compose plugin (`docker compose`) are required only if you opt in to Docker during setup or use the commands below. From a fresh checkout, run `bin/setup-ciam local` to install Composer dependencies and prepare `.env.dev`, local OAuth keys, and the Symfony vault. If you choose to start Docker services during setup, it starts PostgreSQL, Mailpit, and Redis; choosing no leaves Docker untouched. Start the full stack with Compose; its one-shot migration service runs before the app, which starts only after the migration succeeds:

```sh
export POSTGRES_PASSWORD="$(APP_ENV=dev APP_DEBUG=1 APP_RUNTIME_OPTIONS='{"dotenv_path":".env.dev"}' php bin/console secrets:reveal --env=dev POSTGRES_PASSWORD)"
export REDIS_PASSWORD="$(APP_ENV=dev APP_DEBUG=1 APP_RUNTIME_OPTIONS='{"dotenv_path":".env.dev"}' php bin/console secrets:reveal --env=dev REDIS_PASSWORD)"
docker compose --env-file .env.dev -f docker/dev/compose.yaml -f docker/dev/compose.override.yaml up --wait
unset POSTGRES_PASSWORD REDIS_PASSWORD
```

The app is available at `http://localhost:8080`, Mailpit at `http://localhost:8025`, and PostgreSQL uses host port `5433` by default. See the [full Docker deployment guide](wiki/deployment.md) for details.

Both examples configure Terms and Privacy using only `IDENTITY_TERMS_POLICY_URL` and `IDENTITY_PRIVACY_POLICY_URL`, with `https://example.invalid/terms` and `https://example.invalid/privacy` placeholders. Browser signup, invitation acceptance, and social-registration completion require one combined acknowledgement linking to both validated destinations; consent records an internal URL fingerprint without requiring policy text, identifiers, or versions. Local setup leaves both policy placeholders in `.env.dev` without prompting; production still requires owner-approved policy destinations. Replace the placeholders in `.env.prod` before deployment; see the [deployment guide](wiki/deployment.md#production-deployment) for details.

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
docker compose -f docker/test/phpunit/compose.yaml up --build --exit-code-from phpunit
```

The `up` command returns PHPUnit's exit status. After the run, including a failed run, remove the test containers and network with:

```sh
docker compose -f docker/test/phpunit/compose.yaml down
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
