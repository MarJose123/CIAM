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
- OIDC Authorization Code with `S256` PKCE for user-facing clients, and client credentials for approved service clients.
- Signed short-lived JWT access tokens, OIDC discovery and JWKS, scope-aware UserInfo claims, persisted per-client consent, `offline_access`, and RFC 7009 token revocation.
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

## Getting started

Docker Compose is the documented local development environment. Requirements and full setup instructions are in the [Docker deployment guide](wiki/deployment.md). On a fresh checkout, bootstrap Composer dependencies using the root `.env.local.example`, then invoke the Symfony command `app:dev:env:init` as described in the guide to create the ignored root `.env` and local OAuth keys. The command refuses to overwrite an existing `.env` or signing key; preserve existing local secrets. After initialization, run all normal local Compose commands with `--env-file .env`.

### Environment files

- **Local development:** Use `.env.local.example` for the initial image build and dependency setup. Then run `app:dev:env:init` as shown below to generate the ignored `.env` and local signing keys; do not copy the example directly because the initializer creates local secrets and protects existing files.
- **Production:** Create the ignored `.env.prod` from the production template, then replace its placeholders with deployment-specific values and securely provision secrets before starting Compose:

  ```sh
  cp -n .env.prod.example .env.prod
  chmod 600 .env.prod
  ```

  Never load or deploy `.env.prod.example`; use `--env-file .env.prod` for production Compose commands and never reuse local secrets.
- **Tests:** Run PHPUnit with `docker/local/test/compose.yaml`. It creates a separate PostgreSQL test database in temporary container storage and does not use or modify the development database or its volumes. Keep host-based test overrides in the ignored `.env.test.local`, and use a database name ending in `_test`.

### Start locally with Docker

Docker Engine and the Docker Compose plugin (`docker compose`) are required. From the project root, use `.env.local.example` to build the local image, install dependencies, and initialize a fresh local `.env`; then run Composer auto-scripts, start PostgreSQL, Mailpit, and Redis, migrate the database, and start the stack:

```sh
docker compose --env-file .env.local.example -f docker/local/compose.yaml -f docker/local/compose.override.yaml build
docker compose --env-file .env.local.example -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint composer app install --no-interaction --prefer-dist --no-progress --no-scripts
docker compose --env-file .env.local.example -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint php app bin/console app:dev:env:init
docker compose --env-file .env -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint composer app run-script auto-scripts
docker compose --env-file .env -f docker/local/compose.yaml -f docker/local/compose.override.yaml up -d --wait database mailer redis
docker compose --env-file .env -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint php app bin/console doctrine:migrations:migrate --no-interaction
docker compose --env-file .env -f docker/local/compose.yaml -f docker/local/compose.override.yaml up --wait
```

The app is available at `http://localhost:8080`, Mailpit at `http://localhost:8025`, and PostgreSQL uses host port `5433` by default. See the [full Docker deployment guide](wiki/deployment.md) for details.

Both examples configure Terms and Privacy using only `IDENTITY_TERMS_POLICY_URL` and `IDENTITY_PRIVACY_POLICY_URL`, with `https://example.invalid/terms` and `https://example.invalid/privacy` placeholders. Browser signup, invitation acceptance, and social-registration completion require one combined acknowledgement linking to both validated destinations; consent records an internal URL fingerprint without requiring policy text, identifiers, or versions. Replace the placeholder URLs in the ignored root `.env` or `.env.prod` with owner-approved destinations before deployment; see the [deployment guide](wiki/deployment.md#production-deployment) for details.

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

The test bootstrap rejects non-PostgreSQL URLs and database names that do not end in `_test`. The test database has no named volume and is discarded with the Compose stack. Do not point host-based tests at the application database or production data. See the [deployment guide](wiki/deployment.md#postgresql-test-suite) for details.

The PHP tests cover identity lifecycle, browser journeys, console commands, persistence and migration behavior, mocked social-provider flows (no real provider credentials), OIDC provider behavior, and token validation against published JWKS. The [OIDC guide](wiki/oidc-integration.md) describes the scope and limitations of external interoperability checks. Build prerequisites and Docker-based development instructions are in the [deployment guide](wiki/deployment.md).

## Documentation

- [Architecture](wiki/architecture.md)
- [Accounts and onboarding](wiki/accounts-onboarding.md)
- [Hosted authentication, MFA, and recovery](wiki/hosted-authentication.md)
- [OIDC and SSO integration](wiki/oidc-integration.md)
- [API and JWT validation](wiki/api-jwt-validation.md), including development-only generated API documentation and Bruno collection guidance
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
