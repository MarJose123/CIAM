# Docker deployment

[Project README](../README.md) · [Security and operations](security-deployment.md)

This is the canonical local and production Docker Compose guide. Compose and Dockerfile assets are under `docker/local/` and `docker/production/`. The app uses the ServerSideUp PHP 8.5 FPM-Nginx image pinned to release `v5.2.9`; S6 Overlay supervises Messenger alongside PHP-FPM and Nginx. Async messages use a private Redis stream; failed messages remain in the Doctrine transport. Production base images are pinned by OCI digest and must be deliberately reviewed and updated. Local settings come from the tracked root [`.env.local.example`](../.env.local.example); production's placeholder-only variable contract is in [`.env.prod.example`](../.env.prod.example). The local initializer creates a new `.env` and refuses to modify existing environment or key files.

## Local development

Local Compose publishes PostgreSQL on host port `5433` by default, while the app container still uses the internal port `5432`. If host port `5433` is also occupied, change `POSTGRES_HOST_PORT` and `DATABASE_URL` in the ignored root `.env` (for example, to `5434`) and update the port in `.env.test` before running host-based PHPUnit; Compose app containers continue using `database:5432`.

The root [`.env.local.example`](../.env.local.example) is the local development example; the root `.env` is Git-ignored. On a fresh checkout, use the example only to bootstrap the local image and install Composer dependencies, then run `app:dev:env:init` to write only the ignored root `.env` and local OAuth signing-key files; it never creates production files. The command generates `APP_SECRET`, a Defuse-compatible MFA key, a League-compatible OAuth encryption key, and an encrypted PEM signing-key pair with its passphrase; it prints no secret values. It runs only in the Symfony `dev` environment and refuses to overwrite an existing `.env` or either signing-key file, naming any existing targets in its refusal message. If any target already exists, preserve it and resolve the local configuration manually rather than replacing existing secrets. Do not reuse production keys.

Run the bootstrap commands below from the repository root. Until initialization finishes, `--env-file .env.local.example` supplies safe local placeholders only for image build and dependency setup; do not start the app with those placeholder values. Once the initializer succeeds, use `--env-file .env` for every normal local Compose command:

```sh
docker compose --env-file .env.local.example -f docker/local/compose.yaml -f docker/local/compose.override.yaml build
docker compose --env-file .env.local.example -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint composer app install --no-interaction --prefer-dist --no-progress --no-scripts
docker compose --env-file .env.local.example -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint php app bin/console app:dev:env:init
docker compose --env-file .env -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint composer app run-script auto-scripts
docker compose --env-file .env -f docker/local/compose.yaml -f docker/local/compose.override.yaml up -d --wait database mailer redis
docker compose --env-file .env -f docker/local/compose.yaml -f docker/local/compose.override.yaml run --rm --no-deps --entrypoint php app bin/console doctrine:migrations:migrate --no-interaction
docker compose --env-file .env -f docker/local/compose.yaml -f docker/local/compose.override.yaml up --wait
```

The IdP is at `http://localhost:8080`. Mailpit is local-only: its UI is at `http://localhost:8025` and its SMTP listener is at port `1025`; use it to inspect development mail rather than delivering mail externally. The local app waits for healthy PostgreSQL, Redis, and Mailpit services. Redis is attached only to an internal network shared with the app, has no published host port, requires the development password from `.env`, and persists its AOF in the `redis_data` volume. Its stream is `async` and consumer group is `messenger`; each Docker container supplies its own consumer name. Compose `up --wait` also waits for the app health check, which checks the web endpoint and Messenger consumer. S6 supervises the consumer and restarts it if the process exits; the health check marks the app unhealthy if the consumer is absent. The project is bind-mounted at `/workspace` and exposed to the image through `/var/www/html`, so application source changes do not require a rebuild or get copied into the local image. The documented sequence migrates after PostgreSQL, Redis, and Mailpit become healthy and before the app starts; rerun migrations after updates that require schema changes. `down` preserves named data volumes; `down --volumes` deletes the local database, Redis queue data, and other named data.

## Daily organization retention sweep

Run the bounded retention sweep once per day on a single designated trusted production host. It removes at most 20 batches of 500 expired audit events per organization and 20 batches of 500 detached consent records per run; any larger backlog is handled by later runs. Install this entry in that host's root crontab for 02:15 UTC. `flock -n` prevents overlapping runs on that host, and the command reports deleted-record counts without logging account data:

```cron
CRON_TZ=UTC
15 2 * * * /usr/bin/flock -n /run/lock/identity-org-retention-sweep.lock /usr/bin/docker compose --env-file /srv/centralized-identity/.env.prod -f /srv/centralized-identity/docker/production/compose.yaml run --rm --no-deps --entrypoint php app bin/console app:organization:retention:sweep --no-interaction >> /var/log/identity-org-retention-sweep.log 2>&1
```

Replace `/srv/centralized-identity` with the deployed project directory and ensure the cron user can access Docker, the lock file, and the log file. The Compose invocation uses the production configuration and the `app:organization:retention:sweep` command.

## PostgreSQL test suite

Run the PHPUnit suite from the repository root with Docker Engine and the Docker Compose plugin. The test image is a PHP 8.5 CLI runtime; it mounts the checked-out project, so install Composer dependencies into `vendor/` and frontend dependencies first if this is a fresh checkout. Use PHP 8.5 with Composer 2 and the `ctype`, `iconv`, `openssl`, `pdo_pgsql`, and `redis` extensions, plus Node.js 24.15.0 and pnpm 12.29.0 (the versions used by CI):

```sh
composer install --no-interaction --prefer-dist --no-progress --no-scripts
pnpm install --frozen-lockfile
```

Build the browser and email resources, then start the dedicated PHPUnit stack:

```sh
pnpm run build
pnpm run build:emails
docker compose -f docker/local/test/compose.yaml up --build --exit-code-from phpunit
```

Compose waits for PostgreSQL readiness, prepares the schema and bootstrap data, and runs PHPUnit against a fresh `ciam_test` database stored in `tmpfs`. The `up` command returns PHPUnit's exit status. After the run, including a failed run, stop and remove the test containers and network:

```sh
docker compose -f docker/local/test/compose.yaml down
```

The test bootstrap rejects non-PostgreSQL URLs and database names without the `_test` suffix. The suite clears application data between database-backed tests while preserving migration history and the bootstrap mutex seed. The test stack has no named volumes, so its database is discarded when the stack is removed. Never target the local `identity` database or production data with host-based PHPUnit.

## Local HTTPS conformance profile

For isolated OIDC tests that require HTTPS, use the optional local Caddy profile in `docker/local/compose.conformance.yaml`. It serves `https://idp.test:9443` with a private internal CA, proxies to the app on a dedicated Docker network, and is bound to loopback only. Generate a separate signing-key pair under `docker/local/conformance-keys/`; never reuse production keys or copy Caddy's private CA key into production. A conformance-suite container must explicitly trust Caddy's local root certificate at `/data/caddy/pki/authorities/local/root.crt`. The profile does not change the default HTTP development setup. Start and stop it using the regular local Compose configuration with the conformance file and `--profile conformance` added; use `down --volumes` only when intentionally deleting its test database and local CA data.

## Production deployment

Run the app behind a TLS-terminating reverse proxy. The app port binds to loopback and must not be exposed directly to the Internet; configure the canonical host, HTTPS forwarding, request-body limits, `TRUSTED_HOSTS`, and `TRUSTED_PROXIES` as described in [security and operations](security-deployment.md).

Review the [GeoIP and WebAuthn deployment settings](security-deployment.md#geoip-and-webauthn-configuration) before enabling either feature. GeoIP lookups disclose public client IPs to external providers before trying the committed GeoLite2 databases under `storage/app/private/geoip/`; the database files are included in the production image and are not served from the public web root.

Production Compose requires `IDENTITY_FROM_EMAIL` to be set to a verified sender address; unlike local Compose, it has no fallback.

Use the separate [production environment contract](../.env.prod.example) as a checklist of required and optional variables. It contains placeholders only and must never be loaded by Compose or deployed. Securely provision production values from the deployment secret manager into the ignored root `.env.prod`, restrict its file permissions, and never reuse local development secrets. Run all production Compose commands with `--env-file .env.prod`.

Before enabling owner-account deletion or automatic cleanup of detached consent evidence, select an approved legal retention policy and set `LEGAL_CONSENT_RETENTION_DAYS` in the ignored `.env.prod` to an integer from `365` through `36500`. Leave it blank if no policy is approved: account deletion then fails closed, and the daily sweep skips detached-consent cleanup while continuing its audit-event retention work.

The local and production examples configure policy destinations only through `IDENTITY_TERMS_POLICY_URL` and `IDENTITY_PRIVACY_POLICY_URL`, with `https://example.invalid/terms` and `https://example.invalid/privacy` placeholders; replace these values in the ignored local `.env` or production `.env.prod` with owner-approved policy URLs. Browser signup, invitation acceptance, and social-registration completion require one combined checkbox linking to both destinations when both URLs are valid. Consent is stored with URL-derived internal identifiers, so inline content, configured identifiers, and versions are not required. `/terms` and `/privacy` redirect to their validated configured destinations, or show an unavailable placeholder when a destination is missing or invalid.

Production must not use the local initializer or local root `.env`. Provision production values into the separate ignored root `.env.prod` from deployment secrets, restrict its permissions, and use `--env-file .env.prod` for every production Compose command. Required values are `APP_SECRET`, `IDP_MFA_ENCRYPTION_KEY`, `DATABASE_URL`, `MAILER_DSN`, `OAUTH_ENCRYPTION_KEY`, `OAUTH_PASSPHRASE`, `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `IDENTITY_PUBLIC_BASE_URL`, `TRUSTED_HOSTS`, `TRUSTED_PROXIES`, `OAUTH_PRIVATE_KEY_FILE`, and `OAUTH_PUBLIC_KEY_FILE`. Inject `REDIS_PASSWORD` directly from the deployment secret manager; use exactly 64 lowercase hexadecimal characters so it can safely be embedded in Symfony's Redis DSN. Compose mounts the value as `/run/secrets/redis_password` for Redis and the app. Symfony reads the secret file and builds the DSN `redis://:<password>@redis:6379/async/messenger`; the stream and consumer group are explicitly named, and the worker uses its unique container `HOSTNAME` as its consumer name. Do not set a separate production `MESSENGER_TRANSPORT_DSN` or put Redis credentials in a committed file. The application encryption and mail settings are provided through the Compose environment; Compose mounts `POSTGRES_PASSWORD` into PostgreSQL as a secret file, and mounts the OAuth PEM files specified by the two `*_FILE` host paths as app secrets. Keep private keys restricted to the deployment operator. Mailpit is not included in production; `MAILER_DSN` must point to the production mail service. The database URL must use the Compose hostname `database` and credentials matching the configured PostgreSQL user, database, and password. Redis has no published port, is reachable only from the app on a dedicated internal network, and is configured with AOF persistence, `noeviction`, and 256 MiB maximum data memory (384 MiB container limit). Its named data volume survives container replacement but is not a substitute for an independently stored backup. Each app replica runs one Messenger consumer under S6, so scale replicas with queue-consumer concurrency in mind; S6 restarts an exited consumer and the app health check requires it to be present.

With those values injected, build the image, start PostgreSQL, migrate, and then start the app:

```sh
docker compose --env-file .env.prod -f docker/production/compose.yaml build --pull
docker compose --env-file .env.prod -f docker/production/compose.yaml up -d --wait database redis
docker compose --env-file .env.prod -f docker/production/compose.yaml run --rm --no-deps --entrypoint php app bin/console doctrine:migrations:migrate --no-interaction
docker compose --env-file .env.prod -f docker/production/compose.yaml up -d --wait
```

Compose health checks cover PostgreSQL and Redis readiness plus the app web endpoint and Messenger consumer. Redis writes use AOF with `appendfsync everysec`; monitor Redis memory, stream depth, pending messages, and the Doctrine failed transport. Redis uses `noeviction`, so a full memory limit rejects new writes rather than evicting queued messages; resolve capacity or consumer failures before retrying producers. To recover after a Redis outage, check `docker compose --env-file .env.prod -f docker/production/compose.yaml ps` and service logs, confirm Redis is healthy, and allow the supervised consumer to reconnect or restart. Preserve `redis_data` during service recreation and use the approved Redis backup/recovery procedure for data loss; `down --volumes` deletes queued data and must not be used for routine recovery. Failed messages are in Doctrine and can be inspected with `php bin/console messenger:failed:show` and selectively retried with `php bin/console messenger:failed:retry <id>`. To rotate the Redis password, update the secret-manager value and recreate Redis and app together so both read the same credential; keep the volume. To upgrade pinned images, select an intended ServerSideUp release tag, inspect its OCI index digest, update the tag and digest together in `docker/production/Dockerfile`, and align `docker/local/Dockerfile` with the PHP release; build and validate in non-production first. Redis is pinned to `redis:8.2.13-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3`; verify the upstream index digest when updating it. The production runtime pins Debian `login.defs` and `passwd` to `1:4.17.5-0+deb13u1`. Its Dockerfile-specific ignore file excludes root `/.tmp-*`, `/tmp/`, `docker/local/keys`, and `docker/local/conformance-keys` (along with `.env`, vendor, and other local/build artifacts); never copy local signing or conformance keys into production images. Never include temporary validation artifacts such as local conformance caches or browser artifacts in the runtime build context. When updating the pinned PHP base or Debian security packages, review the exact package candidate, then rebuild and scan the production image. Keep a versioned app image and verified database and Redis backups available for updates. Assess schema compatibility before applying migrations; for an application rollback, redeploy the previous compatible image with `docker compose --env-file .env.prod -f docker/production/compose.yaml up -d --no-build` after setting `IDP_APP_IMAGE` to that image. Handle database recovery only through the approved recovery procedure, and never remove the production PostgreSQL volume as part of an app rollback.