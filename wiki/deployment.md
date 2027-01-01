# Docker deployment

[Project README](../README.md) · [Security and operations](security-deployment.md)

This is the canonical Docker Compose guide. Environment-specific descriptors live under `docker/dev/`, `docker/test/browser/`, `docker/test/phpunit/`, `docker/test/conformance/`, `docker/test/performance/`, and `docker/prod/`. The app uses the ServerSideUp PHP 8.5 FPM-Nginx image pinned to release `v5.2.9`; S6 Overlay supervises Messenger alongside PHP-FPM and Nginx. Async messages use a private Redis stream; failed messages remain in the Doctrine transport. Production base images are pinned by OCI digest and must be deliberately reviewed and updated. Local settings come from the tracked root [`.env.dev.example`](../.env.dev.example); production's placeholder-only variable contract is in [`.env.prod.example`](../.env.prod.example). The `app:setup` flow only initializes `.env.dev` or `.env.prod` when the selected target is absent; if it already exists, setup exits and instructs the operator to edit it manually without changing the environment file, vault, or OAuth keys.

`app:setup` quotes and escapes non-secret answers for Dotenv syntax before writing them to `.env.dev` or `.env.prod`. Passwords, passphrases, tokens, DSNs, and other secret-like values are stored with Symfony's `secrets:set` command in the selected environment vault and removed from the environment file.

## Interactive first-time setup

From a fresh checkout, the thin launcher installs Composer dependencies without running Symfony auto-scripts, then starts the Console setup. From the project root, run:

```sh
bin/setup-ciam
```

Pass `local` or `prod` as an optional positional argument (for example, `bin/setup-ciam local`) to skip the initial environment choice. Omitting the argument keeps the interactive choice; the remaining setup questions still require an interactive terminal. The launcher runs in Symfony's `dev` environment, loads `.env.dev` directly when it exists, and disables automatic dotenv loading for first-time setup, so `.env.local` cannot override the dev configuration. If the selected `.env.dev` or `.env.prod` already exists, setup refuses to continue; edit that file manually instead. For direct Console invocation on a fresh checkout, use `APP_ENV=dev APP_DEBUG=1 APP_RUNTIME_OPTIONS='{"disable_dotenv":true}' php bin/console app:setup`.

For a new environment, setup displays a table of every environment variable and its current status; secret values are masked. It prompts for unresolved required values and all supported optional values. Press Enter at an optional prompt to keep its current/template value or leave it blank. An existing environment file is rejected before these prompts.

When social settings are present, setup asks whether to configure them. Answer yes or press Enter to review each provider setting; pressing Enter at an individual optional prompt preserves its current value. Social sign-in is enabled only when that provider's `*_ENABLED` value is `1`. Answer no explicitly to skip those prompts and set every provider `*_ENABLED` flag to `0`.

Choose `local` or `prod` when prompted. Local setup copies `.env.dev.example` only when `.env.dev` is absent and generates local OAuth keys for a new environment; secret inputs are hidden and saved in the dev vault. The first vault write creates its keys if needed. The optional `IDENTITY_TERMS_POLICY_URL` and `IDENTITY_PRIVACY_POLICY_URL` keep their `https://example.invalid/terms` and `https://example.invalid/privacy` placeholders unless you configure them manually. If `.env.dev` already exists, setup stops before modifying the file, vault, or OAuth keys and instructs you to edit the file manually. After population of a new environment, the command asks whether to start the local Docker support services (database, Mailpit, and Redis); it does not start the app. A full Compose startup runs the one-shot migration service before starting the app. The local option is available only in the Symfony `dev` environment; answering no leaves Docker untouched.

The `prod` option creates `.env.prod` from the placeholder-only template with mode `600` on first run. If `.env.prod` already exists, setup stops before modifying it or the production vault and instructs you to edit the file manually. Source production values from the approved secret manager; secret-like inputs are hidden and stored in the production vault, not `.env.prod`. The first vault write creates its keys if needed; securely transfer the production decryption key to the approved secret manager and never commit it. The command refuses to build while template placeholders remain. It asks whether to validate the production Compose configuration and build the image; it never starts production services or runs migrations. Review the deployment configuration and follow the production deployment steps below before startup.

## Local development

Local Compose publishes PostgreSQL on host port `5433` by default, while the app container still uses the internal port `5432`. If host port `5433` is also occupied, change `POSTGRES_HOST_PORT` in the ignored root `.env.dev` (for example, to `5434`) and update `DATABASE_URL` in the dev vault with `APP_ENV=dev APP_DEBUG=1 APP_RUNTIME_OPTIONS='{"dotenv_path":".env.dev"}' php bin/console secrets:set --env=dev DATABASE_URL`; also update the port in `.env.test` before running host-based PHPUnit. Compose app containers continue using `database:5432`.

The root [`.env.dev.example`](../.env.dev.example) is the local development template; the root `.env.dev` is Git-ignored. Choose `local` in `app:setup` to create `.env.dev` only when absent. On first creation, setup stores `APP_SECRET`, the session-HMAC keyring, database and Redis credentials, the Defuse-compatible MFA key, the League-compatible OAuth encryption key, and the PEM signing-key passphrase in the dev vault; it creates an encrypted PEM signing-key pair. Unresolved `APP_SECRET`, session-HMAC, MFA-encryption, and OAuth-encryption values are generated automatically in the dev vault. The PEM signing-key passphrase is generated with its matching key pair; if existing PEM files are retained, setup needs their matching passphrase and cannot safely invent a replacement. If `.env.dev` already exists, setup exits before migrating secrets or modifying any existing files; edit it manually. For a new environment, setup prompts for required and optional values; press Enter at an optional prompt to keep its current/template value or leave it blank. The optional Terms and Privacy URLs keep their example placeholders unless you configure them manually. Setup protects the newly created environment file with mode `600` and does not print secret values. Do not reuse production keys.

The application and OAuth keys are separate from the Symfony vault keys. `app:setup` writes secrets with `secrets:set`, which creates the vault key pair on the first write. Verify `.env.dev` contains `APP_ENV=dev`; the public key encrypts vault values, and Symfony uses the matching private key at runtime. Preserve existing vault keys; encrypted secrets can only be decrypted with their matching private key.

For setup, use `bin/setup-ciam local` or the direct `app:setup` command above. If you confirm its optional Docker step, the database, mailer, and Redis services are already running; otherwise Compose starts them with the full stack. Before running Compose manually, load its required passwords into the current shell from the vault; command substitution captures the values without printing them. Run the command from the repository root with `--env-file .env.dev`; Compose runs the one-shot migration service and starts the app only after it succeeds:

```sh
export POSTGRES_PASSWORD="$(APP_ENV=dev APP_DEBUG=1 APP_RUNTIME_OPTIONS='{"dotenv_path":".env.dev"}' php bin/console secrets:reveal --env=dev POSTGRES_PASSWORD)"
export REDIS_PASSWORD="$(APP_ENV=dev APP_DEBUG=1 APP_RUNTIME_OPTIONS='{"dotenv_path":".env.dev"}' php bin/console secrets:reveal --env=dev REDIS_PASSWORD)"
docker compose --env-file .env.dev -f docker/dev/compose.yaml -f docker/dev/compose.override.yaml up --wait
unset POSTGRES_PASSWORD REDIS_PASSWORD
```

The IdP is at `http://localhost:8080`. Mailpit is local-only: its UI is at `http://localhost:8025` and its SMTP listener is at port `1025`; use it to inspect development mail rather than delivering mail externally. The local app waits for healthy PostgreSQL, Redis, and Mailpit services. Redis is attached only to an internal network shared with the app, has no published host port, receives its password from the dev vault through the current shell environment, and persists its AOF in the `redis_data` volume. Its stream is `async` and consumer group is `messenger`; each Docker container supplies its own consumer name. Compose `up --wait` also waits for the app health check, which checks the web endpoint and Messenger consumer. S6 supervises the consumer and restarts it if the process exits; the health check marks the app unhealthy if the consumer is absent. The project is bind-mounted at `/workspace` and exposed to the image through `/var/www/html`, so application source changes do not require a rebuild or get copied into the local image. The `migrate` one-shot service runs after PostgreSQL is healthy, and Compose starts the app only after that service succeeds. `down` preserves named data volumes; `down --volumes` deletes the local database, Redis queue data, and other named data.

## Daily organization retention sweep

Run the bounded retention sweep once per day on a single designated trusted production host. It removes at most 20 batches of 500 expired audit events per organization and 20 batches of 500 detached consent records per run; any larger backlog is handled by later runs. Install this entry in that host's root crontab for 02:15 UTC. `flock -n` prevents overlapping runs on that host, and the command reports deleted-record counts without logging account data:

```cron
CRON_TZ=UTC
15 2 * * * /usr/bin/flock -n /run/lock/identity-org-retention-sweep.lock /usr/bin/docker compose --env-file /srv/centralized-identity/.env.prod -f /srv/centralized-identity/docker/prod/compose.yaml run --rm --no-deps --entrypoint php app bin/console app:organization:retention:sweep --no-interaction >> /var/log/identity-org-retention-sweep.log 2>&1
```

Replace `/srv/centralized-identity` with the deployed project directory and ensure the cron user can access Docker, the lock file, and the log file. The cron environment must receive `SYMFONY_DECRYPTION_SECRET`, `POSTGRES_PASSWORD`, and `REDIS_PASSWORD` through the approved secret manager; use a protected wrapper rather than putting secret values in the crontab. The Compose invocation uses the production configuration and the `app:organization:retention:sweep` command.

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
docker compose -f docker/test/phpunit/compose.yaml up --build --exit-code-from phpunit
```

Compose waits for PostgreSQL readiness, prepares the schema and bootstrap data, and runs PHPUnit against a fresh `ciam_test` database stored in `tmpfs`. The `up` command returns PHPUnit's exit status. After the run, including a failed run, stop and remove the test containers and network:

```sh
docker compose -f docker/test/phpunit/compose.yaml down
```

The test bootstrap rejects non-PostgreSQL URLs and database names without the `_test` suffix. Its project mount exposes root `.env.test` to the standard `Dotenv::bootEnv()` bootstrap instead of aliasing the file as `.env`. The suite clears application data between database-backed tests while preserving migration history and the bootstrap mutex seed. The test stack has no named volumes, so its database is discarded when the stack is removed. Never target the local `identity` database or production data with host-based PHPUnit.

## CIAM introspection load test

For production rollout, run the load test against a production-sized, isolated preproduction deployment with dedicated test consumer clients and resource-server credentials. `tests/Performance/ciam-introspection.js` reads the resource list from `../ciam-demo/config/resources.json`, obtains short-lived `client_credentials` tokens, and generates a separate concurrent introspection scenario at 10 requests/second per configured resource: a 10-minute ramp followed by a 15-minute steady state. Introspection requests use a 1-second timeout and no retries; the script requires p99 introspection latency below 500 ms, HTTP/request errors below 0.1%, and zero dropped iterations for each resource.

The profile file names the consumer and per-resource credential environment variables; supply their dedicated values through the approved secret manager or ignored `.env.performance` file (the local Docker profile reads this file from `../ciam-demo`). Do not put credential values in the profile file, script, CI logs, or source control. Grant the consumer client every exact scope listed by its profile, and bind each resource-server credential to its matching API. The script refuses non-HTTPS endpoints except for its explicit loopback-only local Docker mode.

Run the k6 test using the deployment's profile file and retain the generated summary with the deployment evidence. If forecast traffic exceeds 10 requests/second for any API, repeat at twice that API's documented forecast. Do not mark the production baseline performance gate passed unless every configured resource scenario finishes without threshold failures.

To exercise bounded overload handling in preproduction, use an approved aggregate rate above the production 6,000 requests/minute IP limit. For two resource profiles, `12000` requests/minute per resource is an example; set `CIAM_SATURATION_RAMP_DURATION=30s` and `CIAM_SATURATION_HOLD_DURATION=1m` explicitly for that preproduction run. Every resource must observe at least one `429` or `503`, no overload response may claim `active: true`, and no saturation scenario may drop iterations. Never enable this phase against production; retain its summary separately from the baseline result.

The [Dockerized mock smoke test](../tests/Performance/README.md) validates only k6 wiring and overload assertions; it does not exercise CIAM. The same guide documents the isolated local live-CIAM profile used for the repository's integration completion gate: its separate Docker project owns PostgreSQL, Redis, signing keys, and an HTTPS Caddy front end, and reads generated dedicated credentials from ignored `../ciam-demo/.env.performance` files. Its `APP_ENV=performance` configuration uses a 2,400/minute IP limit and bcrypt cost 4 for synthetic random machine credentials to support saturation checks on the one-CPU runner; normal and production environments retain the 6,000/minute limit and bcrypt cost 13. Follow the runbook for local baseline/saturation parameters. A passing local run completes the repository's live integration gate, but is not production-sized preproduction capacity evidence.

## Local HTTPS conformance profile

For isolated OIDC tests that require HTTPS, layer `docker/test/conformance/compose.yaml` over `docker/dev/compose.yaml` and enable the `conformance` profile. It serves `https://idp.test:9443` with a private internal CA, proxies to the app on a dedicated Docker network, and is bound to loopback only. Generate a separate signing-key pair under `docker/dev/conformance-keys/`; never reuse production keys or copy Caddy's private CA key into production. A conformance-suite container must explicitly trust Caddy's local root certificate at `/data/caddy/pki/authorities/local/root.crt`. The profile does not change the default HTTP development setup. Use `down --volumes` only when intentionally deleting its test database and local CA data.

## Production deployment

Run the app behind a TLS-terminating reverse proxy. The app port binds to loopback and must not be exposed directly to the Internet; configure the canonical host, HTTPS forwarding, request-body limits, `TRUSTED_HOSTS`, and `TRUSTED_PROXIES` as described in [security and operations](security-deployment.md).

Review the [GeoIP and WebAuthn deployment settings](security-deployment.md#geoip-and-webauthn-configuration) before enabling either feature. GeoIP lookups disclose public client IPs to external providers before trying the committed GeoLite2 databases under `storage/app/private/geoip/`; the database files are included in the production image and are not served from the public web root.

Production Compose requires `IDENTITY_FROM_EMAIL` to be set to a verified sender address; unlike local Compose, it has no fallback.

Use the separate [production environment contract](../.env.prod.example) as a checklist of required and optional variables. It contains placeholders only and must never be loaded by Compose or deployed. `app:setup prod` stores secret-like values in the production Symfony vault and leaves non-secret Compose settings in the ignored root `.env.prod` with mode `600`. Source secret answers from the approved deployment secret manager; never reuse local development secrets. Run all production Compose commands with `--env-file .env.prod`.

Verify the ignored `.env.prod` has `APP_ENV=prod`; never use `.env.prod.example` for the vault. The first production vault write through `app:setup` or `secrets:set` creates `config/secrets/prod/prod.encrypt.public.php` and `config/secrets/prod/prod.decrypt.private.php`. Keep the public key with the deployment code; securely transfer the private key to the deployment secret manager and provide it at runtime as `SYMFONY_DECRYPTION_SECRET`. Never commit the private key or generate it inside a disposable production container. Do not regenerate an existing pair unless intentionally rotating it, because the private key is required to decrypt secrets for that environment.

### Protected API resource rollout

Add the API resource to the [CIAM scope registry](../config/packages/ciam_scope_registry.yaml) using its exact immutable resource key, audience, scope names, operation IDs, and descriptions; configure the required scope actions and grants as well. Bump the registry version according to the repository's versioning policy. Resource keys identify protected APIs; they are not OAuth client IDs or callback URLs.

Deploy the updated CIAM configuration, then synchronize the catalog. New resource rows are created inactive; synchronization updates catalog versions for existing rows without changing their active state, and disables removed resources while retaining their rows as tombstones:

```sh
docker compose --env-file .env.prod -f docker/prod/compose.yaml run --rm --no-deps --entrypoint php app bin/console app:ciam:sync-resource-applications
```

Before issuing a credential or activating the resource, deploy and configure the downstream verifier for the canonical issuer, published JWKS, registry and introspection contract, exact audience and scopes, and fail-closed validation. See [API and JWT validation](api-jwt-validation.md) and the [OIDC relying-application contract](oidc-integration.md).

From an attached interactive, trusted operator terminal, provision a resource-server credential for the exact resource key. Use `-it` so the command can verify that both stdin and stdout are attached to a TTY. This command displays the credential identifier and its secret once; the secret is hashed in the CIAM database. Copy the secret directly into the target API's secret manager, and do not capture it in command transcripts, shell tracing, CI output, logs, or source control. Do not activate the resource until the verifier is deployed and the credential is installed. Replace the sample `app_a` below with the target's exact configured resource key:

```sh
docker compose --env-file .env.prod -f docker/prod/compose.yaml run -it --rm --no-deps --entrypoint php app bin/console app:ciam:rotate-resource-server-credential app_a
```

After confirming verifier readiness and credential installation, activate the resource from an attached interactive, trusted operator terminal (`-it` is required):

```sh
docker compose --env-file .env.prod -f docker/prod/compose.yaml run -it --rm --no-deps --entrypoint php app bin/console app:ciam:activate-resource-application app_a
```

Activation succeeds only when the exact key is in the configured scope registry, its synchronized row matches the current catalog version, and it has an active, non-expired introspection credential. It enables only that resource row and records an allow-listed audit event with keyed operator-class and resource references; repeating activation is idempotent and does not add another audit entry.

The TTY check proves the command is attached to a terminal; it does not authenticate a named human operator. Restrict host access to Docker and the CIAM container console to trusted operators, and correlate the keyed operator-class audit event with the deployment platform's access records when individual attribution is required.

First-party client synchronization also requires an attached interactive terminal because initial confidential-client credentials are displayed only once. The command refuses non-TTY input/output, preventing accidental one-time secret output to automated job logs.

Before production synchronization, provide the exact full callback URI strings in the deployment-specific `config/packages/prod/ciam_first_party_clients.yaml` under `app.ciam.first_party_clients` → `app_a_web` → `redirect_uris`. Use no wildcards and HTTPS callbacks only. The checked-in base list is intentionally empty; local operators configure their actual callback list in `config/packages/ciam_first_party_clients.yaml`, with HTTP allowed only for loopback addresses. Do not guess or commit a production callback host or path.

Before enabling owner-account deletion or automatic cleanup of detached consent evidence, select an approved legal retention policy and set `LEGAL_CONSENT_RETENTION_DAYS` in the ignored `.env.prod` to an integer from `365` through `36500`. Leave it blank if no policy is approved: account deletion then fails closed, and the daily sweep skips detached-consent cleanup while continuing its audit-event retention work.

The local and production examples configure policy destinations only through `IDENTITY_TERMS_POLICY_URL` and `IDENTITY_PRIVACY_POLICY_URL`, with `https://example.invalid/terms` and `https://example.invalid/privacy` placeholders. Local setup leaves both placeholders in `.env.dev` without prompting; production requires owner-approved policy destinations in `.env.prod`. Browser signup, invitation acceptance, and social-registration completion require one combined checkbox linking to both destinations when both URLs are valid. Consent is stored with URL-derived internal identifiers, so inline content, configured identifiers, and versions are not required. `/terms` and `/privacy` redirect to their validated configured destinations, or show an unavailable placeholder when a destination is missing or invalid.

Production must not use the local initializer or local root `.env`. Provision production values into the separate ignored root `.env.prod` from deployment secrets, restrict its permissions, and use `--env-file .env.prod` for every production Compose command. Required values are `APP_SECRET`, `IDP_MFA_ENCRYPTION_KEY`, `DATABASE_URL`, `MAILER_DSN`, `OAUTH_ENCRYPTION_KEY`, `OAUTH_PASSPHRASE`, `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `IDENTITY_PUBLIC_BASE_URL`, `TRUSTED_HOSTS`, `TRUSTED_PROXIES`, `OAUTH_PRIVATE_KEY_FILE`, and `OAUTH_PUBLIC_KEY_FILE`. Inject `REDIS_PASSWORD` directly from the deployment secret manager; use exactly 64 lowercase hexadecimal characters so it can safely be embedded in Symfony's Redis DSN. Compose mounts the value as `/run/secrets/redis_password` for Redis and the app. Symfony reads the secret file and builds the DSN `redis://:<password>@redis:6379/async/messenger`; the stream and consumer group are explicitly named, and the worker uses its unique container `HOSTNAME` as its consumer name. Do not set a separate production `MESSENGER_TRANSPORT_DSN` or put Redis credentials in a committed file. The application encryption and mail settings are provided through the Compose environment; Compose mounts `POSTGRES_PASSWORD` into PostgreSQL as a secret file, and mounts the OAuth PEM files specified by the two `*_FILE` host paths as app secrets. Keep private keys restricted to the deployment operator. Mailpit is not included in production; `MAILER_DSN` must point to the production mail service. The database URL must use the Compose hostname `database` and credentials matching the configured PostgreSQL user, database, and password. Redis has no published port, is reachable only from the app on a dedicated internal network, and is configured with AOF persistence, `noeviction`, and 256 MiB maximum data memory (384 MiB container limit). Its named data volume survives container replacement but is not a substitute for an independently stored backup. Each app replica runs one Messenger consumer under S6, so scale replicas with queue-consumer concurrency in mind; S6 restarts an exited consumer and the app health check requires it to be present.

Before running these commands, have the approved secret manager provide `POSTGRES_PASSWORD`, `REDIS_PASSWORD`, and `SYMFONY_DECRYPTION_SECRET` to the current process environment. Do not copy secret values into `.env.prod`, the crontab, or command logs; keep shell tracing disabled.

With those values injected, build the image and start the full stack. Compose runs the one-shot migration service after PostgreSQL is healthy, then starts the app only after the migration succeeds and Redis is healthy:

```sh
docker compose --env-file .env.prod -f docker/prod/compose.yaml build --pull
docker compose --env-file .env.prod -f docker/prod/compose.yaml up -d --wait
unset POSTGRES_PASSWORD REDIS_PASSWORD SYMFONY_DECRYPTION_SECRET
```

Compose health checks cover PostgreSQL and Redis readiness plus the app web endpoint and Messenger consumer. Redis writes use AOF with `appendfsync everysec`; monitor Redis memory, stream depth, pending messages, and the Doctrine failed transport. Redis uses `noeviction`, so a full memory limit rejects new writes rather than evicting queued messages; resolve capacity or consumer failures before retrying producers. To recover after a Redis outage, check `docker compose --env-file .env.prod -f docker/prod/compose.yaml ps` and service logs, confirm Redis is healthy, and allow the supervised consumer to reconnect or restart. Preserve `redis_data` during service recreation and use the approved Redis backup/recovery procedure for data loss; `down --volumes` deletes queued data and must not be used for routine recovery. Failed messages are in Doctrine and can be inspected with `php bin/console messenger:failed:show` and selectively retried with `php bin/console messenger:failed:retry <id>`. To rotate the Redis password, update the secret-manager value and recreate Redis and app together so both read the same credential; keep the volume. To upgrade pinned images, select an intended ServerSideUp release tag, inspect its OCI index digest, update the tag and digest together in `docker/prod/Dockerfile`, and align `docker/dev/Dockerfile` with the PHP release; build and validate in non-production first. Redis is pinned to `redis:8.2.13-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3`; verify the upstream index digest when updating it. The production runtime pins Debian `login.defs` and `passwd` to `1:4.17.5-0+deb13u1`. Its Dockerfile-specific ignore file excludes root `/.tmp-*`, `/tmp/`, `docker/dev/keys`, and `docker/dev/conformance-keys` (along with `.env`, vendor, and other local/build artifacts); never copy local signing or conformance keys into production images. Never include temporary validation artifacts such as local conformance caches or browser artifacts in the runtime build context. When updating the pinned PHP base or Debian security packages, review the exact package candidate, then rebuild and scan the production image. Keep a versioned app image and verified database and Redis backups available for updates. Assess schema compatibility before applying migrations; for an application rollback, redeploy the previous compatible image with `docker compose --env-file .env.prod -f docker/prod/compose.yaml up -d --no-build` after setting `IDP_APP_IMAGE` to that image. Handle database recovery only through the approved recovery procedure, and never remove the production PostgreSQL volume as part of an app rollback.
