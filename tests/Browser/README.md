# Isolated account browser tests

Run the Dockerized browser suite from the project root with:

```sh
sh tests/Browser/run.sh
```

By default, the runner executes all seven specs in order: `account-portal`, `idle-reauth`, `isolated-stack`, `organization-signup`, `mfa-enabled-portal`, `account-features`, and `ownership-transfer`. Set `BROWSER_TEST_SPEC` to one of those names to run only that spec, and optionally set `BROWSER_TEST_GREP` to a Playwright title pattern to select a test within it:

```sh
BROWSER_TEST_SPEC=account-features sh tests/Browser/run.sh
BROWSER_TEST_SPEC=account-features BROWSER_TEST_GREP='keeps profile' sh tests/Browser/run.sh
```

`BROWSER_TEST_GREP` requires `BROWSER_TEST_SPEC`; an unsupported spec name or a non-empty grep without a spec exits with usage status `64` before Docker starts.

Docker Compose builds a test-only Symfony image and the pinned `mcr.microsoft.com/playwright:v1.59.0-noble` runner. Playwright and Chromium stay in that runner; no root package manifest, lockfile, host browser, or host Playwright installation is used. The application image is built from source with environment files, local keys, and production runtime configuration excluded. The app uses a deterministic test-only v1 account-session HMAC key; GeoIP token and local database paths are explicitly empty.

The runner creates a unique Compose project and isolated PostgreSQL volume. Before the app becomes healthy, a one-shot setup job migrates through `App\Migrations\Version20261221115800`, bootstraps the disposable super-admin, applies the remaining migrations, and creates the other fixture accounts. This order is required because a later migration expects exactly one valid `ROLE_SUPER_ADMIN`; the app and browser wait for the full setup job to succeed. The browser specs cover sign-in, portal navigation, profile and preferences, security and session states, organization access, and retention preview/confirmation. The separate ownership-transfer spec performs ownership changes only in its disposable organization. Cleanup destroys the project and volumes on success, failure, or interruption.

Start the persistent Dockerized Playwright UI Mode workflow from the project root with `sh tests/Browser/ui.sh up`, then open `http://127.0.0.1:9323`. It starts the isolated app, database, and UI runner without running the one-shot suite. Start or reconnect the `playwright` MCP server from `.junie/mcp/mcp.json` after the UI stack is up; the server runs over stdio in Docker on the internal browser network. Stop and restart the stack with `sh tests/Browser/ui.sh stop` and `sh tests/Browser/ui.sh up`; stopping preserves the database and generated credentials under the ignored `tmp/` directory. To remove the UI stack, its disposable database volume, and generated credentials, run `sh tests/Browser/ui.sh destroy --confirm`.

The browser can reach only the app service on an internal network; the app and database use a separate internal network. The optional UI profile publishes only the Playwright dashboard on `127.0.0.1:9323`; the app, database, and MCP server have no host port. No production secrets, Docker socket, external provider credentials, or GeoIP data are mounted. `fixtures/deterministic-fixtures.json` supplies captured-only SMS, documentation-only manual IP addresses, a private photo directory, a linked-provider freshness fixture, and an empty external-services list. The suite does not deliver SMS/email, use GeoIP credentials, or exercise hardware WebAuthn; profile-photo upload is conditional on the isolated image processing and browser PNG decoder being available. Security rules use deny-only documentation/test values and never enable an allowlist that could lock out the test account.
