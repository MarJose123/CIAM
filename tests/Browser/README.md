# Isolated account browser tests

Run the Dockerized browser suite from the project root with:

```sh
sh tests/Browser/run.sh
```

By default, the runner executes all six specs in order: `account-portal`, `idle-reauth`, `isolated-stack`, `organization-signup`, `mfa-enabled-portal`, and `account-features`. Set `BROWSER_TEST_SPEC` to one of those names to run only that spec, and optionally set `BROWSER_TEST_GREP` to a Playwright title pattern to select a test within it:

```sh
BROWSER_TEST_SPEC=account-features sh tests/Browser/run.sh
BROWSER_TEST_SPEC=account-features BROWSER_TEST_GREP='keeps profile' sh tests/Browser/run.sh
```

`BROWSER_TEST_GREP` requires `BROWSER_TEST_SPEC`; an unsupported spec name or a non-empty grep without a spec exits with usage status `64` before Docker starts.

Docker Compose builds a test-only Symfony image and the pinned `mcr.microsoft.com/playwright:v1.59.0-noble` runner. Playwright and Chromium stay in that runner; no root package manifest, lockfile, host browser, or host Playwright installation is used. The application image is built from source with environment files, local keys, and production runtime configuration excluded. The app uses a deterministic test-only v1 account-session HMAC key; GeoIP token and local database paths are explicitly empty.

The runner creates a unique Compose project and isolated PostgreSQL volume, waits for database and application health, migrates the test schema, and creates disposable accounts for the default organization plus a separate owner/member organization. The browser specs cover sign-in, portal navigation, profile and preferences, security and session states, organization access, retention preview/confirmation, and transfer confirmation. The last spec performs retention and ownership changes only in the separate disposable organization. Cleanup destroys the project and volumes on success, failure, or interruption.

Playwright UI Mode can be launched with `npx playwright test --ui` from `tests/Browser` for interactive test selection and watch mode. The default `http://app` base URL is intended for the Docker network; host-run UI Mode needs a test app URL reachable from the host, configured with `PLAYWRIGHT_BASE_URL`.

The browser can reach only the app service on an internal network; the app and database use a separate internal network. No ports, production secrets, Docker socket, external provider credentials, or GeoIP data are mounted. `fixtures/deterministic-fixtures.json` supplies captured-only SMS, documentation-only manual IP addresses, a private photo directory, a linked-provider freshness fixture, and an empty external-services list. The suite does not deliver SMS/email, use GeoIP credentials, or exercise hardware WebAuthn; profile-photo upload is conditional on the isolated image processing and browser PNG decoder being available. Security rules use deny-only documentation/test values and never enable an allowlist that could lock out the test account.