# Dockerized k6 saturation smoke test

This test runs one k6 saturation scenario for each entry in the mock resource-profile list against a disposable local mock. The mock simulates client-credentials token issuance and then returns `429` after a small number of valid introspection requests, so the test exercises the overload assertions quickly. All containers share an internal Docker network; no ports are published and no request is sent to CIAM or an external endpoint.

Run the k6 configuration inspection and the smoke test from the repository root:

```sh
docker compose -f docker/test/performance/compose.mock.yaml run --rm --no-deps k6 inspect --include-system-env-vars /scripts/ciam-introspection.js
docker compose -f docker/test/performance/compose.mock.yaml up --build --abort-on-container-exit --exit-code-from k6
docker compose -f docker/test/performance/compose.mock.yaml down --remove-orphans
```

The smoke profile disables the 25-minute baseline, uses a five-second ramp and ten-second hold, and drives each configured simulated API above 6,000 requests per minute. Its pass criteria are the same saturation checks as the main script: each profile observes overload, no overload response reports `active: true`, no unexpected response is seen, and no iterations are dropped. The self-signed TLS verification bypass is confined to this private mock-only Compose network.

This smoke test validates k6 scenario wiring and response assertions only. It does **not** test CIAM, its rate limiters, PostgreSQL/Redis behavior, production latency/capacity, or the preproduction load-test gate.

## Local live-CIAM profile

Use this opt-in profile to measure the actual CIAM token and introspection endpoints using resource profiles from `../ciam-demo/config/resources.json`. It starts a separate Compose project with its own PostgreSQL, Redis, signing keys, application volume, and internal network; it never attaches to the normal developer database or loads the repository's host `.env` files. Caddy serves the isolated app over HTTPS at `https://idp.test:9443`; k6 runs inside the isolated network and trusts Caddy's internal root CA. The demo's mock API is not the measured target.

Create the random, test-only Compose secrets file once. The helper uses exclusive file creation, sets mode `0600`, confirms the path is ignored, and prints no secret values; it refuses to overwrite an existing demo environment file.

```sh
php tests/Performance/create-local-env.php
```

From the repository root, build and start only this isolated app and its dependencies, then provision random local demo/load credentials through the guarded `performance`-environment command. Compose runs the one-shot Doctrine migration after PostgreSQL and signing-key initialization succeed and starts the app only after the migration completes successfully. With Docker allocated one CPU, that isolated environment uses bcrypt's minimum cost 4 only for random machine-only sandbox credentials so the rate-limit behavior can be exercised; normal and production environments retain cost 13. These local results are not production hash-cost or capacity evidence. The command refuses to run unless the isolated issuer, database host/name, and explicit sandbox flag match; it uses the standard client/resource services and writes the demo `.env` files with mode `0600` without displaying secrets.

```sh
docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml build
docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml up -d app
docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml exec -t app php bin/console app:ciam:provision-performance-sandbox
docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml up -d caddy
```

### Fast feedback profile

For routine integration checks, shorten only the baseline stages while keeping the per-resource target at 10 requests/second. This runs for about 25 seconds plus container startup, obtains test tokens from CIAM, and exercises live introspection for every configured resource; it is a quick regression check, not load-test evidence and does not replace the full gate.

```sh
CIAM_BASELINE_RAMP_DURATION=5s CIAM_BASELINE_HOLD_DURATION=20s docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml --profile performance run --rm k6
```

For a one-request connectivity check per resource, run the existing smoke profile:

```sh
CIAM_RUN_BASELINE=false CIAM_RUN_SMOKE=true docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml --profile performance run --rm k6
```

Inspect the configured test with no HTTP requests, then run the full 25-minute baseline: ramp from 1 request/second to 10 requests/second per catalog resource over 10 minutes, then hold at 10 requests/second for 15 minutes. Require p99 below 500 ms, HTTP 5xx below 0.1%, and zero dropped iterations. These defaults are retained in Compose; the duration overrides above are for fast feedback only.

```sh
docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml --profile performance run --rm k6 inspect --include-system-env-vars /scripts/ciam-introspection.js
docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml --profile performance run --rm k6
```

Run saturation separately above the performance environment's shared 2,400 requests/minute per-IP limit. This lower limit is confined to `APP_ENV=performance` because the runner has one CPU; production and normal local environments retain 6,000/minute. The configured target is per resource profile, so choose a value whose aggregate across all profiles exceeds 2,400; for the two current profiles, use 1,800 requests/minute each (3,600 total) with the default 5-second ramp and two-minute hold. The longer hold covers a full fixed-window interval regardless of its start time. The harness rejects a target that does not cross the aggregate limit. Pass conditions require every profile to observe an explicit `429`/`503`, no overloaded response to report `active: true`, no unexpected responses, and zero dropped iterations.

```sh
CIAM_RUN_BASELINE=false CIAM_SATURATION_TARGET_PER_MINUTE=1800 docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml --profile performance run --rm k6
```

Keep the generated `.env`, `.env.performance`, and `.env.performance.compose` files private and never commit or paste their contents. The synthetic user/client/resource secrets are dedicated to this disposable project; CIAM client and resource secrets are stored as hashes in the isolated database. `../ciam-demo/.env` is configured for the first-party OIDC login and consumer/API sample, while k6 reads only the separate `.env.performance` load credentials. Adding a resource profile requires updating the demo's config and its ignored performance credentials, not k6 selection logic.

For browser use of the demo, install the Caddy local root certificate into the local trust store and resolve `idp.test` to `127.0.0.1`; do not disable certificate verification. The local browser callback remains exactly `http://localhost:3000/auth/callback`. These host trust changes are optional and are not needed for the k6 run.

After saving the k6 summaries and checking every configured resource, stop the isolated containers without deleting volumes:

```sh
docker compose --env-file ../ciam-demo/.env.performance.compose -f docker/test/performance/compose.yaml down
```

This is genuine HTTPS traffic to the CIAM implementation and its separate PostgreSQL/Redis services, so it can satisfy this project's revised local integration gate if all required thresholds pass. The results describe this local development instance and machine only; they are not preproduction capacity evidence and do not establish production-sized capacity, which still requires the separate approved preproduction run described in [deployment documentation](../../wiki/deployment.md#ciam-introspection-load-test).
