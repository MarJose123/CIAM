#!/bin/sh
set -eu

browser_test_spec=${BROWSER_TEST_SPEC:-}
browser_test_grep=${BROWSER_TEST_GREP:-}

usage() {
    printf '%s\n' 'Usage: BROWSER_TEST_SPEC=<account-portal|idle-reauth|isolated-stack|organization-signup|mfa-enabled-portal|account-features> [BROWSER_TEST_GREP=<title>] sh tests/Browser/run.sh' >&2
    exit 64
}

case "$browser_test_spec" in
    ''|account-portal|idle-reauth|isolated-stack|organization-signup|mfa-enabled-portal|account-features) ;;
    *) usage ;;
esac

if [ -n "$browser_test_grep" ] && [ -z "$browser_test_spec" ]; then
    usage
fi

project_root="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
cd "$project_root"

project="ciam-browser-test-$(date +%s)-$$"
export BROWSER_TEST_ADMIN_EMAIL="browser-admin-${project}@example.test"
export BROWSER_TEST_ADMIN_PASSWORD='browser-test-only-password-79!'
export BROWSER_TEST_ROLE_ONLY_EMAIL="browser-role-only-${project}@example.test"
export BROWSER_TEST_ROLE_ONLY_PASSWORD="browser-test-only-$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
export BROWSER_TEST_OUTSIDE_OWNER_EMAIL="browser-outside-owner-${project}@example.test"
export BROWSER_TEST_OUTSIDE_MEMBER_EMAIL="browser-outside-member-${project}@example.test"
export BROWSER_TEST_OUTSIDE_OWNER_PASSWORD="browser-test-only-$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
export BROWSER_TEST_OUTSIDE_MEMBER_PASSWORD="browser-test-only-$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"

compose() {
    docker compose --env-file /dev/null --project-name "$project" --file docker/local/compose.browser-test.yaml "$@"
}

run_browser_spec() {
    spec=$1

    if [ "$first_spec" -eq 0 ]; then
        compose down --volumes --remove-orphans
    fi
    first_spec=0

    compose up --detach --wait database app
    compose exec -T app php bin/console doctrine:migrations:migrate --no-interaction 'App\Migrations\Version20261221115800'
    compose run --rm --no-deps --entrypoint php app tests/Browser/fixtures/account.php bootstrap
    compose exec -T app php bin/console doctrine:migrations:migrate --no-interaction
    compose run --rm --no-deps --entrypoint php app tests/Browser/fixtures/account.php create

    if [ -n "$browser_test_grep" ] && [ "$spec" = "$browser_test_spec" ]; then
        compose run --rm browser npm test -- "tests/$spec.spec.ts" --grep "$browser_test_grep"
    else
        compose run --rm browser npm test -- "tests/$spec.spec.ts"
    fi
}

cleanup() {
    status=$?
    trap - EXIT INT TERM
    if [ "$status" -ne 0 ]; then
        compose logs --no-color app || true
    fi
    compose run --rm --no-deps --entrypoint php app tests/Browser/fixtures/account.php cleanup >/dev/null 2>&1 || true
    compose down --volumes --remove-orphans || status=1
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

compose build app
compose build browser
first_spec=1

if [ -n "$browser_test_spec" ]; then
    run_browser_spec "$browser_test_spec"
else
    run_browser_spec account-portal
    run_browser_spec idle-reauth
    run_browser_spec isolated-stack
    run_browser_spec organization-signup
    run_browser_spec mfa-enabled-portal
    run_browser_spec account-features
fi