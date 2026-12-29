#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
temporary_directory="$(mktemp -d)"
trap 'rm -rf "$temporary_directory"' EXIT
mkdir -p "$temporary_directory/bin"

cat > "$temporary_directory/bin/composer" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf 'composer cwd=%s\ncomposer args=%s\n' "$PWD" "$*" >> "$SETUP_LOG"
exit "${MOCK_COMPOSER_EXIT:-0}"
MOCK
cat > "$temporary_directory/bin/php" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf 'php cwd=%s\nphp args=%s\n' "$PWD" "$*" >> "$SETUP_LOG"
MOCK
chmod +x "$temporary_directory/bin/composer" "$temporary_directory/bin/php"

log_file="$temporary_directory/commands.log"
PATH="$temporary_directory/bin:$PATH" SETUP_LOG="$log_file" "$project_dir/bin/setup-ciam" local
expected="composer cwd=$project_dir
composer args=install --no-interaction --prefer-dist --no-progress --no-scripts
php cwd=$project_dir
php args=bin/console app:setup local"
actual="$(< "$log_file")"
if [[ "$actual" != "$expected" ]]; then
    printf 'Unexpected launcher command sequence:\n%s\n' "$actual" >&2
    exit 1
fi

: > "$log_file"
if PATH="$temporary_directory/bin:$PATH" SETUP_LOG="$log_file" MOCK_COMPOSER_EXIT=7 "$project_dir/bin/setup-ciam" prod >/dev/null 2>&1; then
    printf 'Launcher succeeded despite Composer failure.\n' >&2
    exit 1
fi
actual="$(< "$log_file")"
if [[ "$actual" != "composer cwd=$project_dir
composer args=install --no-interaction --prefer-dist --no-progress --no-scripts" ]]; then
    printf 'Launcher did not stop after Composer failure:\n%s\n' "$actual" >&2
    exit 1
fi

printf 'Setup launcher tests passed.\n'

fixture_directory="$temporary_directory/fixture"
fixture_bin="$temporary_directory/fixture-bin"
docker_log="$temporary_directory/docker.log"
mkdir -p "$fixture_directory/bin" "$fixture_directory/config/packages/dev" "$fixture_directory/src/Command" "$fixture_directory/vendor" "$fixture_bin"
printf '{}\n' > "$fixture_directory/composer.json"
cp "$project_dir/src/Command/SetupCiamCommand.php" "$fixture_directory/src/Command/SetupCiamCommand.php"
cp "$project_dir/bin/console" "$project_dir/bin/setup-ciam" "$fixture_directory/bin/"
cp "$project_dir/.env.dev.example" "$fixture_directory/.env.dev.example"
printf 'APP_ENV=dev\nAPP_DEBUG=1\nAPP_SECRET=fixture-bootstrap-secret\n' > "$fixture_directory/.env"
chmod +x "$fixture_directory/bin/setup-ciam"

cat > "$fixture_directory/src/Kernel.php" <<'PHP'
<?php

declare(strict_types=1);

namespace App;

use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel as BaseKernel;

final class Kernel extends BaseKernel
{
    use MicroKernelTrait;

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->import('../config/packages/*.yaml');
        $container->import('../config/packages/'.$this->environment.'/*.yaml');
        $container->import('../config/services.yaml');
    }
}
PHP
cat > "$fixture_directory/config/bundles.php" <<'PHP'
<?php

return [Symfony\Bundle\FrameworkBundle\FrameworkBundle::class => ['all' => true]];
PHP
cat > "$fixture_directory/config/packages/framework.yaml" <<'YAML'
framework:
    secret: '%env(APP_SECRET)%'
    secrets:
        decryption_env_var: null
YAML
cat > "$fixture_directory/config/services.yaml" <<'YAML'
services:
    App\Command\SetupCiamCommand:
        autowire: true
        tags:
            - { name: console.command, command: app:setup }
YAML
: > "$fixture_directory/config/routes.yaml"

for dependency in "$project_dir"/vendor/*; do
    dependency_name="${dependency##*/}"
    case "$dependency_name" in
        composer|autoload.php|autoload_runtime.php)
            continue
            ;;
    esac
    ln -s "$dependency" "$fixture_directory/vendor/$dependency_name"
done
cp -R "$project_dir/vendor/composer" "$fixture_directory/vendor/composer"
cp "$project_dir/vendor/autoload.php" "$project_dir/vendor/autoload_runtime.php" "$fixture_directory/vendor/"
fixture_kernel_directory="$(cd "$fixture_directory" && APP_ENV=dev APP_DEBUG=1 php -r 'require "vendor/autoload.php"; echo (new App\Kernel("dev", true))->getProjectDir();')"
if [[ "$fixture_kernel_directory" != "$(cd "$fixture_directory" && pwd -P)" ]] || [[ ! -r "$fixture_directory/.env.dev.example" ]]; then
    printf 'The isolated Symfony fixture root mismatch: kernel=%s fixture=%s template-readable=%s\n' \
        "$fixture_kernel_directory" "$(cd "$fixture_directory" && pwd -P)" "$( [[ -r "$fixture_directory/.env.dev.example" ]] && printf yes || printf no )" >&2
    exit 1
fi

cat > "$fixture_bin/composer" <<'MOCK'
#!/usr/bin/env bash
exit 0
MOCK
cat > "$fixture_bin/docker" <<'MOCK'
#!/usr/bin/env bash
printf 'Docker was invoked\n' >> "$SETUP_DOCKER_LOG"
exit 1
MOCK
chmod +x "$fixture_bin/composer" "$fixture_bin/docker"

run_setup() {
    local responses="$1"
    if ! setup_output=$(printf '%s' "$responses" | PATH="$fixture_bin:$PATH" SETUP_DOCKER_LOG="$docker_log" APP_ENV=dev APP_DEBUG=1 APP_SECRET=fixture-bootstrap-secret "$fixture_directory/bin/setup-ciam" local 2>&1); then
        printf 'Isolated app:setup failed:\n%s\n' "$setup_output" >&2
        return 1
    fi
    if [[ "$setup_output" == *'Enter required value for APP_SECRET'* ]]; then
        printf 'app:setup prompted for APP_SECRET:\n%s\n' "$setup_output" >&2
        return 1
    fi
    if [[ "$setup_output" != *'Local environment is ready.'* ]]; then
        printf 'app:setup did not complete successfully:\n%s\n' "$setup_output" >&2
        return 1
    fi
}

read_app_secret() {
    (cd "$fixture_directory" && APP_ENV=dev APP_DEBUG=1 APP_SECRET= php bin/console secrets:reveal --env=dev APP_SECRET 2>&1)
}

setup_responses="$(printf '\n%.0s' {1..100}; printf 'no')"
run_setup "$setup_responses"
app_secret="$(read_app_secret)"
if [[ ! "$app_secret" =~ ^[a-f0-9]{64}$ ]] || [[ "$app_secret" == *'APP_SECRET='* ]] || [[ -e "$docker_log" ]]; then
    if [[ "$app_secret" == 'fixture-bootstrap-secret' ]]; then
        secret_result='bootstrap-fallback'
    elif [[ "$app_secret" =~ ^[a-f0-9]{64}$ ]]; then
        secret_result='generated'
    else
        secret_result='unexpected-output'
    fi
    printf 'Fresh setup verification failed: secret-result=%s docker-invoked=%s.\n' "$secret_result" "$( [[ -e "$docker_log" ]] && printf yes || printf no )" >&2
    exit 1
fi

for app_secret_placeholder in null generate-with-app-setup ''; do
    printf '\nAPP_SECRET=%s\n' "$app_secret_placeholder" >> "$fixture_directory/.env.dev"
    run_setup "$setup_responses"
    if [[ "$(read_app_secret)" != "$app_secret" ]] || [[ -e "$docker_log" ]]; then
        printf 'Setup did not preserve the dev vault APP_SECRET for placeholder %q.\n' "$app_secret_placeholder" >&2
        exit 1
    fi
done

printf 'Isolated app:setup APP_SECRET integration tests passed.\n'