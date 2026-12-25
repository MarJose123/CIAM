<?php

declare(strict_types=1);

namespace App\Tests\Unit\Configuration;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;

final class ComposeConfigurationTest extends TestCase
{
    public function testLocalAndProductionEnvironmentExamplesHaveSeparateContracts(): void
    {
        $root = dirname(__DIR__, 3);
        $localExample = (string) file_get_contents($root.'/.env.local.example');
        $productionExample = (string) file_get_contents($root.'/.env.prod.example');
        $gitignore = (string) file_get_contents($root.'/.gitignore');

        foreach ([
            'APP_SECRET=replace-',
            'DATABASE_URL=',
            'POSTGRES_HOST_PORT=5433',
            'IDENTITY_FROM_EMAIL=no-reply@example.test',
            'IDENTITY_TERMS_POLICY_URL=https://example.invalid/terms',
            'IDENTITY_PRIVACY_POLICY_URL=https://example.invalid/privacy',
            'IDP_MFA_ENCRYPTION_KEY=generate-',
            'MAILER_DSN=',
            'OIDC_API_AUDIENCE=urn:centralized-identity:api',
            'OIDC_CORS_ORIGINS=[]',
            'OIDC_PREVIOUS_PUBLIC_KEYS=[]',
            'REDIS_PASSWORD=local-development-only',
            'MESSENGER_TRANSPORT_DSN=redis://:local-development-only@redis:6379/async/messenger',
            'OAUTH_ENCRYPTION_KEY=generate-',
            'OAUTH_PASSPHRASE=',
        ] as $setting) {
            self::assertStringContainsString($setting, $localExample);
        }

        foreach ([
            'APP_SECRET=<inject-from-secret-manager>',
            'DATABASE_URL=postgresql://<db-user>:<db-password>@<db-host>:5432/identity?serverVersion=16&charset=utf8',
            'IDENTITY_FROM_EMAIL=<verified-sender-address>',
            'IDENTITY_PUBLIC_BASE_URL=https://<public-idp-host>',
            'IDENTITY_TERMS_POLICY_URL=https://example.invalid/terms',
            'IDENTITY_PRIVACY_POLICY_URL=https://example.invalid/privacy',
            'IDP_MFA_ENCRYPTION_KEY=<inject-from-secret-manager>',
            'MAILER_DSN=<inject-from-secret-manager>',
            'OIDC_API_AUDIENCE=urn:centralized-identity:api',
            'OIDC_CORS_ORIGINS=[]',
            'OIDC_PREVIOUS_PUBLIC_KEYS=[]',
            'REDIS_PASSWORD=<inject-from-secret-manager>',
            'OAUTH_ENCRYPTION_KEY=<inject-from-secret-manager>',
            'OAUTH_PASSPHRASE=<inject-from-secret-manager>',
            'OAUTH_PRIVATE_KEY_FILE=<mounted-private-key-path>',
            'OAUTH_PUBLIC_KEY_FILE=<mounted-public-key-path>',
            'SOCIAL_GOOGLE_ENABLED=0',
            'SOCIAL_GOOGLE_CLIENT_ID=',
            'SOCIAL_GOOGLE_CLIENT_SECRET=',
            'SOCIAL_FACEBOOK_ENABLED=0',
            'SOCIAL_FACEBOOK_CLIENT_ID=',
            'SOCIAL_FACEBOOK_CLIENT_SECRET=',
            'SOCIAL_FACEBOOK_GRAPH_API_VERSION=',
            'SOCIAL_GITHUB_ENABLED=0',
            'SOCIAL_GITHUB_CLIENT_ID=',
            'SOCIAL_GITHUB_CLIENT_SECRET=',
            'SOCIAL_MICROSOFT_ENABLED=0',
            'SOCIAL_MICROSOFT_CLIENT_ID=',
            'SOCIAL_MICROSOFT_CLIENT_SECRET=',
            'SOCIAL_MICROSOFT_TENANT=',
            'POSTGRES_PASSWORD=<inject-from-secret-manager>',
            'POSTGRES_DB=identity',
            'POSTGRES_USER=identity',
            'TRUSTED_HOSTS=<anchored-public-host-pattern>',
            'TRUSTED_PROXIES=<exact-reverse-proxy-address-or-CIDR>',
            'IDP_APP_IMAGE=<versioned-application-image>',
            'IDP_HTTP_PORT=8080',
        ] as $setting) {
            self::assertStringContainsString($setting, $productionExample);
        }

        self::assertStringNotContainsString('Production-only reference contract', $localExample);
        self::assertStringNotContainsString('POSTGRES_PASSWORD=', $localExample);
        self::assertStringNotContainsString('OAUTH_PRIVATE_KEY_FILE=', $localExample);
        self::assertStringContainsString('app:dev:env:init', $localExample);
        self::assertStringContainsString('production Compose with --env-file .env.prod', $productionExample);
        self::assertFileDoesNotExist($root.'/docker/production/.env.example');
        self::assertStringContainsString("/.env\n", $gitignore);
        self::assertStringContainsString("/.env.prod\n", $gitignore);
        self::assertStringContainsString("!/.env.local.example\n", $gitignore);
        self::assertStringContainsString("/docker/local/.env\n", $gitignore);
        self::assertStringContainsString("/docker/production/.env\n", $gitignore);
        self::assertStringContainsString('/docker/local/runtime.env', $gitignore);

        $productionCompose = $this->stringKeyed(Yaml::parseFile($root.'/docker/production/compose.yaml'));
        self::assertArrayNotHasKey('env_file', $productionCompose);
        $composeContents = (string) file_get_contents($root.'/docker/production/compose.yaml');
        self::assertStringNotContainsString('.env.example', $composeContents);
        self::assertStringNotContainsString('.env.prod.example', $composeContents);
        self::assertStringNotContainsString('.env.prod', $composeContents);
    }

    public function testOidcAndSenderSettingsAreForwardedByLocalAndProductionCompose(): void
    {
        $root = dirname(__DIR__, 3);
        $expected = [
            'IDENTITY_FROM_EMAIL' => [
                '${IDENTITY_FROM_EMAIL:-no-reply@example.test}',
                '${IDENTITY_FROM_EMAIL:?Set IDENTITY_FROM_EMAIL to a verified sender address}',
            ],
            'IDENTITY_TERMS_POLICY_URL' => [
                '${IDENTITY_TERMS_POLICY_URL:-https://example.invalid/terms}',
                '${IDENTITY_TERMS_POLICY_URL:?Set the approved Terms policy URL}',
            ],
            'IDENTITY_PRIVACY_POLICY_URL' => [
                '${IDENTITY_PRIVACY_POLICY_URL:-https://example.invalid/privacy}',
                '${IDENTITY_PRIVACY_POLICY_URL:?Set the approved Privacy policy URL}',
            ],
            'OIDC_API_AUDIENCE' => [
                '${OIDC_API_AUDIENCE:-urn:centralized-identity:api}',
                '${OIDC_API_AUDIENCE:-urn:centralized-identity:api}',
            ],
            'OIDC_CORS_ORIGINS' => ['${OIDC_CORS_ORIGINS:-[]}', '${OIDC_CORS_ORIGINS:-[]}'],
            'OIDC_PREVIOUS_PUBLIC_KEYS' => ['${OIDC_PREVIOUS_PUBLIC_KEYS:-[]}', '${OIDC_PREVIOUS_PUBLIC_KEYS:-[]}'],
        ];

        foreach (['local', 'production'] as $index => $environment) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $appEnvironment = $this->stringKeyed($compose['x-app-environment'] ?? null);

            foreach ($expected as $setting => $values) {
                self::assertSame($values[$index], $appEnvironment[$setting] ?? null, $environment.' '.$setting);
            }
        }
    }

    public function testSessionTrackingKeysAreForwardedByLocalAndProductionCompose(): void
    {
        $root = dirname(__DIR__, 3);
        $expected = [
            'ACCOUNT_SESSION_HMAC_KEYS' => [
                '${ACCOUNT_SESSION_HMAC_KEYS:?Set ACCOUNT_SESSION_HMAC_KEYS in root .env}',
                '${ACCOUNT_SESSION_HMAC_KEYS:?Inject ACCOUNT_SESSION_HMAC_KEYS from the deployment secret manager}',
            ],
            'ACCOUNT_SESSION_HMAC_ACTIVE_VERSION' => [
                '${ACCOUNT_SESSION_HMAC_ACTIVE_VERSION:?Set ACCOUNT_SESSION_HMAC_ACTIVE_VERSION in root .env}',
                '${ACCOUNT_SESSION_HMAC_ACTIVE_VERSION:?Inject ACCOUNT_SESSION_HMAC_ACTIVE_VERSION from the deployment secret manager}',
            ],
        ];

        foreach (['local', 'production'] as $index => $environment) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $appEnvironment = $this->stringKeyed($compose['x-app-environment'] ?? null);

            foreach ($expected as $setting => $values) {
                self::assertSame($values[$index], $appEnvironment[$setting] ?? null, $environment.' '.$setting);
            }
        }
    }

    public function testLegalPolicyUrlsAreInjectedFromEnvironment(): void
    {
        $root = dirname(__DIR__, 3);
        $config = $this->stringKeyed(Yaml::parseFile($root.'/config/services.yaml'));
        $services = $this->stringKeyed($config['services'] ?? null);
        $policyConfiguration = $this->stringKeyed($services['App\\Identity\\LegalPolicyConfiguration'] ?? null);
        $arguments = $this->stringKeyed($policyConfiguration['arguments'] ?? null);

        self::assertSame(
            '%env(default:identity_legal_policy_empty:IDENTITY_TERMS_POLICY_URL)%',
            $arguments['$termsUrl'] ?? null,
        );
        self::assertSame(
            '%env(default:identity_legal_policy_empty:IDENTITY_PRIVACY_POLICY_URL)%',
            $arguments['$privacyUrl'] ?? null,
        );
        self::assertSame(['$termsUrl', '$privacyUrl'], array_keys($arguments));
    }

    public function testMailerUsesTheEnvironmentDsnInDevelopment(): void
    {
        $root = dirname(__DIR__, 3);
        $config = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/mailer.yaml'));
        $mailer = $this->stringKeyed($config['mailer'] ?? null);

        self::assertSame('%env(MAILER_DSN)%', $mailer['dsn'] ?? null);
        self::assertArrayNotHasKey('when@dev', $config);
    }

    public function testLocalComposeUsesLoopbackPortsMailpitAndRedisReadiness(): void
    {
        $root = dirname(__DIR__, 3);
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/local/compose.yaml'));
        $override = $this->stringKeyed(Yaml::parseFile($root.'/docker/local/compose.override.yaml'));
        $composeSource = (string) file_get_contents($root.'/docker/local/compose.yaml');

        $services = $this->stringKeyed($compose['services'] ?? null);
        $database = $this->stringKeyed($services['database'] ?? null);
        $databaseEnvironment = $this->stringKeyed($database['environment'] ?? null);
        $redis = $this->stringKeyed($services['redis'] ?? null);
        $redisEnvironment = $this->stringKeyed($redis['environment'] ?? null);
        $redisHealthcheck = $this->stringKeyed($redis['healthcheck'] ?? null);
        $redisVolumes = $redis['volumes'] ?? null;
        $redisNetworks = $redis['networks'] ?? null;
        $mailer = $this->stringKeyed($services['mailer'] ?? null);
        $mailerHealthcheck = $this->stringKeyed($mailer['healthcheck'] ?? null);
        $overrideServices = $this->stringKeyed($override['services'] ?? null);
        $overrideDatabase = $this->stringKeyed($overrideServices['database'] ?? null);
        $overrideMailer = $this->stringKeyed($overrideServices['mailer'] ?? null);
        $networks = $this->stringKeyed($compose['networks'] ?? null);
        $redisInternalNetwork = $this->stringKeyed($networks['redis_internal'] ?? null);
        $app = $this->stringKeyed($services['app'] ?? null);
        $appEnvironment = $this->stringKeyed($app['environment'] ?? null);
        $appDependencies = $this->stringKeyed($app['depends_on'] ?? null);
        $localDsn = $appEnvironment['MESSENGER_TRANSPORT_DSN'] ?? null;

        self::assertSame('local-development-only', $databaseEnvironment['POSTGRES_PASSWORD'] ?? null);
        self::assertSame('redis:8.2.13-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3', $redis['image'] ?? null);
        self::assertSame('unless-stopped', $redis['restart'] ?? null);
        self::assertSame('${REDIS_PASSWORD:?Set REDIS_PASSWORD in root .env}', $redisEnvironment['REDIS_PASSWORD'] ?? null);
        self::assertStringContainsString('--appendonly yes', implode(' ', $this->stringList($redis['command'] ?? null)));
        self::assertStringContainsString('--requirepass', implode(' ', $this->stringList($redis['command'] ?? null)));
        self::assertSame(['CMD-SHELL', 'REDISCLI_AUTH="$${REDIS_PASSWORD}" redis-cli ping | grep -q PONG'], $redisHealthcheck['test'] ?? null);
        self::assertSame(['redis_data:/data'], $redisVolumes);
        self::assertSame(['redis_internal'], $redisNetworks);
        self::assertTrue($redisInternalNetwork['internal'] ?? false);
        self::assertIsString($localDsn);
        self::assertStringContainsString('${MESSENGER_TRANSPORT_DSN:?', $localDsn);
        self::assertSame('service_healthy', $this->stringKeyed($appDependencies['redis'] ?? null)['condition'] ?? null);
        self::assertContains('redis_internal', $this->stringList($app['networks'] ?? null));
        self::assertArrayNotHasKey('ports', $redis);
        self::assertSame(['CMD', '/mailpit', 'readyz'], $mailerHealthcheck['test'] ?? null);
        self::assertStringContainsString('Set APP_SECRET in root .env', $composeSource);
        self::assertStringContainsString('Set OAUTH_PASSPHRASE in root .env', $composeSource);
        self::assertStringNotContainsString('runtime.env', $composeSource);
        self::assertStringNotContainsString('/workspace/.env', $composeSource);
        self::assertStringNotContainsString('docker/local/.env', $composeSource);
        self::assertFileDoesNotExist($root.'/docker/local/.env.example');
        self::assertSame(
            ['127.0.0.1:${POSTGRES_HOST_PORT:-5433}:5432'],
            $overrideDatabase['ports'] ?? null,
        );
        self::assertSame(
            ['127.0.0.1:1025:1025', '127.0.0.1:8025:8025'],
            $overrideMailer['ports'] ?? null,
        );
    }

    public function testMessengerUsesRedisStreamsWithDoctrineFailureRouting(): void
    {
        $root = dirname(__DIR__, 3);
        $config = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/messenger.yaml'));
        $messenger = $this->stringKeyed($config['messenger'] ?? null);
        $transports = $this->stringKeyed($messenger['transports'] ?? null);
        $async = $this->stringKeyed($transports['async'] ?? null);
        $failed = $transports['failed'] ?? null;
        $production = $this->stringKeyed($config['when@prod'] ?? null);
        $productionMessenger = $this->stringKeyed($production['messenger'] ?? null);
        $productionTransports = $this->stringKeyed($productionMessenger['transports'] ?? null);
        $productionAsync = $this->stringKeyed($productionTransports['async'] ?? null);
        $composer = $this->stringKeyed(json_decode(
            (string) file_get_contents($root.'/composer.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        ));
        $requirements = $this->stringKeyed($composer['require'] ?? null);

        self::assertSame('*', $requirements['ext-redis'] ?? null);
        self::assertSame('%env(MESSENGER_TRANSPORT_DSN)%', $async['dsn'] ?? null);
        self::assertSame('%env(default:messenger_consumer_name:HOSTNAME)%', $this->stringKeyed($async['options'] ?? null)['consumer'] ?? null);
        self::assertSame('doctrine://default?queue_name=failed&auto_setup=1', $failed);
        self::assertSame('redis://:%env(file:REDIS_PASSWORD_FILE)%@redis:6379/async/messenger', $productionAsync['dsn'] ?? null);
        self::assertSame([
            'App\\Message\\DeliverIdentityEmail' => 'async',
            'App\\Message\\RequestPasswordRecovery' => 'async',
        ], $messenger['routing'] ?? null);
    }

    public function testProductionRedisUsesASecretOnAnInternalPersistentNetwork(): void
    {
        $root = dirname(__DIR__, 3);
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/production/compose.yaml'));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $redis = $this->stringKeyed($services['redis'] ?? null);
        $redisHealthcheck = $this->stringKeyed($redis['healthcheck'] ?? null);
        $redisDeploy = $this->stringKeyed($redis['deploy'] ?? null);
        $redisResources = $this->stringKeyed($redisDeploy['resources'] ?? null);
        $redisLimits = $this->stringKeyed($redisResources['limits'] ?? null);
        $app = $this->stringKeyed($services['app'] ?? null);
        $appEnvironment = $this->stringKeyed($app['environment'] ?? null);
        $appDependencies = $this->stringKeyed($app['depends_on'] ?? null);
        $secrets = $this->stringKeyed($compose['secrets'] ?? null);
        $redisSecret = $this->stringKeyed($secrets['redis_password'] ?? null);
        $networks = $this->stringKeyed($compose['networks'] ?? null);
        $redisInternalNetwork = $this->stringKeyed($networks['redis_internal'] ?? null);
        $redisCommand = implode(' ', $this->stringList($redis['command'] ?? null));
        $redisHealthcheckTest = $this->stringList($redisHealthcheck['test'] ?? null);

        self::assertSame('redis:8.2.13-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3', $redis['image'] ?? null);
        self::assertSame('unless-stopped', $redis['restart'] ?? null);
        self::assertStringContainsString('--appendonly yes', $redisCommand);
        self::assertStringContainsString('--maxmemory 256mb', $redisCommand);
        self::assertStringContainsString('--maxmemory-policy noeviction', $redisCommand);
        self::assertStringContainsString('/run/secrets/redis_password', $redisCommand);
        self::assertStringContainsString('/run/secrets/redis_password', $redisHealthcheckTest[1] ?? '');
        self::assertSame('384M', $redisLimits['memory'] ?? null);
        self::assertSame(['redis_data:/data'], $redis['volumes'] ?? null);
        self::assertSame(['redis_internal'], $redis['networks'] ?? null);
        self::assertArrayNotHasKey('ports', $redis);
        self::assertTrue($redisInternalNetwork['internal'] ?? false);
        self::assertSame('REDIS_PASSWORD', $redisSecret['environment'] ?? null);
        self::assertSame('/run/secrets/redis_password', $appEnvironment['REDIS_PASSWORD_FILE'] ?? null);
        self::assertContains('redis_password', $this->stringList($app['secrets'] ?? null));
        self::assertSame('service_healthy', $this->stringKeyed($appDependencies['redis'] ?? null)['condition'] ?? null);
        self::assertContains('redis_internal', $this->stringList($app['networks'] ?? null));
        self::assertArrayNotHasKey('MESSENGER_TRANSPORT_DSN', $appEnvironment);
        self::assertArrayNotHasKey('REDIS_PASSWORD', $appEnvironment);
    }

    public function testS6ConsumerExecAndHealthCheckRemainSupervisedAndRequiredForReadiness(): void
    {
        $root = dirname(__DIR__, 3);
        $run = (string) file_get_contents($root.'/docker/s6-overlay/messenger-consumer/run');
        $healthcheck = (string) file_get_contents($root.'/docker/s6-overlay/messenger-worker-healthcheck.php');

        self::assertStringContainsString('exec php ', $run);
        self::assertStringContainsString('messenger:consume async', $run);
        self::assertStringContainsString('messenger:consume', $healthcheck);
        self::assertStringContainsString('exit(0)', $healthcheck);
        self::assertStringContainsString('exit(1)', $healthcheck);

        foreach (['local', 'production'] as $environment) {
            $dockerfile = (string) file_get_contents($root.'/docker/'.$environment.'/Dockerfile');
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $services = $this->stringKeyed($compose['services'] ?? null);
            $app = $this->stringKeyed($services['app'] ?? null);
            $healthcheck = $this->stringKeyed($app['healthcheck'] ?? null);
            $healthcheckTest = $this->stringList($healthcheck['test'] ?? null);

            self::assertStringContainsString("printf 'longrun\\n'", $dockerfile, $environment);
            self::assertStringContainsString('contents.d/messenger-consumer', $dockerfile, $environment);
            self::assertStringContainsString('messenger-worker-healthcheck.php', $healthcheckTest[1] ?? '', $environment);
        }
    }

    public function testSocialProviderSettingsAreForwardedWithDisabledDefaults(): void
    {
        $root = dirname(__DIR__, 3);
        $defaults = [
            'SOCIAL_GOOGLE_ENABLED' => '0',
            'SOCIAL_GOOGLE_CLIENT_ID' => '',
            'SOCIAL_GOOGLE_CLIENT_SECRET' => '',
            'SOCIAL_FACEBOOK_ENABLED' => '0',
            'SOCIAL_FACEBOOK_CLIENT_ID' => '',
            'SOCIAL_FACEBOOK_CLIENT_SECRET' => '',
            'SOCIAL_FACEBOOK_GRAPH_API_VERSION' => '',
            'SOCIAL_GITHUB_ENABLED' => '0',
            'SOCIAL_GITHUB_CLIENT_ID' => '',
            'SOCIAL_GITHUB_CLIENT_SECRET' => '',
            'SOCIAL_MICROSOFT_ENABLED' => '0',
            'SOCIAL_MICROSOFT_CLIENT_ID' => '',
            'SOCIAL_MICROSOFT_CLIENT_SECRET' => '',
            'SOCIAL_MICROSOFT_TENANT' => '',
        ];

        foreach (['local', 'production'] as $environment) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $appEnvironment = $this->stringKeyed($compose['x-app-environment'] ?? null);

            foreach ($defaults as $setting => $default) {
                self::assertSame('${'.$setting.':-'.$default.'}', $appEnvironment[$setting] ?? null, $environment.' '.$setting);
            }
        }
    }

    public function testLocalAndProductionAppsUseSigtermForGracefulShutdown(): void
    {
        $root = dirname(__DIR__, 3);

        foreach (['local', 'production'] as $environment) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $services = $this->stringKeyed($compose['services'] ?? null);
            $app = $this->stringKeyed($services['app'] ?? null);

            self::assertSame('SIGTERM', $app['stop_signal'] ?? null, $environment);
            self::assertSame('2m', $app['stop_grace_period'] ?? null, $environment);
        }
    }

    public function testDeploymentCommandsUseEnvironmentFilesFromTheProjectRoot(): void
    {
        $root = dirname(__DIR__, 3);
        $guide = (string) file_get_contents($root.'/wiki/deployment.md');
        $dockerWorkflow = (string) file_get_contents($root.'/.github/workflows/docker.yml');

        self::assertStringContainsString('app:dev:env:init', $guide);
        self::assertStringContainsString('--env-file .env', $guide);
        self::assertStringContainsString('--env-file .env.prod', $guide);
        self::assertStringContainsString('docker compose --env-file .env.prod -f docker/production/compose.yaml', $guide);
        self::assertStringNotContainsString('--env-file /dev/null', $guide);
        self::assertStringContainsString('docker compose --env-file .env.test -f docker/local/compose.yaml -f docker/local/compose.override.yaml config --quiet', $dockerWorkflow);
        self::assertStringContainsString('docker compose --env-file .env.test -f docker/production/compose.yaml config --quiet', $dockerWorkflow);
        self::assertStringNotContainsString('.env.prod', $dockerWorkflow);
        self::assertStringNotContainsString('--env-file /dev/null', $dockerWorkflow);
        self::assertStringNotContainsString('cp .env.local.example .env', $guide);
        self::assertStringNotContainsString('openssl genrsa', $guide);
    }

    public function testProductionDockerContextExcludesLocalTemporaryArtifacts(): void
    {
        $root = dirname(__DIR__, 3);
        $dockerIgnore = (string) file_get_contents($root.'/docker/production/Dockerfile.dockerignore');

        self::assertStringContainsString('/.tmp-*', $dockerIgnore);
        self::assertStringContainsString('/tmp/', $dockerIgnore);
        self::assertStringContainsString('docker/local/keys', $dockerIgnore);
        self::assertStringContainsString('docker/local/conformance-keys', $dockerIgnore);
    }

    public function testConformanceProfileUsesLoopbackOnlyCaddyAndAnExactTrustedProxy(): void
    {
        $root = dirname(__DIR__, 3);
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/local/compose.conformance.yaml'));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $mailer = $this->stringKeyed($services['mailer'] ?? null);
        $mailerNetworks = $this->stringKeyed($mailer['networks'] ?? null);
        $app = $this->stringKeyed($services['app'] ?? null);
        $appEnvironment = $this->stringKeyed($app['environment'] ?? null);
        $caddy = $this->stringKeyed($services['caddy'] ?? null);
        $privateKey = $appEnvironment['OAUTH_PRIVATE_KEY'] ?? null;
        $publicKey = $appEnvironment['OAUTH_PUBLIC_KEY'] ?? null;

        self::assertArrayHasKey('conformance', $mailerNetworks);
        self::assertSame('https://idp.test:9443', $appEnvironment['IDENTITY_PUBLIC_BASE_URL'] ?? null);
        self::assertSame('172.30.255.250', $appEnvironment['TRUSTED_PROXIES'] ?? null);
        self::assertIsString($privateKey);
        self::assertIsString($publicKey);
        self::assertStringContainsString('/run/conformance-keys/', $privateKey);
        self::assertStringContainsString('/run/conformance-keys/', $publicKey);
        self::assertSame(['conformance'], $caddy['profiles'] ?? null);
        self::assertSame(['127.0.0.1:9443:9443'], $caddy['ports'] ?? null);
        self::assertArrayHasKey('healthcheck', $caddy);
        self::assertStringContainsString('tls internal', (string) file_get_contents($root.'/docker/local/Caddyfile.conformance'));
    }

    /** @return array<string, mixed> */
    private function stringKeyed(mixed $value): array
    {
        self::assertIsArray($value);
        $result = [];

        foreach ($value as $key => $entry) {
            self::assertIsString($key);
            $result[$key] = $entry;
        }

        return $result;
    }

    /** @return list<string> */
    private function stringList(mixed $value): array
    {
        self::assertIsArray($value);
        $result = [];

        foreach ($value as $entry) {
            self::assertIsString($entry);
            $result[] = $entry;
        }

        return $result;
    }
}
