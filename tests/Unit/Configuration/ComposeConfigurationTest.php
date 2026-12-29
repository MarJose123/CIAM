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
        $localExample = (string) file_get_contents($root.'/.env.dev.example');
        $productionExample = (string) file_get_contents($root.'/.env.prod.example');
        $gitignore = (string) file_get_contents($root.'/.gitignore');
        $gitignoreRules = preg_split('/\R/', $gitignore) ?: [];

        foreach ([
            'APP_SECRET=generate-with-app-setup',
            'DATABASE_URL=',
            'POSTGRES_HOST_PORT=5433',
            'IDENTITY_FROM_EMAIL=no-reply@example.test',
            'IDENTITY_TERMS_POLICY_URL=https://example.invalid/terms',
            'IDENTITY_PRIVACY_POLICY_URL=https://example.invalid/privacy',
            'IDP_MFA_ENCRYPTION_KEY=generate-',
            'MAILER_DSN=',
            'OIDC_CORS_ORIGINS=[]',
            'OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS=10000',
            'OIDC_PREVIOUS_PUBLIC_KEYS=[]',
            'REDIS_PASSWORD=generate-with-app-setup',
            'ACCOUNT_SESSION_HMAC_KEYS=generate-with-app-setup',
            'OAUTH_ENCRYPTION_KEY=generate-',
            'OAUTH_PASSPHRASE=generate-with-app-setup',
        ] as $setting) {
            self::assertStringContainsString($setting, $localExample);
        }

        foreach ([
            'APP_SECRET=<set-in-symfony-secrets>',
            'DATABASE_URL=<set-in-symfony-secrets>',
            'IDENTITY_FROM_EMAIL=<verified-sender-address>',
            'IDENTITY_PUBLIC_BASE_URL=https://<public-idp-host>',
            'IDENTITY_TERMS_POLICY_URL=https://example.invalid/terms',
            'IDENTITY_PRIVACY_POLICY_URL=https://example.invalid/privacy',
            'IDP_MFA_ENCRYPTION_KEY=<set-in-symfony-secrets>',
            'MAILER_DSN=<set-in-symfony-secrets>',
            'OIDC_CORS_ORIGINS=[]',
            'OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS=10000',
            'OIDC_PREVIOUS_PUBLIC_KEYS=[]',
            'REDIS_PASSWORD=<set-in-symfony-secrets>',
            'OAUTH_ENCRYPTION_KEY=<set-in-symfony-secrets>',
            'OAUTH_PASSPHRASE=<set-in-symfony-secrets>',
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
            'POSTGRES_PASSWORD=<set-in-symfony-secrets>',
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
        self::assertStringContainsString('ignored root .env.dev', $localExample);
        self::assertStringNotContainsString('ignored root .env and', $localExample);
        self::assertStringNotContainsString('MESSENGER_TRANSPORT_DSN=', $localExample);
        self::assertStringNotContainsString('OAUTH_PRIVATE_KEY_FILE=', $localExample);
        self::assertStringContainsString('app:setup', $localExample);
        self::assertStringContainsString('`app:setup prod` stores secret values in the production', $productionExample);
        self::assertFileDoesNotExist($root.'/docker/production/.env.example');
        self::assertNotContains('/.env', $gitignoreRules);
        self::assertStringContainsString("/.env.prod\n", $gitignore);
        self::assertStringContainsString("/.env.dev\n", $gitignore);
        self::assertStringNotContainsString(".env.local\n", $gitignore);
        self::assertStringNotContainsString("!/.env.local.example\n", $gitignore);
        self::assertStringContainsString("!/.env.dev.example\n", $gitignore);
        self::assertStringContainsString("/docker/local/.env\n", $gitignore);
        self::assertStringContainsString("/docker/production/.env\n", $gitignore);
        self::assertStringContainsString('/docker/local/runtime.env', $gitignore);

        $productionCompose = $this->stringKeyed(Yaml::parseFile($root.'/docker/production/compose.yaml'));
        self::assertArrayNotHasKey('env_file', $productionCompose);
        $composeContents = (string) file_get_contents($root.'/docker/production/compose.yaml');
        self::assertStringContainsString('OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS: ${OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS:-10000}', $composeContents);
        self::assertStringNotContainsString('.env.example', $composeContents);
        self::assertStringNotContainsString('.env.prod.example', $composeContents);
        self::assertStringNotContainsString('.env.prod', $composeContents);
        $localComposeContents = (string) file_get_contents($root.'/docker/local/compose.yaml');
        self::assertStringContainsString('OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS: ${OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS:-10000}', $localComposeContents);
        self::assertStringContainsString('APP_RUNTIME_OPTIONS: \'{"dotenv_path":".env.dev"}\'', $localComposeContents);
    }

    public function testDockerBuildContextsExcludeGeneratedSigningKeyDirectories(): void
    {
        $root = dirname(__DIR__, 3);
        $rootIgnoreRules = preg_split('/\R/', (string) file_get_contents($root.'/.dockerignore')) ?: [];
        $localIgnoreRules = preg_split('/\R/', (string) file_get_contents($root.'/docker/local/Dockerfile.dockerignore')) ?: [];
        $browserIgnoreRules = preg_split('/\R/', (string) file_get_contents($root.'/docker/local/Dockerfile.browser-app.dockerignore')) ?: [];
        $productionIgnoreRules = preg_split('/\R/', (string) file_get_contents($root.'/docker/production/Dockerfile.dockerignore')) ?: [];

        self::assertContains('**/keys/', $rootIgnoreRules);
        self::assertContains('**/secrets/', $rootIgnoreRules);
        self::assertContains('!config/secrets/**', $rootIgnoreRules);
        self::assertContains('config/secrets/*/*.decrypt.private.php', $rootIgnoreRules);
        self::assertSame('**', $localIgnoreRules[0] ?? null);
        self::assertContains('/docker/local/keys/**', $browserIgnoreRules);
        self::assertContains('**/*.pem', $browserIgnoreRules);
        self::assertContains('/docker/production/keys/**', $browserIgnoreRules);
        self::assertContains('/docker/production/secrets/**', $browserIgnoreRules);
        self::assertContains('**/keys/', $productionIgnoreRules);
        self::assertContains('**/secrets/', $productionIgnoreRules);
        self::assertContains('!config/secrets/**', $productionIgnoreRules);
        self::assertContains('config/secrets/*/*.decrypt.private.php', $productionIgnoreRules);
        self::assertContains('**/*.pem', $productionIgnoreRules);
        self::assertContains('docker/local/keys', $productionIgnoreRules);
        self::assertContains('docker/production/keys', $productionIgnoreRules);
    }

    public function testCommittedDotenvContainsOnlyEnvironmentAndDebugDefaults(): void
    {
        $root = dirname(__DIR__, 3);
        $dotenvPath = $root.'/.env';
        self::assertFileExists($dotenvPath);
        self::assertFileDoesNotExist($root.'/.env.dist');

        $defaults = [];
        foreach (explode("\n", (string) file_get_contents($dotenvPath)) as $line) {
            $line = trim($line);
            if ('' === $line || str_starts_with($line, '#')) {
                continue;
            }

            $parts = explode('=', $line, 2);
            $defaults[$parts[0]] = $parts[1] ?? '';
        }

        self::assertSame(['APP_ENV' => 'dev', 'APP_DEBUG' => '1'], $defaults);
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
            'OIDC_CORS_ORIGINS' => ['${OIDC_CORS_ORIGINS:-[]}', '${OIDC_CORS_ORIGINS:-[]}'],
            'OIDC_PREVIOUS_PUBLIC_KEYS' => ['${OIDC_PREVIOUS_PUBLIC_KEYS:-[]}', '${OIDC_PREVIOUS_PUBLIC_KEYS:-[]}'],
        ];

        foreach (['local', 'production'] as $index => $environment) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $appEnvironment = $this->stringKeyed($compose['x-app-environment'] ?? null);

            self::assertArrayNotHasKey('OIDC_API_AUDIENCE', $appEnvironment);
            self::assertArrayNotHasKey('APP_A_OIDC_REDIRECT_URIS', $appEnvironment);

            foreach ($expected as $setting => $values) {
                self::assertSame($values[$index], $appEnvironment[$setting] ?? null, $environment.' '.$setting);
            }
        }

        $clientConfiguration = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/ciam_first_party_clients.yaml'));
        $parameters = $this->stringKeyed($clientConfiguration['parameters'] ?? null);
        $clients = $this->stringKeyed($parameters['app.ciam.first_party_clients'] ?? null);
        $appA = $this->stringKeyed($clients['app_a_web'] ?? null);

        self::assertSame([], $appA['redirect_uris'] ?? null);
        self::assertStringNotContainsString('APP_A_OIDC_REDIRECT_URIS', (string) file_get_contents($root.'/.env.dev.example'));
        self::assertStringNotContainsString('APP_A_OIDC_REDIRECT_URIS', (string) file_get_contents($root.'/.env.prod.example'));
    }

    public function testSessionTrackingKeysStayInTheVaultWhileActiveVersionIsForwarded(): void
    {
        $root = dirname(__DIR__, 3);
        $expectedActiveVersions = [
            '${ACCOUNT_SESSION_HMAC_ACTIVE_VERSION:?Set ACCOUNT_SESSION_HMAC_ACTIVE_VERSION in root .env.dev}',
            '${ACCOUNT_SESSION_HMAC_ACTIVE_VERSION:?Inject ACCOUNT_SESSION_HMAC_ACTIVE_VERSION from the deployment secret manager}',
        ];

        foreach (['local', 'production'] as $index => $environment) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $appEnvironment = $this->stringKeyed($compose['x-app-environment'] ?? null);

            self::assertArrayNotHasKey('ACCOUNT_SESSION_HMAC_KEYS', $appEnvironment, $environment);
            self::assertSame($expectedActiveVersions[$index], $appEnvironment['ACCOUNT_SESSION_HMAC_ACTIVE_VERSION'] ?? null, $environment);
        }

        self::assertStringContainsString('ACCOUNT_SESSION_HMAC_KEYS=generate-with-app-setup', (string) file_get_contents($root.'/.env.dev.example'));
        self::assertStringContainsString('ACCOUNT_SESSION_HMAC_KEYS=<set-in-symfony-secrets>', (string) file_get_contents($root.'/.env.prod.example'));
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
        $composeSecrets = $this->stringKeyed($compose['secrets'] ?? null);
        $postgresSecret = $this->stringKeyed($composeSecrets['postgres_password'] ?? null);
        $redisSecret = $this->stringKeyed($composeSecrets['redis_password'] ?? null);

        self::assertSame('{"dotenv_path":".env.dev"}', $appEnvironment['APP_RUNTIME_OPTIONS'] ?? null);
        self::assertSame('/run/secrets/postgres_password', $databaseEnvironment['POSTGRES_PASSWORD_FILE'] ?? null);
        self::assertSame('POSTGRES_PASSWORD', $postgresSecret['environment'] ?? null);
        self::assertSame('REDIS_PASSWORD', $redisSecret['environment'] ?? null);
        self::assertSame('redis:8.2.13-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3', $redis['image'] ?? null);
        self::assertSame('unless-stopped', $redis['restart'] ?? null);
        self::assertStringContainsString('--appendonly yes', implode(' ', $this->stringList($redis['command'] ?? null)));
        self::assertStringContainsString('--requirepass', implode(' ', $this->stringList($redis['command'] ?? null)));
        self::assertSame(['CMD-SHELL', 'REDISCLI_AUTH="$$(cat /run/secrets/redis_password)" redis-cli ping | grep -q PONG'], $redisHealthcheck['test'] ?? null);
        self::assertSame(['redis_data:/data'], $redisVolumes);
        self::assertSame(['redis_internal'], $redisNetworks);
        self::assertTrue($redisInternalNetwork['internal'] ?? false);
        self::assertSame(['redis_password'], $redis['secrets'] ?? null);
        self::assertArrayNotHasKey('MESSENGER_TRANSPORT_DSN', $appEnvironment);
        self::assertArrayNotHasKey('APP_SECRET', $appEnvironment);
        self::assertArrayNotHasKey('OAUTH_PASSPHRASE', $appEnvironment);
        self::assertSame('service_healthy', $this->stringKeyed($appDependencies['redis'] ?? null)['condition'] ?? null);
        self::assertContains('redis_internal', $this->stringList($app['networks'] ?? null));
        self::assertArrayNotHasKey('ports', $redis);
        self::assertSame(['CMD', '/mailpit', 'readyz'], $mailerHealthcheck['test'] ?? null);
        self::assertStringNotContainsString('APP_SECRET', $composeSource);
        self::assertStringNotContainsString('OAUTH_PASSPHRASE', $composeSource);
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

    public function testPhpunitUsesTheMountedTestEnvironmentAndTestOnlyPackageConfiguration(): void
    {
        $root = dirname(__DIR__, 3);
        $composeContents = (string) file_get_contents($root.'/docker/local/test/compose.yaml');
        $compose = $this->stringKeyed(Yaml::parse($composeContents));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $phpunit = $this->stringKeyed($services['phpunit'] ?? null);
        $environment = $this->stringKeyed($phpunit['environment'] ?? null);
        $volumes = $phpunit['volumes'] ?? null;
        $bootstrap = (string) file_get_contents($root.'/tests/bootstrap.php');
        $workflow = (string) file_get_contents($root.'/.github/workflows/phpunit.yml');

        self::assertSame('test', $environment['APP_ENV'] ?? null);
        self::assertSame('{"dotenv_path":".env.test"}', $environment['APP_RUNTIME_OPTIONS'] ?? null);
        self::assertSame('postgresql://ciam_test:ciam_test@database:5432/ciam_test?serverVersion=16&charset=utf8', $environment['DATABASE_URL'] ?? null);
        self::assertIsArray($volumes);
        self::assertCount(1, $volumes);
        $projectMount = $this->stringKeyed($volumes[0]);
        self::assertSame('../../..', $projectMount['source'] ?? null);
        self::assertSame('/workspace', $projectMount['target'] ?? null);
        self::assertStringNotContainsString('/workspace/.env', $composeContents);
        self::assertStringContainsString("new Dotenv()->bootEnv(dirname(__DIR__).'/.env');", $bootstrap);
        self::assertStringNotContainsString('cp .env.test .env', $workflow);

        $clientConfiguration = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/ciam_first_party_clients.yaml'));
        $testClients = $this->stringKeyed($clientConfiguration['when@test'] ?? null);
        $testParameters = $this->stringKeyed($testClients['parameters'] ?? null);
        $clients = $this->stringKeyed($testParameters['app.ciam.first_party_clients'] ?? null);
        $appA = $this->stringKeyed($clients['app_a_web'] ?? null);
        self::assertSame(['https://app-a.example.test/oidc/callback'], $appA['redirect_uris'] ?? null);

        $frameworkConfiguration = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/framework.yaml'));
        $testFrameworkConfiguration = $this->stringKeyed($frameworkConfiguration['when@test'] ?? null);
        $testFramework = $this->stringKeyed($testFrameworkConfiguration['framework'] ?? null);
        self::assertSame('^(?:localhost|127\.0\.0\.1|identity\.example\.test|spoofed\.example\.test)$', $testFramework['trusted_hosts'] ?? null);

        $migrationConfiguration = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/doctrine_migrations.yaml'));
        $testMigrationConfiguration = $this->stringKeyed($migrationConfiguration['when@test'] ?? null);
        $testMigrations = $this->stringKeyed($testMigrationConfiguration['doctrine_migrations'] ?? null);
        $migrationPaths = $this->stringKeyed($testMigrations['migrations_paths'] ?? null);
        self::assertSame('%kernel.project_dir%/tests/Migrations', $migrationPaths['App\\Tests\\Migrations'] ?? null);

        foreach (['ciam_first_party_clients.yaml', 'framework.yaml', 'doctrine_migrations.yaml'] as $file) {
            self::assertFileDoesNotExist($root.'/config/packages/test/'.$file);
        }
    }

    public function testMessengerUsesRedisStreamsWithDoctrineFailureRouting(): void
    {
        $root = dirname(__DIR__, 3);
        $config = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/messenger.yaml'));
        $messenger = $this->stringKeyed($config['messenger'] ?? null);
        $transports = $this->stringKeyed($messenger['transports'] ?? null);
        $async = $this->stringKeyed($transports['async'] ?? null);
        $failed = $transports['failed'] ?? null;
        $composer = $this->stringKeyed(json_decode(
            (string) file_get_contents($root.'/composer.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        ));
        $requirements = $this->stringKeyed($composer['require'] ?? null);

        self::assertSame('*', $requirements['ext-redis'] ?? null);
        self::assertSame('redis://:%env(urlencode:REDIS_PASSWORD)%@redis:6379/async/messenger', $async['dsn'] ?? null);
        self::assertSame('%env(default:messenger_consumer_name:HOSTNAME)%', $this->stringKeyed($async['options'] ?? null)['consumer'] ?? null);
        self::assertSame('doctrine://default?queue_name=failed&auto_setup=1', $failed);
        self::assertStringNotContainsString('MESSENGER_TRANSPORT_DSN=', (string) file_get_contents($root.'/.env.dev.example'));
        self::assertStringNotContainsString('MESSENGER_TRANSPORT_DSN=', (string) file_get_contents($root.'/.env.prod.example'));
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
        $symfonyDecryptionSecret = $this->stringKeyed($secrets['symfony_decryption_secret'] ?? null);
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
        self::assertSame('SYMFONY_DECRYPTION_SECRET', $symfonyDecryptionSecret['environment'] ?? null);
        self::assertSame('/run/secrets/symfony_decryption_secret', $appEnvironment['SYMFONY_DECRYPTION_SECRET_FILE'] ?? null);
        self::assertNotContains('redis_password', $this->stringList($app['secrets'] ?? null));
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

    public function testSocialProviderSettingsUseComposeDefaultsWithoutForwardingClientSecrets(): void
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
                if (str_ends_with($setting, '_CLIENT_SECRET')) {
                    self::assertArrayNotHasKey($setting, $appEnvironment, $environment.' '.$setting);
                } else {
                    self::assertSame('${'.$setting.':-'.$default.'}', $appEnvironment[$setting] ?? null, $environment.' '.$setting);
                }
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

        self::assertStringContainsString('app:setup', $guide);
        self::assertStringContainsString('--env-file .env.dev', $guide);
        self::assertStringContainsString('.env.dev.example', $guide);
        self::assertStringNotContainsString('.env.local', $guide);
        self::assertStringNotContainsString('--env-file .env -f', $guide);
        self::assertStringContainsString('--env-file .env.prod', $guide);
        self::assertStringContainsString('docker compose --env-file .env.prod -f docker/production/compose.yaml', $guide);
        self::assertStringNotContainsString('--env-file /dev/null', $guide);
        self::assertStringContainsString('docker compose --env-file .env.test -f docker/local/compose.yaml -f docker/local/compose.override.yaml config --quiet', $dockerWorkflow);
        self::assertStringContainsString('docker compose --env-file .env.test -f docker/production/compose.yaml config --quiet', $dockerWorkflow);
        self::assertStringNotContainsString('.env.prod', $dockerWorkflow);
        self::assertStringNotContainsString('--env-file /dev/null', $dockerWorkflow);
        self::assertStringNotContainsString('cp .env.dev.example .env.dev', $guide);
        self::assertStringNotContainsString('openssl genrsa', $guide);

        $testCompose = $this->stringKeyed(Yaml::parseFile($root.'/docker/local/test/compose.yaml'));
        $testServices = $this->stringKeyed($testCompose['services'] ?? null);
        $phpunit = $this->stringKeyed($testServices['phpunit'] ?? null);
        $phpunitEnvironment = $this->stringKeyed($phpunit['environment'] ?? null);
        $phpunitVolumes = $phpunit['volumes'] ?? null;
        $databaseUrl = $phpunitEnvironment['DATABASE_URL'] ?? null;
        $testComposeContents = file_get_contents($root.'/docker/local/test/compose.yaml');

        self::assertSame('test', $phpunitEnvironment['APP_ENV'] ?? null);
        self::assertIsString($databaseUrl);
        self::assertStringContainsString('_test', $databaseUrl);
        self::assertIsString($testComposeContents);
        self::assertIsArray($phpunitVolumes);
        self::assertCount(1, $phpunitVolumes);
        $projectMount = $this->stringKeyed($phpunitVolumes[0] ?? null);
        self::assertSame('../../..', $projectMount['source'] ?? null);
        self::assertSame('/workspace', $projectMount['target'] ?? null);
        self::assertStringNotContainsString('/workspace/.env', $testComposeContents);
        self::assertFileExists($root.'/.env.test');
    }

    public function testTestOnlyPackageSettingsAreScopedWithWhenTest(): void
    {
        $root = dirname(__DIR__, 3);
        $clients = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/ciam_first_party_clients.yaml'));
        $clientParameters = $this->stringKeyed($clients['parameters'] ?? null);
        $defaultClients = $this->stringKeyed($clientParameters['app.ciam.first_party_clients'] ?? null);
        $defaultAppA = $this->stringKeyed($defaultClients['app_a_web'] ?? null);
        $test = $this->stringKeyed($clients['when@test'] ?? null);
        $testParameters = $this->stringKeyed($test['parameters'] ?? null);
        $testClients = $this->stringKeyed($testParameters['app.ciam.first_party_clients'] ?? null);
        $testAppA = $this->stringKeyed($testClients['app_a_web'] ?? null);

        self::assertSame([], $defaultAppA['redirect_uris'] ?? null);
        self::assertSame(['https://app-a.example.test/oidc/callback'], $testAppA['redirect_uris'] ?? null);

        $framework = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/framework.yaml'));
        $testFramework = $this->stringKeyed($this->stringKeyed($framework['when@test'] ?? null)['framework'] ?? null);
        self::assertSame('^(?:localhost|127\.0\.0\.1|identity\.example\.test|spoofed\.example\.test)$', $testFramework['trusted_hosts'] ?? null);

        $migrations = $this->stringKeyed(Yaml::parseFile($root.'/config/packages/doctrine_migrations.yaml'));
        $testMigrations = $this->stringKeyed($this->stringKeyed($migrations['when@test'] ?? null)['doctrine_migrations'] ?? null);
        $testPaths = $this->stringKeyed($testMigrations['migrations_paths'] ?? null);
        self::assertSame('%kernel.project_dir%/tests/Migrations', $testPaths['App\\Tests\\Migrations'] ?? null);

        foreach (['ciam_first_party_clients.yaml', 'framework.yaml', 'doctrine_migrations.yaml'] as $file) {
            self::assertFileDoesNotExist($root.'/config/packages/test/'.$file);
        }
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

    public function testLivePerformanceProfileLoadsConfiguredResourcesAndDedicatedLocalCredentials(): void
    {
        $root = dirname(__DIR__, 3);
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/tests/Performance/compose.live.yaml'));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $k6 = $this->stringKeyed($services['k6'] ?? null);
        $environment = $this->stringKeyed($k6['environment'] ?? null);
        $script = (string) file_get_contents($root.'/tests/Performance/ciam-introspection.js');
        $runbook = (string) file_get_contents($root.'/tests/Performance/README.md');
        $profileVolumes = $k6['volumes'] ?? null;
        $mockProfiles = json_decode((string) file_get_contents($root.'/tests/Performance/resource-profiles.mock.json'), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($mockProfiles);
        self::assertIsArray($mockProfiles['resources'] ?? null);

        self::assertSame(['performance'], $k6['profiles'] ?? null);
        self::assertSame('service:app', $k6['network_mode'] ?? null);
        self::assertArrayNotHasKey('ports', $k6);
        self::assertSame('http://localhost:8080/token', $environment['CIAM_TOKEN_URL'] ?? null);
        self::assertSame('http://localhost:8080/introspect', $environment['CIAM_INTROSPECTION_URL'] ?? null);
        self::assertSame('/scripts/resource-profiles.json', $environment['CIAM_RESOURCE_PROFILES_FILE'] ?? null);
        self::assertSame('true', $environment['CIAM_ALLOW_LOCAL_HTTP'] ?? null);
        self::assertSame(['../../../ciam-demo/.env.performance'], $this->stringList($k6['env_file'] ?? null));
        self::assertIsArray($profileVolumes);
        self::assertCount(2, $profileVolumes);
        $resourceCatalogMount = $this->stringKeyed($profileVolumes[1] ?? null);
        self::assertSame('../../../ciam-demo/config/resources.json', $resourceCatalogMount['source'] ?? null);
        self::assertCount(3, $mockProfiles['resources']);
        self::assertStringContainsString('resources.forEach((resource, index)', $script);
        self::assertStringContainsString('resource_${index}_introspection', $script);
        self::assertStringNotContainsString('APP_A_SCOPE', $script);
        self::assertStringNotContainsString('APP_B_SCOPE', $script);
        self::assertStringContainsString("__ENV.CIAM_ALLOW_LOCAL_HTTP === 'true'", $script);
        self::assertStringContainsString("['localhost', '127.0.0.1'].includes(hostname)", $script);
        self::assertStringContainsString('port === 8080', $script);
        self::assertStringContainsString('../ciam-demo/.env.performance', $runbook);
        self::assertStringContainsString('local development instance', $runbook);
        self::assertStringContainsString('preproduction capacity evidence', $runbook);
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
