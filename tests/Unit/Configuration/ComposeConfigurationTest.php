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
            'POSTGRES_PASSWORD=generate-with-app-setup',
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
            'OAUTH_ENCRYPTION_KEY=generate-',
            'OAUTH_PASSPHRASE=',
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
        self::assertStringNotContainsString('OAUTH_PRIVATE_KEY_FILE=', $localExample);
        self::assertStringContainsString('app:setup', $localExample);
        self::assertStringContainsString('Production-only variable contract', $productionExample);
        self::assertStringContainsString('app:setup prod', $productionExample);
        self::assertFileDoesNotExist($root.'/docker/prod/.env.example');
        self::assertNotContains('/.env', $gitignoreRules);
        self::assertStringContainsString("/.env.prod\n", $gitignore);
        self::assertStringContainsString("!/.env.dev.example\n", $gitignore);
        self::assertStringContainsString("/docker/dev/.env\n", $gitignore);
        self::assertStringContainsString("/docker/prod/.env\n", $gitignore);
        self::assertStringContainsString('/docker/dev/runtime.env', $gitignore);

        $productionCompose = $this->stringKeyed(Yaml::parseFile($root.'/docker/prod/compose.yaml'));
        self::assertArrayNotHasKey('env_file', $productionCompose);
        $composeContents = (string) file_get_contents($root.'/docker/prod/compose.yaml');
        self::assertStringContainsString('OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS: ${OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS:-10000}', $composeContents);
        self::assertStringNotContainsString('.env.example', $composeContents);
        self::assertStringNotContainsString('.env.prod.example', $composeContents);
        self::assertStringNotContainsString('.env.prod', $composeContents);
        $localComposeContents = (string) file_get_contents($root.'/docker/dev/compose.yaml');
        self::assertStringContainsString('OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS: ${OIDC_OAUTH_RATE_LIMIT_MAX_UNIQUE_IPS:-10000}', $localComposeContents);
    }

    public function testDockerBuildContextsExcludeGeneratedSigningKeyDirectories(): void
    {
        $root = dirname(__DIR__, 3);
        $rootIgnoreRules = preg_split('/\R/', (string) file_get_contents($root.'/.dockerignore')) ?: [];
        $localIgnoreRules = preg_split('/\R/', (string) file_get_contents($root.'/docker/dev/Dockerfile.dockerignore')) ?: [];
        $browserIgnoreRules = preg_split('/\R/', (string) file_get_contents($root.'/docker/test/browser/Dockerfile.browser-app.dockerignore')) ?: [];
        $performanceIgnoreRules = preg_split('/\R/', (string) file_get_contents($root.'/docker/test/performance/Dockerfile.dockerignore')) ?: [];
        $productionIgnoreRules = preg_split('/\R/', (string) file_get_contents($root.'/docker/prod/Dockerfile.dockerignore')) ?: [];

        self::assertContains('**/keys/', $rootIgnoreRules);
        self::assertContains('**/secrets/', $rootIgnoreRules);
        self::assertSame('**', $localIgnoreRules[0] ?? null);
        self::assertContains('docker/*', $localIgnoreRules);
        self::assertContains('docker/s6-overlay/*', $localIgnoreRules);
        self::assertContains('docker/*', $performanceIgnoreRules);
        self::assertContains('docker/s6-overlay/*', $performanceIgnoreRules);
        self::assertContains('/docker/dev/keys/**', $browserIgnoreRules);
        self::assertContains('**/*.pem', $browserIgnoreRules);
        self::assertContains('/docker/prod/keys/**', $browserIgnoreRules);
        self::assertContains('/docker/prod/secrets/**', $browserIgnoreRules);
        self::assertContains('**/keys/', $productionIgnoreRules);
        self::assertContains('**/secrets/', $productionIgnoreRules);
        self::assertContains('**/*.pem', $productionIgnoreRules);
        self::assertContains('docker/dev/keys', $productionIgnoreRules);
        self::assertContains('docker/prod/keys', $productionIgnoreRules);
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

        foreach (['dev', 'prod'] as $index => $environment) {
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

    public function testSessionTrackingKeyringStaysInTheVaultAndActiveVersionIsForwarded(): void
    {
        $root = dirname(__DIR__, 3);
        $expectedActiveVersions = [
            'dev' => '${ACCOUNT_SESSION_HMAC_ACTIVE_VERSION:?Set ACCOUNT_SESSION_HMAC_ACTIVE_VERSION in root .env.dev}',
            'prod' => '${ACCOUNT_SESSION_HMAC_ACTIVE_VERSION:?Inject ACCOUNT_SESSION_HMAC_ACTIVE_VERSION from the deployment secret manager}',
        ];

        foreach ($expectedActiveVersions as $environment => $expectedActiveVersion) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $appEnvironment = $this->stringKeyed($compose['x-app-environment'] ?? null);

            self::assertArrayNotHasKey('ACCOUNT_SESSION_HMAC_KEYS', $appEnvironment, $environment);
            self::assertSame($expectedActiveVersion, $appEnvironment['ACCOUNT_SESSION_HMAC_ACTIVE_VERSION'] ?? null, $environment);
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
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/dev/compose.yaml'));
        $override = $this->stringKeyed(Yaml::parseFile($root.'/docker/dev/compose.override.yaml'));
        $composeSource = (string) file_get_contents($root.'/docker/dev/compose.yaml');

        $services = $this->stringKeyed($compose['services'] ?? null);
        $database = $this->stringKeyed($services['database'] ?? null);
        $databaseEnvironment = $this->stringKeyed($database['environment'] ?? null);
        $redis = $this->stringKeyed($services['redis'] ?? null);
        $redisHealthcheck = $this->stringKeyed($redis['healthcheck'] ?? null);
        $redisVolumes = $redis['volumes'] ?? null;
        $redisNetworks = $redis['networks'] ?? null;
        $composeSecrets = $this->stringKeyed($compose['secrets'] ?? null);
        $postgresSecret = $this->stringKeyed($composeSecrets['postgres_password'] ?? null);
        $redisSecret = $this->stringKeyed($composeSecrets['redis_password'] ?? null);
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

        self::assertSame('{"dotenv_path":".env.dev"}', $appEnvironment['APP_RUNTIME_OPTIONS'] ?? null);
        self::assertSame('/run/secrets/postgres_password', $databaseEnvironment['POSTGRES_PASSWORD_FILE'] ?? null);
        self::assertSame('POSTGRES_PASSWORD', $postgresSecret['environment'] ?? null);
        self::assertSame('REDIS_PASSWORD', $redisSecret['environment'] ?? null);
        self::assertArrayNotHasKey('POSTGRES_PASSWORD', $databaseEnvironment);
        self::assertSame('redis:8.2.13-alpine@sha256:c2f846a0f0768d6b8049518442de3de14b71e07e12a1450fcb2573602ac0dcf3', $redis['image'] ?? null);
        self::assertSame('unless-stopped', $redis['restart'] ?? null);
        self::assertStringContainsString('--appendonly yes', implode(' ', $this->stringList($redis['command'] ?? null)));
        self::assertStringContainsString('--requirepass', implode(' ', $this->stringList($redis['command'] ?? null)));
        self::assertSame(['CMD-SHELL', 'REDISCLI_AUTH="$$(cat /run/secrets/redis_password)" redis-cli ping | grep -q PONG'], $redisHealthcheck['test'] ?? null);
        self::assertSame(['redis_data:/data'], $redisVolumes);
        self::assertSame(['redis_internal'], $redisNetworks);
        self::assertTrue($redisInternalNetwork['internal'] ?? false);
        self::assertContains('redis_password', $this->stringList($redis['secrets'] ?? null));
        self::assertArrayNotHasKey('environment', $redis);
        self::assertArrayNotHasKey('MESSENGER_TRANSPORT_DSN', $appEnvironment);
        self::assertSame('service_healthy', $this->stringKeyed($appDependencies['redis'] ?? null)['condition'] ?? null);
        self::assertContains('redis_internal', $this->stringList($app['networks'] ?? null));
        self::assertArrayNotHasKey('ports', $redis);
        self::assertSame(['CMD', '/mailpit', 'readyz'], $mailerHealthcheck['test'] ?? null);
        self::assertStringNotContainsString('APP_SECRET', $composeSource);
        self::assertStringNotContainsString('OAUTH_PASSPHRASE', $composeSource);
        self::assertStringNotContainsString('runtime.env', $composeSource);
        self::assertStringNotContainsString('/workspace/.env', $composeSource);
        self::assertStringNotContainsString('docker/dev/.env', $composeSource);
        self::assertFileDoesNotExist($root.'/docker/dev/.env.example');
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
        $composeContents = (string) file_get_contents($root.'/docker/test/phpunit/compose.yaml');
        $compose = $this->stringKeyed(Yaml::parse($composeContents));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $phpunit = $this->stringKeyed($services['phpunit'] ?? null);
        $environment = $this->stringKeyed($phpunit['environment'] ?? null);
        $volumes = $phpunit['volumes'] ?? null;
        $phpunitCommand = implode("\n", $this->stringList($phpunit['command'] ?? null));
        $bootstrap = (string) file_get_contents($root.'/tests/bootstrap.php');
        $databasePreparation = (string) file_get_contents($root.'/tests/prepare-database.php');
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
        self::assertStringContainsString("new Dotenv()->bootEnv(dirname(__DIR__).'/.env.test');", $bootstrap);
        self::assertStringContainsString('PostgreSqlDatabaseCleaner::migrate($kernel)', $databasePreparation);
        $preparationPosition = strpos($phpunitCommand, 'php tests/prepare-database.php');
        $suitePosition = strpos($phpunitCommand, 'exec vendor/bin/phpunit');
        self::assertIsInt($preparationPosition);
        self::assertIsInt($suitePosition);
        self::assertTrue($preparationPosition < $suitePosition);
        self::assertStringContainsString('php tests/prepare-database.php', $workflow);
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
        self::assertSame([
            'App\\Message\\DeliverIdentityEmail' => 'async',
            'App\\Message\\RequestPasswordRecovery' => 'async',
        ], $messenger['routing'] ?? null);
    }

    public function testProductionRedisUsesASecretOnAnInternalPersistentNetwork(): void
    {
        $root = dirname(__DIR__, 3);
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/prod/compose.yaml'));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $redis = $this->stringKeyed($services['redis'] ?? null);
        $redisHealthcheck = $this->stringKeyed($redis['healthcheck'] ?? null);
        $redisDeploy = $this->stringKeyed($redis['deploy'] ?? null);
        $redisResources = $this->stringKeyed($redisDeploy['resources'] ?? null);
        $redisLimits = $this->stringKeyed($redisResources['limits'] ?? null);
        $app = $this->stringKeyed($services['app'] ?? null);
        $appEnvironment = $this->stringKeyed($app['environment'] ?? null);
        $appDependencies = $this->stringKeyed($app['depends_on'] ?? null);
        $appSecrets = $this->stringList($app['secrets'] ?? null);
        $redisSecrets = $this->stringList($redis['secrets'] ?? null);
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
        self::assertContains('redis_password', $redisSecrets);
        self::assertContains('symfony_decryption_secret', $appSecrets);
        self::assertSame('/run/secrets/symfony_decryption_secret', $appEnvironment['SYMFONY_DECRYPTION_SECRET_FILE'] ?? null);
        self::assertSame('service_healthy', $this->stringKeyed($appDependencies['redis'] ?? null)['condition'] ?? null);
        self::assertContains('redis_internal', $this->stringList($app['networks'] ?? null));
        self::assertArrayNotHasKey('MESSENGER_TRANSPORT_DSN', $appEnvironment);
        self::assertArrayNotHasKey('REDIS_PASSWORD', $appEnvironment);
    }

    public function testS6ConsumerExecAndHealthCheckRemainSupervisedAndRequiredForReadiness(): void
    {
        $root = dirname(__DIR__, 3);
        $run = (string) file_get_contents($root.'/docker/s6-overlay/messenger-consumer/run');
        $type = (string) file_get_contents($root.'/docker/s6-overlay/messenger-consumer/type');
        $healthcheck = (string) file_get_contents($root.'/docker/s6-overlay/messenger-worker-healthcheck.php');
        $servicePath = '/etc/s6-overlay/s6-rc.d/messenger-consumer';
        $bundleRegistration = '/etc/s6-overlay/user-bundles.d/user/contents.d/messenger-consumer';
        $legacyBundleRegistration = '/etc/s6-overlay/s6-rc.d/user/contents.d/messenger-consumer';

        self::assertSame('longrun', trim($type));
        self::assertStringContainsString('with-contenv', $run);
        self::assertStringContainsString('exec php ', $run);
        self::assertStringContainsString('messenger:consume async', $run);
        self::assertStringContainsString('messenger:consume', $healthcheck);
        self::assertStringContainsString('exit(0)', $healthcheck);
        self::assertStringContainsString('exit(1)', $healthcheck);

        foreach (['dev' => 'dev', 'test/performance' => 'performance', 'prod' => 'prod'] as $directory => $environment) {
            $dockerfile = (string) file_get_contents($root.'/docker/'.$directory.'/Dockerfile');
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$directory.'/compose.yaml'));
            $services = $this->stringKeyed($compose['services'] ?? null);
            $app = $this->stringKeyed($services['app'] ?? null);
            $healthcheck = $this->stringKeyed($app['healthcheck'] ?? null);
            $healthcheckTest = $this->stringList($healthcheck['test'] ?? null);

            self::assertStringContainsString('COPY docker/s6-overlay/messenger-consumer/type '.$servicePath.'/type', $dockerfile, $environment);
            self::assertStringContainsString($servicePath.'/dependencies.d/base', $dockerfile, $environment);
            self::assertStringContainsString($bundleRegistration, $dockerfile, $environment);
            self::assertStringNotContainsString($legacyBundleRegistration, $dockerfile, $environment);
            self::assertStringContainsString('USER www-data', $dockerfile, $environment);
            self::assertStringContainsString('messenger-worker-healthcheck.php', $healthcheckTest[1] ?? '', $environment);
        }
    }

    public function testApplicationDockerfilesUseThePinnedPhp85FpmNginxAlpineImage(): void
    {
        $root = dirname(__DIR__, 3);
        $image = 'serversideup/php:8.5-fpm-nginx-alpine-v5.2.9@sha256:ebbbdb499e6938d23e3821e3dcda58f6343c305f8f2322d50abf84e02f72cac5';
        $dockerfiles = [
            'docker/dev/Dockerfile' => 1,
            'docker/test/performance/Dockerfile' => 1,
            'docker/test/browser/Dockerfile.browser-app' => 1,
            'docker/test/phpunit/Dockerfile' => 1,
            'docker/prod/Dockerfile' => 2,
        ];

        foreach ($dockerfiles as $path => $expectedCount) {
            $dockerfile = (string) file_get_contents($root.'/'.$path);

            self::assertSame($expectedCount, substr_count($dockerfile, 'FROM '.$image), $path);
            self::assertStringNotContainsString('serversideup/php:8.5-cli', $dockerfile, $path);
        }
    }

    public function testLongRunningComposeServicesHaveHealthChecksAndDependenciesWaitForReadiness(): void
    {
        $root = dirname(__DIR__, 3);
        $healthChecks = [
            'docker/dev/compose.yaml' => ['database', 'redis', 'mailer', 'app'],
            'docker/prod/compose.yaml' => ['database', 'redis', 'app'],
            'docker/test/phpunit/compose.yaml' => ['database', 'redis'],
            'docker/test/browser/compose.yaml' => ['database', 'app'],
            'docker/test/conformance/compose.yaml' => ['caddy'],
            'docker/test/performance/compose.mock.yaml' => ['mock-ciam'],
            'docker/test/performance/compose.yaml' => ['database', 'redis', 'app', 'caddy'],
        ];
        $dependencies = [
            'docker/dev/compose.yaml' => [
                'app' => ['database' => 'service_healthy', 'redis' => 'service_healthy', 'mailer' => 'service_healthy', 'migrate' => 'service_completed_successfully'],
                'migrate' => ['database' => 'service_healthy'],
            ],
            'docker/prod/compose.yaml' => [
                'app' => ['database' => 'service_healthy', 'redis' => 'service_healthy', 'migrate' => 'service_completed_successfully'],
                'migrate' => ['database' => 'service_healthy'],
            ],
            'docker/test/phpunit/compose.yaml' => [
                'phpunit' => ['database' => 'service_healthy', 'redis' => 'service_healthy'],
            ],
            'docker/test/browser/compose.yaml' => [
                'app' => ['database' => 'service_healthy', 'migrate' => 'service_completed_successfully'],
                'migrate' => ['database' => 'service_healthy'],
                'browser' => ['app' => 'service_healthy'],
            ],
            'docker/test/conformance/compose.yaml' => [
                'caddy' => ['app' => 'service_healthy'],
            ],
            'docker/test/performance/compose.mock.yaml' => [
                'k6' => ['mock-ciam' => 'service_healthy'],
            ],
            'docker/test/performance/compose.yaml' => [
                'app' => [
                    'database' => 'service_healthy',
                    'redis' => 'service_healthy',
                    'signing_key_init' => 'service_completed_successfully',
                    'migrate' => 'service_completed_successfully',
                ],
                'migrate' => [
                    'database' => 'service_healthy',
                    'signing_key_init' => 'service_completed_successfully',
                ],
                'caddy' => ['app' => 'service_healthy'],
                'caddy_ca_permissions' => ['caddy' => 'service_healthy'],
                'k6' => [
                    'app' => 'service_healthy',
                    'caddy' => 'service_healthy',
                    'caddy_ca_permissions' => 'service_completed_successfully',
                ],
            ],
        ];

        foreach ($healthChecks as $path => $serviceNames) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/'.$path));
            $services = $this->stringKeyed($compose['services'] ?? null);

            foreach ($serviceNames as $serviceName) {
                self::assertArrayHasKey('healthcheck', $this->stringKeyed($services[$serviceName] ?? null), $path.' '.$serviceName);
            }
        }

        foreach ($dependencies as $path => $serviceDependencies) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/'.$path));
            $services = $this->stringKeyed($compose['services'] ?? null);

            foreach ($serviceDependencies as $serviceName => $expectedDependencies) {
                $service = $this->stringKeyed($services[$serviceName] ?? null);
                $actualDependencies = $this->stringKeyed($service['depends_on'] ?? null);

                foreach ($expectedDependencies as $dependencyName => $condition) {
                    $dependency = $this->stringKeyed($actualDependencies[$dependencyName] ?? null);

                    self::assertSame($condition, $dependency['condition'] ?? null, $path.' '.$serviceName.' -> '.$dependencyName);
                }
            }
        }

        $oneShotServices = [
            'docker/dev/compose.yaml' => ['migrate'],
            'docker/prod/compose.yaml' => ['migrate'],
            'docker/test/browser/compose.yaml' => ['migrate'],
            'docker/test/performance/compose.yaml' => ['migrate', 'signing_key_init', 'caddy_ca_permissions'],
        ];

        foreach ($oneShotServices as $path => $serviceNames) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/'.$path));
            $services = $this->stringKeyed($compose['services'] ?? null);

            foreach ($serviceNames as $serviceName) {
                self::assertArrayNotHasKey('healthcheck', $this->stringKeyed($services[$serviceName] ?? null), $path.' '.$serviceName);
            }
        }
    }

    public function testSocialProviderSettingsAreForwardedWithDisabledDefaults(): void
    {
        $root = dirname(__DIR__, 3);
        $defaults = [
            'SOCIAL_GOOGLE_ENABLED' => '0',
            'SOCIAL_GOOGLE_CLIENT_ID' => '',
            'SOCIAL_FACEBOOK_ENABLED' => '0',
            'SOCIAL_FACEBOOK_CLIENT_ID' => '',
            'SOCIAL_FACEBOOK_GRAPH_API_VERSION' => '',
            'SOCIAL_GITHUB_ENABLED' => '0',
            'SOCIAL_GITHUB_CLIENT_ID' => '',
            'SOCIAL_MICROSOFT_ENABLED' => '0',
            'SOCIAL_MICROSOFT_CLIENT_ID' => '',
            'SOCIAL_MICROSOFT_TENANT' => '',
        ];
        $secretNames = [
            'SOCIAL_GOOGLE_CLIENT_SECRET',
            'SOCIAL_FACEBOOK_CLIENT_SECRET',
            'SOCIAL_GITHUB_CLIENT_SECRET',
            'SOCIAL_MICROSOFT_CLIENT_SECRET',
        ];

        foreach (['dev', 'prod'] as $environment) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $appEnvironment = $this->stringKeyed($compose['x-app-environment'] ?? null);

            foreach ($defaults as $setting => $default) {
                self::assertSame('${'.$setting.':-'.$default.'}', $appEnvironment[$setting] ?? null, $environment.' '.$setting);
            }

            foreach ($secretNames as $secretName) {
                self::assertArrayNotHasKey($secretName, $appEnvironment, $environment.' '.$secretName);
            }
        }
    }

    public function testRuntimeMigrationJobsReuseAppConfigurationAndGateStartup(): void
    {
        $root = dirname(__DIR__, 3);

        foreach (['docker/dev/compose.yaml', 'docker/prod/compose.yaml', 'docker/test/performance/compose.yaml'] as $path) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/'.$path));
            $services = $this->stringKeyed($compose['services'] ?? null);
            $app = $this->stringKeyed($services['app'] ?? null);
            $migration = $this->stringKeyed($services['migrate'] ?? null);
            $appDependencies = $this->stringKeyed($app['depends_on'] ?? null);
            $migrationDependency = $this->stringKeyed($appDependencies['migrate'] ?? null);

            foreach (['image', 'build', 'environment', 'volumes', 'secrets', 'networks'] as $configuration) {
                self::assertSame($app[$configuration] ?? null, $migration[$configuration] ?? null, $path.' '.$configuration);
            }

            self::assertSame('www-data', $migration['user'] ?? null, $path);
            self::assertSame(['php', 'bin/console'], $migration['entrypoint'] ?? null, $path);
            self::assertSame(['doctrine:migrations:migrate', '--no-interaction'], $migration['command'] ?? null, $path);
            self::assertSame('no', $migration['restart'] ?? null, $path);
            self::assertArrayNotHasKey('healthcheck', $migration, $path);
            self::assertSame('service_completed_successfully', $migrationDependency['condition'] ?? null, $path);
        }
    }

    public function testLocalAndProductionAppsUseSigtermForGracefulShutdown(): void
    {
        $root = dirname(__DIR__, 3);

        foreach (['dev', 'prod'] as $environment) {
            $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/'.$environment.'/compose.yaml'));
            $services = $this->stringKeyed($compose['services'] ?? null);
            $app = $this->stringKeyed($services['app'] ?? null);

            self::assertSame('SIGTERM', $app['stop_signal'] ?? null, $environment);
            self::assertSame('2m', $app['stop_grace_period'] ?? null, $environment);
        }
    }

    public function testDockerDescriptorsAreGroupedByEnvironment(): void
    {
        $root = dirname(__DIR__, 3);

        foreach ([
            'docker/dev/Dockerfile',
            'docker/dev/Dockerfile.dockerignore',
            'docker/dev/compose.yaml',
            'docker/dev/compose.override.yaml',
            'docker/test/phpunit/compose.yaml',
            'docker/test/phpunit/Dockerfile',
            'docker/test/browser/compose.yaml',
            'docker/test/browser/Dockerfile.browser-app',
            'docker/test/browser/Dockerfile.browser-app.dockerignore',
            'docker/test/browser/Dockerfile.playwright',
            'docker/test/browser/Dockerfile.playwright.dockerignore',
            'docker/test/conformance/compose.yaml',
            'docker/test/conformance/Caddyfile',
            'docker/test/performance/.dockerignore',
            'docker/test/performance/Dockerfile',
            'docker/test/performance/Dockerfile.dockerignore',
            'docker/test/performance/Dockerfile.mock',
            'docker/test/performance/compose.mock.yaml',
            'docker/test/performance/compose.prod.yaml',
            'docker/test/performance/compose.yaml',
            'docker/test/performance/env.empty',
            'docker/test/performance/k6.Dockerfile',
            'docker/test/performance/k6-entrypoint.sh',
            'docker/prod/compose.yaml',
            'docker/prod/Dockerfile',
            'docker/prod/Dockerfile.dockerignore',
        ] as $path) {
            self::assertFileExists($root.'/'.$path, $path);
        }

        foreach ([
            'docker/local/Dockerfile',
            'docker/local/Dockerfile.dockerignore',
            'docker/local/compose.yaml',
            'docker/local/compose.override.yaml',
            'docker/local/compose.browser-test.yaml',
            'docker/local/compose.conformance.yaml',
            'docker/local/Dockerfile.browser-app',
            'docker/local/Dockerfile.browser-app.dockerignore',
            'docker/local/Dockerfile.playwright',
            'docker/local/Caddyfile.conformance',
            'docker/local/test/compose.yaml',
            'docker/local/test/Dockerfile',
            'docker/local/test/compose.browser-test.yaml',
            'docker/local/test/compose.conformance.yaml',
            'docker/performance/.dockerignore',
            'docker/performance/Dockerfile',
            'docker/performance/Dockerfile.dockerignore',
            'docker/performance/Dockerfile.mock',
            'docker/performance/compose.mock.yaml',
            'docker/performance/compose.prod.yaml',
            'docker/performance/compose.yaml',
            'docker/performance/env.empty',
            'docker/performance/k6.Dockerfile',
            'docker/performance/k6-entrypoint.sh',
            'docker/production/Dockerfile',
            'docker/production/compose.yaml',
            'tests/Browser/.dockerignore',
            'tests/Browser/Dockerfile',
        ] as $path) {
            self::assertFileDoesNotExist($root.'/'.$path, $path);
        }
    }

    public function testDeploymentCommandsUseEnvironmentFilesFromTheProjectRoot(): void
    {
        $root = dirname(__DIR__, 3);
        $guide = (string) file_get_contents($root.'/wiki/deployment.md');
        $dockerWorkflow = (string) file_get_contents($root.'/.github/workflows/docker.yml');

        self::assertStringContainsString('app:setup', $guide);
        self::assertStringContainsString('migrate', $guide);
        self::assertStringNotContainsString('doctrine:migrations:migrate', $guide);
        self::assertStringContainsString('--env-file .env.dev', $guide);
        self::assertStringContainsString('.env.dev.example', $guide);
        self::assertStringNotContainsString('--env-file .env -f', $guide);
        self::assertStringContainsString('--env-file .env.prod', $guide);
        self::assertStringContainsString('docker compose --env-file .env.prod -f docker/prod/compose.yaml', $guide);
        self::assertStringNotContainsString('--env-file /dev/null', $guide);
        self::assertStringContainsString('docker compose --env-file .env.test -f docker/dev/compose.yaml -f docker/dev/compose.override.yaml config --quiet', $dockerWorkflow);
        self::assertStringContainsString('docker compose --env-file .env.test -f docker/prod/compose.yaml config --quiet', $dockerWorkflow);
        self::assertStringNotContainsString('.env.prod', $dockerWorkflow);
        self::assertStringNotContainsString('--env-file /dev/null', $dockerWorkflow);
        self::assertStringNotContainsString('cp .env.dev.example .env.dev', $guide);
        self::assertStringNotContainsString('openssl genrsa', $guide);

        $testCompose = $this->stringKeyed(Yaml::parseFile($root.'/docker/test/phpunit/compose.yaml'));
        $testServices = $this->stringKeyed($testCompose['services'] ?? null);
        $phpunit = $this->stringKeyed($testServices['phpunit'] ?? null);
        $phpunitEnvironment = $this->stringKeyed($phpunit['environment'] ?? null);
        $phpunitVolumes = $phpunit['volumes'] ?? null;
        $databaseUrl = $phpunitEnvironment['DATABASE_URL'] ?? null;
        $testComposeContents = file_get_contents($root.'/docker/test/phpunit/compose.yaml');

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
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/test/conformance/compose.yaml'));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $mailer = $this->stringKeyed($services['mailer'] ?? null);
        $mailerNetworks = $this->stringKeyed($mailer['networks'] ?? null);
        $app = $this->stringKeyed($services['app'] ?? null);
        $appEnvironment = $this->stringKeyed($app['environment'] ?? null);
        $migration = $this->stringKeyed($services['migrate'] ?? null);
        $migrationEnvironment = $this->stringKeyed($migration['environment'] ?? null);
        $caddy = $this->stringKeyed($services['caddy'] ?? null);
        $caddyVolumes = $caddy['volumes'] ?? null;
        $privateKey = $appEnvironment['OAUTH_PRIVATE_KEY'] ?? null;
        $publicKey = $appEnvironment['OAUTH_PUBLIC_KEY'] ?? null;

        self::assertArrayHasKey('conformance', $mailerNetworks);
        self::assertSame('https://idp.test:9443', $appEnvironment['IDENTITY_PUBLIC_BASE_URL'] ?? null);
        self::assertSame('172.30.255.250', $appEnvironment['TRUSTED_PROXIES'] ?? null);
        self::assertIsString($privateKey);
        self::assertIsString($publicKey);
        self::assertStringContainsString('/run/conformance-keys/', $privateKey);
        self::assertStringContainsString('/run/conformance-keys/', $publicKey);
        self::assertSame($appEnvironment['OAUTH_PRIVATE_KEY'] ?? null, $migrationEnvironment['OAUTH_PRIVATE_KEY'] ?? null);
        self::assertSame($appEnvironment['OAUTH_PUBLIC_KEY'] ?? null, $migrationEnvironment['OAUTH_PUBLIC_KEY'] ?? null);
        self::assertSame($app['volumes'] ?? null, $migration['volumes'] ?? null);
        self::assertSame(['conformance'], $caddy['profiles'] ?? null);
        self::assertSame(['127.0.0.1:9443:9443'], $caddy['ports'] ?? null);
        self::assertIsArray($caddyVolumes);
        self::assertSame('../test/conformance/Caddyfile:/etc/caddy/Caddyfile:ro', $caddyVolumes[0] ?? null);
        self::assertArrayHasKey('healthcheck', $caddy);
        self::assertStringContainsString('tls internal', (string) file_get_contents($root.'/docker/test/conformance/Caddyfile'));
    }

    public function testBrowserMigrationPrerequisitePreservesSuperAdminBootstrapOrder(): void
    {
        $root = dirname(__DIR__, 3);
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/test/browser/compose.yaml'));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $app = $this->stringKeyed($services['app'] ?? null);
        $browser = $this->stringKeyed($services['browser'] ?? null);
        $migration = $this->stringKeyed($services['migrate'] ?? null);
        $migrationDependencies = $this->stringKeyed($migration['depends_on'] ?? null);
        $appDependencies = $this->stringKeyed($app['depends_on'] ?? null);
        $migrationDependency = $this->stringKeyed($appDependencies['migrate'] ?? null);
        $browserDependencies = $this->stringKeyed($browser['depends_on'] ?? null);
        $browserAppDependency = $this->stringKeyed($browserDependencies['app'] ?? null);
        $runScript = (string) file_get_contents($root.'/tests/Browser/run.sh');
        $migrationCommand = implode("\n", $this->stringList($migration['command'] ?? null));

        self::assertSame($app['image'] ?? null, $migration['image'] ?? null);
        self::assertSame($app['build'] ?? null, $migration['build'] ?? null);
        self::assertSame($app['environment'] ?? null, $migration['environment'] ?? null);
        self::assertSame('www-data', $migration['user'] ?? null);
        self::assertSame(['sh', '-ec'], $migration['entrypoint'] ?? null);
        self::assertSame('service_healthy', $this->stringKeyed($migrationDependencies['database'] ?? null)['condition'] ?? null);
        self::assertSame('service_completed_successfully', $migrationDependency['condition'] ?? null);
        self::assertSame('service_healthy', $browserAppDependency['condition'] ?? null);
        self::assertSame('no', $migration['restart'] ?? null);
        self::assertArrayNotHasKey('healthcheck', $migration);
        self::assertSame([
            "php bin/console doctrine:migrations:migrate --no-interaction 'App\\Migrations\\Version20261221115800'",
            'php tests/Browser/fixtures/account.php bootstrap',
            'php bin/console doctrine:migrations:migrate --no-interaction',
            'php tests/Browser/fixtures/account.php create',
        ], array_values(array_filter(array_map('trim', explode("\n", $migrationCommand)))));

        $databaseAndMigrationStartupPosition = strpos($runScript, 'compose up --detach database app');
        $appHealthWaitPosition = strpos($runScript, 'compose up --detach --wait --no-deps app');
        self::assertIsInt($databaseAndMigrationStartupPosition);
        self::assertIsInt($appHealthWaitPosition);
        self::assertTrue($databaseAndMigrationStartupPosition < $appHealthWaitPosition);
        self::assertStringContainsString('compose run --rm --no-deps browser npm test', $runScript);
        self::assertStringNotContainsString('doctrine:migrations:migrate', $runScript);
        self::assertStringNotContainsString('fixtures/account.php bootstrap', $runScript);
        self::assertStringNotContainsString('fixtures/account.php create', $runScript);
    }

    public function testMockPerformanceProfileUsesTestSourcesAndAnInternalNetwork(): void
    {
        $root = dirname(__DIR__, 3);
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/test/performance/compose.mock.yaml'));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $mockCiam = $this->stringKeyed($services['mock-ciam'] ?? null);
        $build = $this->stringKeyed($mockCiam['build'] ?? null);
        $mockVolumes = $mockCiam['volumes'] ?? null;
        $k6 = $this->stringKeyed($services['k6'] ?? null);
        $k6Volumes = $k6['volumes'] ?? null;
        $networks = $this->stringKeyed($compose['networks'] ?? null);
        $loadTestNetwork = $this->stringKeyed($networks['load-test'] ?? null);
        $runbook = (string) file_get_contents($root.'/tests/Performance/README.md');

        self::assertSame('../../../tests/Performance/mock', $build['context'] ?? null);
        self::assertSame('../../../docker/test/performance/Dockerfile.mock', $build['dockerfile'] ?? null);
        self::assertIsArray($mockVolumes);
        $mockProfileMount = $this->stringKeyed($mockVolumes[0] ?? null);
        self::assertSame('../../../tests/Performance/resource-profiles.mock.json', $mockProfileMount['source'] ?? null);
        self::assertIsArray($k6Volumes);
        self::assertCount(2, $k6Volumes);
        $scriptMount = $this->stringKeyed($k6Volumes[0] ?? null);
        $profileMount = $this->stringKeyed($k6Volumes[1] ?? null);
        self::assertSame('../../../tests/Performance/ciam-introspection.js', $scriptMount['source'] ?? null);
        self::assertSame('../../../tests/Performance/resource-profiles.mock.json', $profileMount['source'] ?? null);
        self::assertTrue($loadTestNetwork['internal'] ?? false);
        self::assertArrayNotHasKey('ports', $mockCiam);
        self::assertArrayNotHasKey('ports', $k6);
        self::assertStringContainsString('docker/test/performance/compose.mock.yaml', $runbook);
    }

    public function testLivePerformanceProfileLoadsConfiguredResourcesAndDedicatedLocalCredentials(): void
    {
        $root = dirname(__DIR__, 3);
        $compose = $this->stringKeyed(Yaml::parseFile($root.'/docker/test/performance/compose.yaml'));
        $services = $this->stringKeyed($compose['services'] ?? null);
        $app = $this->stringKeyed($services['app'] ?? null);
        $appBuild = $this->stringKeyed($app['build'] ?? null);
        $appVolumes = $app['volumes'] ?? null;
        $caddy = $this->stringKeyed($services['caddy'] ?? null);
        $caddyVolumes = $caddy['volumes'] ?? null;
        $k6 = $this->stringKeyed($services['k6'] ?? null);
        $environment = $this->stringKeyed($k6['environment'] ?? null);
        $script = (string) file_get_contents($root.'/tests/Performance/ciam-introspection.js');
        $runbook = (string) file_get_contents($root.'/tests/Performance/README.md');
        $profileVolumes = $k6['volumes'] ?? null;
        $envFiles = $k6['env_file'] ?? null;
        $mockProfiles = json_decode((string) file_get_contents($root.'/tests/Performance/resource-profiles.mock.json'), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($mockProfiles);
        self::assertIsArray($mockProfiles['resources'] ?? null);

        self::assertSame(['performance'], $k6['profiles'] ?? null);
        self::assertArrayNotHasKey('network_mode', $k6);
        self::assertSame(['edge'], $this->stringList($k6['networks'] ?? null));
        self::assertArrayNotHasKey('ports', $k6);
        self::assertSame('https://idp.test:9443/token', $environment['CIAM_TOKEN_URL'] ?? null);
        self::assertSame('https://idp.test:9443/introspect', $environment['CIAM_INTROSPECTION_URL'] ?? null);
        self::assertSame('/scripts/resource-profiles.json', $environment['CIAM_RESOURCE_PROFILES_FILE'] ?? null);
        self::assertSame('false', $environment['CIAM_ALLOW_LOCAL_HTTP'] ?? null);
        self::assertSame('../../..', $appBuild['context'] ?? null);
        self::assertSame('docker/test/performance/Dockerfile', $appBuild['dockerfile'] ?? null);
        self::assertIsArray($appVolumes);
        $appProjectMount = $this->stringKeyed($appVolumes[0] ?? null);
        self::assertSame('../../..', $appProjectMount['source'] ?? null);
        self::assertIsArray($caddyVolumes);
        $caddyfileMount = $this->stringKeyed($caddyVolumes[0] ?? null);
        self::assertSame('../conformance/Caddyfile', $caddyfileMount['source'] ?? null);
        self::assertIsArray($envFiles);
        self::assertCount(1, $envFiles);
        $envFile = $this->stringKeyed($envFiles[0] ?? null);
        self::assertSame('../../../../ciam-demo/.env.performance', $envFile['path'] ?? null);
        self::assertFalse($envFile['required'] ?? true);
        self::assertIsArray($profileVolumes);
        self::assertCount(3, $profileVolumes);
        $scriptMount = $this->stringKeyed($profileVolumes[0] ?? null);
        $resourceCatalogMount = $this->stringKeyed($profileVolumes[1] ?? null);
        self::assertSame('../../../tests/Performance/ciam-introspection.js', $scriptMount['source'] ?? null);
        self::assertSame('../../../../ciam-demo/config/resources.json', $resourceCatalogMount['source'] ?? null);
        self::assertSame('caddy_data:/run/caddy-data:ro', $profileVolumes[2] ?? null);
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
