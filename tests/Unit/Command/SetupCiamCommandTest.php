<?php

declare(strict_types=1);

namespace App\Tests\Unit\Command;

use App\Command\SetupCiamCommand;
use Defuse\Crypto\Key;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\DebugFormatterHelper;
use Symfony\Component\Console\Helper\HelperSet;
use Symfony\Component\Console\Helper\ProcessHelper;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Dotenv\Dotenv;
use Symfony\Component\HttpKernel\KernelInterface;

final class SetupCiamCommandTest extends TestCase
{
    private const OPTIONAL_ENVIRONMENT_VARIABLES = [
        'GEOIP_COUNTRY_DATABASE_PATH',
        'GEOIP_IPINFO_TOKEN',
        'GEOIP_ASN_DATABASE_PATH',
        'GEOIP_TIMEOUT_SECONDS',
        'LEGAL_CONSENT_RETENTION_DAYS',
        'MAXMIND_LICENSE_KEY',
        'MAXMIND_ACCOUNT_ID',
        'WEBAUTHN_RP_ID',
        'WEBAUTHN_ORIGIN',
        'ACCOUNT_PORTAL_DATA_CENTER',
        'ACCOUNT_PORTAL_HELP_USER_GUIDE_URL',
        'ACCOUNT_PORTAL_HELP_DEVELOPER_GUIDE_URL',
        'ACCOUNT_PORTAL_HELP_FAQS_URL',
        'ACCOUNT_PORTAL_HELP_SECURITY_BEST_PRACTICES_URL',
        'ACCOUNT_PORTAL_HELP_CONTACT_US_URL',
        'SOCIAL_GOOGLE_ENABLED',
        'SOCIAL_GOOGLE_CLIENT_ID',
        'SOCIAL_GOOGLE_CLIENT_SECRET',
        'SOCIAL_FACEBOOK_ENABLED',
        'SOCIAL_FACEBOOK_CLIENT_ID',
        'SOCIAL_FACEBOOK_CLIENT_SECRET',
        'SOCIAL_FACEBOOK_GRAPH_API_VERSION',
        'SOCIAL_GITHUB_ENABLED',
        'SOCIAL_GITHUB_CLIENT_ID',
        'SOCIAL_GITHUB_CLIENT_SECRET',
        'SOCIAL_MICROSOFT_ENABLED',
        'SOCIAL_MICROSOFT_CLIENT_ID',
        'SOCIAL_MICROSOFT_CLIENT_SECRET',
        'SOCIAL_MICROSOFT_TENANT',
    ];

    private string $projectDir;

    private string $fakeBin;

    private string $dockerLog;

    private string|false $originalPath;

    protected function setUp(): void
    {
        $this->projectDir = sys_get_temp_dir().'/setup-ciam-'.bin2hex(random_bytes(12));
        $this->fakeBin = $this->projectDir.'/fake-bin';
        $this->dockerLog = $this->projectDir.'/docker.log';
        $this->originalPath = getenv('PATH');

        if (!mkdir($this->projectDir, 0700) || !mkdir($this->fakeBin, 0700)) {
            throw new \RuntimeException('Unable to create setup fixture directory.');
        }

        $this->writeFakeConsole();

        $docker = $this->fakeBin.'/docker';
        $script = "#!/bin/sh\nprintf 'cwd=%s %s\\n' \"\$PWD\" \"\$*\" >> ".escapeshellarg($this->dockerLog)."\nprintf '%s\\n' 'docker stdout secret marker'\nprintf '%s\\n' 'docker stderr secret marker' >&2\nread exit_code < ".escapeshellarg($this->projectDir.'/docker-exit-code')."\nexit \"\$exit_code\"\n";
        if (file_put_contents($this->projectDir.'/docker-exit-code', '0') === false || file_put_contents($docker, $script) === false || !chmod($docker, 0700)) {
            throw new \RuntimeException('Unable to create fake Docker executable.');
        }

        putenv('PATH='.$this->fakeBin.PATH_SEPARATOR.($this->originalPath ?: ''));
    }

    protected function tearDown(): void
    {
        if (is_string($this->originalPath)) {
            putenv('PATH='.$this->originalPath);
        } else {
            putenv('PATH');
        }

        $this->removeTree($this->projectDir);
    }

    public function testNonInteractiveSetupFailsBeforeCreatingProductionEnvironment(): void
    {
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', "APP_ENV=prod\n"));

        $tester = $this->runCommand([], false);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('interactive terminal', $tester->getDisplay());
        self::assertFileDoesNotExist($this->projectDir.'/.env.prod');
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testSetupAcceptsAnExplicitLocalEnvironmentArgument(): void
    {
        $this->writeLocalTemplate();

        $tester = $this->runCommand(['local policy', 'no'], setupEnvironment: 'local');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('[Setup] Local environment selected', $tester->getDisplay());
        self::assertStringNotContainsString('Choose the CIAM environment to set up', $tester->getDisplay());
        self::assertFileExists($this->projectDir.'/.env.dev');
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testSetupRejectsAnUnknownEnvironmentArgumentBeforeCreatingFiles(): void
    {
        $this->writeLocalTemplate();

        $tester = $this->runCommand([], setupEnvironment: 'staging');

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('Environment must be either "local" or "prod".', $tester->getDisplay());
        self::assertFileDoesNotExist($this->projectDir.'/.env.dev');
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testExplicitEnvironmentStillRequiresInteractiveSetup(): void
    {
        $this->writeLocalTemplate();

        $tester = $this->runCommand([], false, setupEnvironment: 'local');

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('interactive terminal', $tester->getDisplay());
        self::assertFileDoesNotExist($this->projectDir.'/.env.dev');
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalSetupKeepsPolicyExamplePlaceholdersWithoutPrompting(): void
    {
        $this->writeLocalTemplate();
        $example = file_get_contents($this->projectDir.'/.env.dev.example');
        self::assertIsString($example);

        $tester = $this->runCommand(['local', 'local policy', 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame($example, file_get_contents($this->projectDir.'/.env.dev.example'));
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        self::assertStringContainsString('IDENTITY_TERMS_POLICY_URL=https://example.invalid/terms', $environment);
        self::assertStringContainsString('IDENTITY_PRIVACY_POLICY_URL=https://example.invalid/privacy', $environment);
        self::assertStringNotContainsString('Enter required value for IDENTITY_TERMS_POLICY_URL', $tester->getDisplay());
        self::assertStringNotContainsString('Enter required value for IDENTITY_PRIVACY_POLICY_URL', $tester->getDisplay());
        self::assertFileDoesNotExist($this->dockerLog);

        $display = $tester->getDisplay();
        self::assertStringContainsString('[Setup] Local environment selected', $display);
        self::assertStringContainsString('Local setup plan', $display);
        self::assertStringContainsString('Prepare the local environment and OAuth key configuration', $display);
        self::assertStringContainsString('Action', $display);
        self::assertStringContainsString('Status', $display);
        self::assertStringContainsString('Environment preparation', $display);
        self::assertStringContainsString('Completed', $display);
        $skippedDockerRows = array_filter(
            explode(PHP_EOL, $display),
            static fn (string $line): bool => str_contains($line, 'Local Docker support services') && str_contains($line, 'Skipped'),
        );
        self::assertCount(1, $skippedDockerRows);
        $skippedDockerRow = current($skippedDockerRows);
        self::assertIsString($skippedDockerRow);
        self::assertStringNotContainsString('Completed', $skippedDockerRow);
    }

    public function testLocalSetupDoesNotRequireBlankPrivacyPolicyUrl(): void
    {
        $this->writeLocalTemplate();
        $template = file_get_contents($this->projectDir.'/.env.dev.example');
        self::assertIsString($template);
        self::assertNotFalse(file_put_contents(
            $this->projectDir.'/.env.dev.example',
            str_replace('LOCAL_POLICY=<approved-policy>', 'LOCAL_POLICY=complete', $template),
        ));

        $tester = $this->runCommand(['local', '']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        self::assertStringContainsString('IDENTITY_PRIVACY_POLICY_URL=https://example.invalid/privacy', $environment);
        self::assertStringNotContainsString('Enter required value for IDENTITY_PRIVACY_POLICY_URL', $tester->getDisplay());
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalSetupPresentsEveryTemplateVariableAndKeepsGeneratedSecretsInVault(): void
    {
        $template = file_get_contents(dirname(__DIR__, 3).'/.env.dev.example');
        self::assertIsString($template);
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev.example', $template));

        $tester = $this->runCommand(['yes', ...$this->optionalPromptResponses(), 'no'], setupEnvironment: 'local');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        foreach ($this->templateVariableNames($template) as $name) {
            self::assertStringContainsString($name, $tester->getDisplay(), $name);
        }

        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        $values = (new Dotenv())->parse($environment, '.env.dev');
        $vault = json_decode((string) file_get_contents($this->projectDir.'/.vault.json'), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($vault);
        foreach ($this->templateVariableNames($template) as $name) {
            self::assertTrue(array_key_exists($name, $values) || isset($vault['dev'][$name]), $name);
        }

        $appSecret = $this->readVaultSecret('APP_SECRET');
        self::assertStringNotContainsString($appSecret, $tester->getDisplay());
        self::assertStringNotContainsString($appSecret, $environment);
        self::assertStringNotContainsString('APP_SECRET=', $environment);
    }

    public function testSetupRetriesInvalidChoiceAndBlankRequiredValue(): void
    {
        $this->writeLocalTemplate();

        $tester = $this->runCommand(['invalid', 'local', '', 'configured local policy', 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('invalid', $tester->getDisplay());
        self::assertSame(2, substr_count($tester->getDisplay(), 'Enter required value for LOCAL_POLICY'));
        self::assertStringContainsString('LOCAL_POLICY="configured local policy"', file_get_contents($this->projectDir.'/.env.dev'));
    }

    public function testSetupFailsCleanlyWhenInputClosesAfterBlankRequiredValue(): void
    {
        $this->writeLocalTemplate();

        $tester = $this->runCommand(['local', '']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('A value is required for LOCAL_POLICY.', $tester->getDisplay());
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalSetupGeneratesProtectedSecretsAndEncryptedSigningKeys(): void
    {
        $this->writeLocalTemplate();
        $productionEnvironment = "PRODUCTION_SECRET=keep-this-value\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod', $productionEnvironment));

        $value = "value's\\slash\$HOME; touch injected-by-setup";
        $tester = $this->runCommand(['local', $value, 'yes'], verbosity: OutputInterface::VERBOSITY_DEBUG);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('Started', $tester->getDisplay());
        self::assertFileDoesNotExist($this->projectDir.'/injected-by-setup');
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        self::assertStringContainsString('LOCAL_POLICY="value\'s\\\\slash\\$HOME; touch injected-by-setup"'.PHP_EOL, $environment);
        $values = (new Dotenv())->parse($environment, '.env.dev');
        self::assertSame($value, $values['LOCAL_POLICY']);
        self::assertSame('https://example.invalid/terms', $values['IDENTITY_TERMS_POLICY_URL']);
        self::assertStringNotContainsString('Enter required value for IDENTITY_TERMS_POLICY_URL', $tester->getDisplay());
        self::assertSame('dev', $values['APP_ENV']);
        self::assertSame($productionEnvironment, file_get_contents($this->projectDir.'/.env.prod'));

        $appSecret = $this->readVaultSecret('APP_SECRET');
        $mfaKey = $this->readVaultSecret('IDP_MFA_ENCRYPTION_KEY');
        $oauthKey = $this->readVaultSecret('OAUTH_ENCRYPTION_KEY');
        $passphrase = $this->readVaultSecret('OAUTH_PASSPHRASE');
        $sessionKeys = json_decode($this->readVaultSecret('ACCOUNT_SESSION_HMAC_KEYS'), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($sessionKeys);
        self::assertIsString($sessionKeys['v1'] ?? null);
        $sessionKey = base64_decode($sessionKeys['v1'], true);
        self::assertIsString($sessionKey);
        self::assertSame(32, strlen($sessionKey));
        self::assertStringNotContainsString('APP_SECRET=', $environment);
        self::assertStringNotContainsString('DATABASE_URL=', $environment);
        self::assertStringNotContainsString('POSTGRES_PASSWORD=', $environment);
        self::assertStringNotContainsString('REDIS_PASSWORD=', $environment);
        self::assertStringNotContainsString('OAUTH_PASSPHRASE=', $environment);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $appSecret);
        self::assertInstanceOf(Key::class, Key::loadFromAsciiSafeString($mfaKey));
        self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $oauthKey);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $passphrase);
        foreach (['ACCOUNT_SESSION_HMAC_KEYS', 'IDP_MFA_ENCRYPTION_KEY', 'OAUTH_ENCRYPTION_KEY', 'OAUTH_PASSPHRASE'] as $name) {
            self::assertStringNotContainsString('Enter required value for '.$name, $tester->getDisplay());
        }

        $privatePath = $this->projectDir.'/docker/local/keys/private.pem';
        $publicPath = $this->projectDir.'/docker/local/keys/public.pem';
        $privatePem = file_get_contents($privatePath);
        $publicPem = file_get_contents($publicPath);
        self::assertIsString($privatePem);
        self::assertIsString($publicPem);
        self::assertStringContainsString('BEGIN ENCRYPTED PRIVATE KEY', $privatePem);
        $privateKey = openssl_pkey_get_private($privatePem, $passphrase);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $privateKey);
        $details = openssl_pkey_get_details($privateKey);
        self::assertIsArray($details);
        self::assertSame($publicPem, $details['key'] ?? null);

        foreach ([$appSecret, $mfaKey, $oauthKey, $passphrase, $privatePem] as $secret) {
            self::assertStringNotContainsString($secret, $tester->getDisplay());
        }

        self::assertSame(0600, fileperms($this->projectDir.'/.env.dev') & 0777);
        self::assertSame(0700, fileperms($this->projectDir.'/docker/local/keys') & 0777);
        self::assertSame(0600, fileperms($privatePath) & 0777);
        self::assertSame(0644, fileperms($publicPath) & 0777);
        self::assertSame([], glob($this->projectDir.'/.env.dev.*.tmp'));
        self::assertSame([], glob($this->projectDir.'/docker/local/keys/.*.tmp'));

        $commands = file_get_contents($this->dockerLog);
        self::assertIsString($commands);
        self::assertStringContainsString('compose --env-file .env.dev', $commands);
        self::assertStringContainsString('up --detach --wait database mailer redis', $commands);
        self::assertStringNotContainsString('.env.local', $commands);
        self::assertCount(3, explode(PHP_EOL, trim($commands)));
        self::assertStringNotContainsString($value, $commands);
        $display = $tester->getDisplay();
        $valuePromptPosition = strpos($display, 'Enter required value for LOCAL_POLICY');
        $reviewPosition = strpos($display, 'Review the current values below.');
        self::assertIsInt($valuePromptPosition);
        self::assertIsInt($reviewPosition);
        self::assertLessThan($reviewPosition, $valuePromptPosition);
        self::assertStringContainsString($value, $display);
        self::assertStringContainsString('cwd='.realpath($this->projectDir), $commands);
        self::assertStringNotContainsString('docker stdout secret marker', $tester->getDisplay());
        self::assertStringNotContainsString('docker stderr secret marker', $tester->getDisplay());
    }

    public function testLocalSetupCanOverwriteExistingSigningKeys(): void
    {
        $this->writeLocalTemplate();
        self::assertNotFalse(mkdir($this->projectDir.'/docker/local/keys', 0700, true));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/private.pem', 'existing private key'));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/public.pem', 'existing public key'));

        $tester = $this->runCommand(['local', 'yes', 'configured local policy', 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('Force-overwrite them?', $tester->getDisplay());
        self::assertStringContainsString('Start the local Docker support services now?', $tester->getDisplay());
        self::assertNotSame('existing private key', file_get_contents($this->projectDir.'/docker/local/keys/private.pem'));
        self::assertNotSame('existing public key', file_get_contents($this->projectDir.'/docker/local/keys/public.pem'));
        self::assertFileExists($this->projectDir.'/.env.dev');
        self::assertFileDoesNotExist($this->dockerLog);
        self::assertSame(0600, fileperms($this->projectDir.'/docker/local/keys/private.pem') & 0777);
        self::assertSame(0644, fileperms($this->projectDir.'/docker/local/keys/public.pem') & 0777);
        self::assertSame([], glob($this->projectDir.'/docker/local/keys/.*.tmp'));
    }

    public function testLocalSetupCanSkipExistingSigningKeysAndContinueSetup(): void
    {
        $this->writeLocalTemplate(['GEOIP_COUNTRY_DATABASE_PATH' => '']);
        $template = file_get_contents($this->projectDir.'/.env.dev.example');
        self::assertIsString($template);
        self::assertNotFalse(file_put_contents(
            $this->projectDir.'/.env.dev.example',
            str_replace('APP_SECRET=replace-with-openssl-rand-hex-32', 'APP_SECRET=null', $template),
        ));
        $passphrase = 'existing-local-key-passphrase';
        $databasePassword = 'local-database-password';
        $redisPassword = 'local-redis-password';
        [$privatePem, $publicPem] = $this->createSigningKeyPair($passphrase);
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertNotFalse(mkdir($keyDirectory, 0700, true));
        self::assertNotFalse(file_put_contents($keyDirectory.'/private.pem', $privatePem));
        self::assertNotFalse(file_put_contents($keyDirectory.'/public.pem', $publicPem));

        $tester = $this->runCommand([
            'local',
            'no',
            sprintf('postgresql://app:%s@database:5432/identity?serverVersion=16&charset=utf8', $databasePassword),
            $passphrase,
            $databasePassword,
            $redisPassword,
            'configured local policy',
            'storage/GeoLite2-Country.mmdb',
            'yes',
        ]);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('Force-overwrite them?', $tester->getDisplay());
        self::assertStringNotContainsString('Enter required value for APP_SECRET', $tester->getDisplay());
        foreach (['ACCOUNT_SESSION_HMAC_KEYS', 'IDP_MFA_ENCRYPTION_KEY', 'OAUTH_ENCRYPTION_KEY'] as $name) {
            self::assertStringNotContainsString('Enter required value for '.$name, $tester->getDisplay());
        }
        foreach (['DATABASE_URL', 'OAUTH_PASSPHRASE', 'POSTGRES_PASSWORD', 'REDIS_PASSWORD'] as $name) {
            self::assertStringContainsString('Enter required value for '.$name, $tester->getDisplay());
        }
        self::assertStringContainsString('OAUTH_PASSPHRASE (input hidden)', $tester->getDisplay());
        self::assertStringContainsString('Enter optional value for GEOIP_COUNTRY_DATABASE_PATH', $tester->getDisplay());
        self::assertStringContainsString('Start the local Docker support services now?', $tester->getDisplay());
        self::assertSame($privatePem, file_get_contents($keyDirectory.'/private.pem'));
        self::assertSame($publicPem, file_get_contents($keyDirectory.'/public.pem'));
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $this->readVaultSecret('APP_SECRET'));
        $sessionKeys = json_decode($this->readVaultSecret('ACCOUNT_SESSION_HMAC_KEYS'), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($sessionKeys);
        self::assertIsString($sessionKeys['v1'] ?? null);
        $sessionKey = base64_decode($sessionKeys['v1'], true);
        self::assertIsString($sessionKey);
        self::assertSame(32, strlen($sessionKey));
        self::assertSame(sprintf('postgresql://app:%s@database:5432/identity?serverVersion=16&charset=utf8', $databasePassword), $this->readVaultSecret('DATABASE_URL'));
        self::assertInstanceOf(Key::class, Key::loadFromAsciiSafeString($this->readVaultSecret('IDP_MFA_ENCRYPTION_KEY')));
        self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $this->readVaultSecret('OAUTH_ENCRYPTION_KEY'));
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        $values = (new Dotenv())->parse($environment, '.env.dev');
        self::assertArrayNotHasKey('APP_SECRET', $values);
        self::assertSame($passphrase, $this->readVaultSecret('OAUTH_PASSPHRASE'));
        self::assertSame($databasePassword, $this->readVaultSecret('POSTGRES_PASSWORD'));
        self::assertSame($redisPassword, $this->readVaultSecret('REDIS_PASSWORD'));
        self::assertArrayNotHasKey('OAUTH_PASSPHRASE', $values);
        self::assertSame('storage/GeoLite2-Country.mmdb', $values['GEOIP_COUNTRY_DATABASE_PATH']);
        self::assertFileExists($this->dockerLog);
    }

    public function testLocalSetupGeneratesUnresolvedSecretsInExistingEnvironmentWithoutOverwritingConfiguredSecrets(): void
    {
        $this->writeLocalTemplate();
        $passphrase = 'preserved-local-key-passphrase';
        [$privatePem, $publicPem] = $this->createSigningKeyPair($passphrase);
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertNotFalse(mkdir($keyDirectory, 0700, true));
        self::assertNotFalse(file_put_contents($keyDirectory.'/private.pem', $privatePem));
        self::assertNotFalse(file_put_contents($keyDirectory.'/public.pem', $publicPem));
        $environment = "APP_ENV=dev\nAPP_DEBUG=1\nAPP_SECRET=preserved-app-secret\nACCOUNT_SESSION_HMAC_KEYS=generate-with-app-setup\nDATABASE_URL=postgresql://app:database-secret@database:5432/identity?serverVersion=16&charset=utf8\nIDP_MFA_ENCRYPTION_KEY=generate-with-Defuse-PHP-Encryption\nMAILER_DSN=smtp://mailer:1025\nOAUTH_ENCRYPTION_KEY=generate-with-openssl-rand-hex-16\nOAUTH_PASSPHRASE={$passphrase}\nPOSTGRES_PASSWORD=database-secret\nREDIS_PASSWORD=redis-secret\nOAUTH_PRIVATE_KEY=docker/local/keys/private.pem\nOAUTH_PUBLIC_KEY=docker/local/keys/public.pem\nLOCAL_POLICY=<approved-policy>\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));

        $tester = $this->runCommand(['no', 'configured local policy', 'no'], setupEnvironment: 'local');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        foreach (['ACCOUNT_SESSION_HMAC_KEYS', 'IDP_MFA_ENCRYPTION_KEY', 'OAUTH_ENCRYPTION_KEY', 'OAUTH_PASSPHRASE'] as $name) {
            self::assertStringNotContainsString('Enter required value for '.$name, $tester->getDisplay());
        }
        self::assertSame('preserved-app-secret', $this->readVaultSecret('APP_SECRET'));
        self::assertSame($passphrase, $this->readVaultSecret('OAUTH_PASSPHRASE'));
        $sessionKeys = json_decode($this->readVaultSecret('ACCOUNT_SESSION_HMAC_KEYS'), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($sessionKeys);
        self::assertIsString($sessionKeys['v1'] ?? null);
        $sessionKey = base64_decode($sessionKeys['v1'], true);
        self::assertIsString($sessionKey);
        self::assertSame(32, strlen($sessionKey));
        self::assertInstanceOf(Key::class, Key::loadFromAsciiSafeString($this->readVaultSecret('IDP_MFA_ENCRYPTION_KEY')));
        self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $this->readVaultSecret('OAUTH_ENCRYPTION_KEY'));
        self::assertSame($privatePem, file_get_contents($keyDirectory.'/private.pem'));
        self::assertSame($publicPem, file_get_contents($keyDirectory.'/public.pem'));
        self::assertStringNotContainsString('preserved-app-secret', $tester->getDisplay());
        self::assertStringNotContainsString($passphrase, $tester->getDisplay());
    }

    public function testLocalSetupGeneratesSigningKeysWhenExistingEnvironmentHasNoOAuthKeyConfiguration(): void
    {
        $this->writeLocalTemplate();
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', "APP_ENV=dev\nAPP_DEBUG=1\n"));

        $databasePassword = 'local-database-password';
        $redisPassword = 'local-redis-password';
        $tester = $this->runCommand([
            sprintf('postgresql://app:%s@database:5432/identity?serverVersion=16&charset=utf8', $databasePassword),
            $databasePassword,
            $redisPassword,
            'configured local policy',
            ...$this->optionalPromptResponses(),
            'no',
        ], setupEnvironment: 'local');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringNotContainsString('Force-overwrite them?', $tester->getDisplay());
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        $values = (new Dotenv())->parse($environment, '.env.dev');
        self::assertSame('docker/local/keys/private.pem', $values['OAUTH_PRIVATE_KEY'] ?? null);
        self::assertSame('docker/local/keys/public.pem', $values['OAUTH_PUBLIC_KEY'] ?? null);
        self::assertArrayNotHasKey('OAUTH_PASSPHRASE', $values);

        $passphrase = $this->readVaultSecret('OAUTH_PASSPHRASE');
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $passphrase);
        $privatePem = file_get_contents($this->projectDir.'/docker/local/keys/private.pem');
        $publicPem = file_get_contents($this->projectDir.'/docker/local/keys/public.pem');
        self::assertIsString($privatePem);
        self::assertIsString($publicPem);
        $privateKey = openssl_pkey_get_private($privatePem, $passphrase);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $privateKey);
        $details = openssl_pkey_get_details($privateKey);
        self::assertIsArray($details);
        self::assertSame($publicPem, $details['key'] ?? null);
        self::assertSame(0700, fileperms($this->projectDir.'/docker/local/keys') & 0777);
        self::assertSame(0600, fileperms($this->projectDir.'/docker/local/keys/private.pem') & 0777);
        self::assertSame(0644, fileperms($this->projectDir.'/docker/local/keys/public.pem') & 0777);
        self::assertStringNotContainsString($passphrase, $tester->getDisplay());
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalSetupRestoresMissingOAuthKeyPathsWithoutOverwritingExistingKeys(): void
    {
        $this->writeLocalTemplate();
        $passphrase = 'preserved-local-key-passphrase';
        [$privatePem, $publicPem] = $this->createSigningKeyPair($passphrase);
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertNotFalse(mkdir($keyDirectory, 0700, true));
        self::assertNotFalse(file_put_contents($keyDirectory.'/private.pem', $privatePem));
        self::assertNotFalse(file_put_contents($keyDirectory.'/public.pem', $publicPem));
        $environment = "APP_ENV=dev\nAPP_DEBUG=1\nAPP_SECRET=preserved-app-secret\nACCOUNT_SESSION_HMAC_KEYS=generate-with-app-setup\nDATABASE_URL=postgresql://app:database-secret@database:5432/identity?serverVersion=16&charset=utf8\nIDP_MFA_ENCRYPTION_KEY=generate-with-Defuse-PHP-Encryption\nMAILER_DSN=smtp://mailer:1025\nOAUTH_ENCRYPTION_KEY=generate-with-openssl-rand-hex-16\nOAUTH_PASSPHRASE={$passphrase}\nPOSTGRES_PASSWORD=database-secret\nREDIS_PASSWORD=redis-secret\nLOCAL_POLICY=<approved-policy>\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));

        $tester = $this->runCommand(['no', 'configured local policy', ...$this->optionalPromptResponses(), 'no'], setupEnvironment: 'local');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('Force-overwrite them?', $tester->getDisplay());
        self::assertSame($privatePem, file_get_contents($keyDirectory.'/private.pem'));
        self::assertSame($publicPem, file_get_contents($keyDirectory.'/public.pem'));
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        $values = (new Dotenv())->parse($environment, '.env.dev');
        self::assertSame('docker/local/keys/private.pem', $values['OAUTH_PRIVATE_KEY'] ?? null);
        self::assertSame('docker/local/keys/public.pem', $values['OAUTH_PUBLIC_KEY'] ?? null);
        self::assertSame($passphrase, $this->readVaultSecret('OAUTH_PASSPHRASE'));
        self::assertArrayNotHasKey('OAUTH_PASSPHRASE', $values);
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testNullAppSecretInExistingEnvironmentIsGeneratedInsteadOfPrompted(): void
    {
        $this->writeLocalTemplate($this->optionalEnvironmentValues());
        $passphrase = 'existing-local-key-passphrase';
        [$privatePem, $publicPem] = $this->createSigningKeyPair($passphrase);
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertNotFalse(mkdir($keyDirectory, 0700, true));
        self::assertNotFalse(file_put_contents($keyDirectory.'/private.pem', $privatePem));
        self::assertNotFalse(file_put_contents($keyDirectory.'/public.pem', $publicPem));
        $environment = "APP_ENV=dev\nAPP_DEBUG=1\nAPP_SECRET=null\nACCOUNT_SESSION_HMAC_KEYS={\"v1\":\"a2V5\"}\nDATABASE_URL=postgresql://app:database-secret@database:5432/identity?serverVersion=16&charset=utf8\nIDP_MFA_ENCRYPTION_KEY=existing-mfa-key\nMAILER_DSN=smtp://mailer:1025\nOAUTH_ENCRYPTION_KEY=existing-oauth-key\nOAUTH_PASSPHRASE={$passphrase}\nPOSTGRES_PASSWORD=database-secret\nREDIS_PASSWORD=redis-secret\nOAUTH_PRIVATE_KEY=docker/local/keys/private.pem\nOAUTH_PUBLIC_KEY=docker/local/keys/public.pem\nIDENTITY_TERMS_POLICY_URL=https://example.invalid/terms\nIDENTITY_PRIVACY_POLICY_URL=https://example.invalid/privacy\nLOCAL_POLICY=existing-policy\nLOCAL_DEFAULT=template-default\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));

        $tester = $this->runCommand(['local', 'no', 'yes', ...$this->optionalPromptResponses(), 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringNotContainsString('Enter required value for APP_SECRET', $tester->getDisplay());
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $this->readVaultSecret('APP_SECRET'));
        self::assertStringNotContainsString('APP_SECRET=', (string) file_get_contents($this->projectDir.'/.env.dev'));
        self::assertSame($privatePem, file_get_contents($keyDirectory.'/private.pem'));
        self::assertSame($publicPem, file_get_contents($keyDirectory.'/public.pem'));
    }

    public function testLocalSetupCanRegenerateKeysForExistingEnvironment(): void
    {
        $this->writeLocalTemplate();
        $passphrase = 'old-local-key-passphrase';
        [$privatePem, $publicPem] = $this->createSigningKeyPair($passphrase);
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertNotFalse(mkdir($keyDirectory, 0700, true));
        self::assertNotFalse(file_put_contents($keyDirectory.'/private.pem', $privatePem));
        self::assertNotFalse(file_put_contents($keyDirectory.'/public.pem', $publicPem));
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', "APP_ENV=dev\nAPP_SECRET=existing-secret\nACCOUNT_SESSION_HMAC_KEYS={\"v1\":\"a2V5\"}\nDATABASE_URL=postgresql://app:database-secret@database:5432/identity?serverVersion=16&charset=utf8\nIDP_MFA_ENCRYPTION_KEY=existing-mfa-key\nMAILER_DSN=smtp://mailer:1025\nOAUTH_ENCRYPTION_KEY=existing-oauth-key\nOAUTH_PASSPHRASE={$passphrase}\nPOSTGRES_PASSWORD=database-secret\nREDIS_PASSWORD=redis-secret\nOAUTH_PRIVATE_KEY=docker/local/keys/private.pem\nOAUTH_PUBLIC_KEY=docker/local/keys/public.pem\nIDENTITY_TERMS_POLICY_URL=https://example.invalid/terms\nLOCAL_POLICY=existing-policy\n"));

        $tester = $this->runCommand(['local', 'yes', ...$this->optionalPromptResponses(), 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('Force-overwrite them?', $tester->getDisplay());
        self::assertStringContainsString('Start the local Docker support services now?', $tester->getDisplay());
        self::assertNotSame($privatePem, file_get_contents($keyDirectory.'/private.pem'));
        self::assertNotSame($publicPem, file_get_contents($keyDirectory.'/public.pem'));
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        $values = (new Dotenv())->parse($environment, '.env.dev');
        self::assertNotSame($passphrase, $this->readVaultSecret('OAUTH_PASSPHRASE'));
        $newPrivatePem = file_get_contents($keyDirectory.'/private.pem');
        self::assertIsString($newPrivatePem);
        $newPrivateKey = openssl_pkey_get_private($newPrivatePem, $this->readVaultSecret('OAUTH_PASSPHRASE'));
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $newPrivateKey);
        $newKeyDetails = openssl_pkey_get_details($newPrivateKey);
        self::assertSame(file_get_contents($keyDirectory.'/public.pem'), $newKeyDetails['key'] ?? null);
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalDockerFailureReportsOnlyTheExitCodeAndSuppressesOutput(): void
    {
        $this->writeLocalTemplate();
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker-exit-code', '17'));

        $tester = $this->runCommand(['local', 'local policy', 'yes'], verbosity: OutputInterface::VERBOSITY_DEBUG);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('Docker Compose check failed with exit code 17.', $tester->getDisplay());
        self::assertStringNotContainsString('docker stdout secret marker', $tester->getDisplay());
        self::assertStringNotContainsString('docker stderr secret marker', $tester->getDisplay());
    }

    public function testLocalSetupIsUnavailableOutsideTheDevEnvironment(): void
    {
        $this->writeLocalTemplate();

        $tester = $this->runCommand(['local'], environment: 'prod');

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('available only in the dev environment', $tester->getDisplay());
        self::assertFileDoesNotExist($this->projectDir.'/.env.dev');
        self::assertDirectoryDoesNotExist($this->projectDir.'/docker');
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testNonDevEnvironmentLeavesExistingLocalTargetsUntouched(): void
    {
        $this->writeLocalTemplate();
        $environment = "EXISTING_LOCAL_ENVIRONMENT=keep-me\n";
        $privateKey = "EXISTING_PRIVATE_KEY=keep-me\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));
        self::assertNotFalse(mkdir($this->projectDir.'/docker/local/keys', 0700, true));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/private.pem', $privateKey));

        $tester = $this->runCommand(['local'], environment: 'prod');

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertSame($environment, file_get_contents($this->projectDir.'/.env.dev'));
        self::assertSame($privateKey, file_get_contents($this->projectDir.'/docker/local/keys/private.pem'));
        self::assertFileDoesNotExist($this->projectDir.'/docker/local/keys/public.pem');
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalSetupLeavesNoPartialFilesWhenTheTemplateIsInvalid(): void
    {
        $template = "APP_ENV=dev\nAPP_SECRET=replace-with-openssl-rand-hex-32\nIDP_MFA_ENCRYPTION_KEY=generate-with-Defuse-PHP-Encryption\nOAUTH_ENCRYPTION_KEY=generate-with-openssl-rand-hex-16\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev.example', $template));

        $tester = $this->runCommand(['local']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('Unable to initialize the local environment safely.', $tester->getDisplay());
        self::assertFileDoesNotExist($this->projectDir.'/.env.dev');
        self::assertDirectoryDoesNotExist($this->projectDir.'/docker');
    }

    public function testLocalSetupPreservesExistingEnvironmentAndKeys(): void
    {
        $this->writeLocalTemplate();
        $passphrase = 'preserve-passphrase';
        [$existingPrivateKey, $existingPublicKey] = $this->createSigningKeyPair($passphrase);
        $existing = "APP_SECRET=preserve-me\nACCOUNT_SESSION_HMAC_KEYS='{\"v1\":\"a2V5\"}'\nDATABASE_URL=postgresql://app:database-secret@database:5432/identity?serverVersion=16&charset=utf8\nPOSTGRES_PASSWORD=database-secret\nREDIS_PASSWORD=redis-secret\nIDP_MFA_ENCRYPTION_KEY=preserve-mfa-key\nMAILER_DSN=smtp://mailer:1025\nOAUTH_ENCRYPTION_KEY=preserve-oauth-key\nOAUTH_PASSPHRASE={$passphrase}\nOAUTH_PRIVATE_KEY=docker/local/keys/private.pem\nOAUTH_PUBLIC_KEY=docker/local/keys/public.pem\nLOCAL_POLICY=<approved-policy>\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $existing));
        self::assertNotFalse(mkdir($this->projectDir.'/docker/local/keys', 0700, true));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/private.pem', $existingPrivateKey));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/public.pem', $existingPublicKey));

        $tester = $this->runCommand(['local', 'no', 'existing-policy', 'yes']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        $contents = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($contents);
        $values = (new Dotenv())->parse($contents, '.env.dev');
        foreach (['APP_SECRET', 'ACCOUNT_SESSION_HMAC_KEYS', 'DATABASE_URL', 'IDP_MFA_ENCRYPTION_KEY', 'MAILER_DSN', 'OAUTH_ENCRYPTION_KEY', 'OAUTH_PASSPHRASE', 'POSTGRES_PASSWORD', 'REDIS_PASSWORD'] as $name) {
            self::assertArrayNotHasKey($name, $values);
            self::assertNotSame('', $this->readVaultSecret($name));
        }
        self::assertSame('preserve-me', $this->readVaultSecret('APP_SECRET'));
        self::assertSame('{"v1":"a2V5"}', $this->readVaultSecret('ACCOUNT_SESSION_HMAC_KEYS'));
        self::assertSame('preserve-mfa-key', $this->readVaultSecret('IDP_MFA_ENCRYPTION_KEY'));
        self::assertSame('preserve-oauth-key', $this->readVaultSecret('OAUTH_ENCRYPTION_KEY'));
        self::assertSame($passphrase, $this->readVaultSecret('OAUTH_PASSPHRASE'));
        self::assertSame('existing-policy', $values['LOCAL_POLICY']);
        self::assertSame('dev', $values['APP_ENV']);
        self::assertSame(0600, fileperms($this->projectDir.'/.env.dev') & 0777);
        self::assertSame($existingPrivateKey, file_get_contents($this->projectDir.'/docker/local/keys/private.pem'));
        self::assertSame($existingPublicKey, file_get_contents($this->projectDir.'/docker/local/keys/public.pem'));

        $display = $tester->getDisplay();
        $valuePromptPosition = strpos($display, 'Enter required value for LOCAL_POLICY');
        $reviewPosition = strpos($display, 'Review the current values below.');
        $dockerPromptPosition = strpos($display, 'Start the local Docker support services now?');
        self::assertIsInt($valuePromptPosition);
        self::assertIsInt($reviewPosition);
        self::assertIsInt($dockerPromptPosition);
        self::assertLessThan($dockerPromptPosition, $valuePromptPosition);
        self::assertLessThan($dockerPromptPosition, $reviewPosition);

        $commands = file_get_contents($this->dockerLog);
        self::assertIsString($commands);
        self::assertStringContainsString('compose --env-file .env.dev', $commands);
    }

    public function testLocalPromptsOptionalValuesAndKeepsExistingValuesWhenLeftBlank(): void
    {
        $optionalValues = $this->optionalEnvironmentValues();
        $this->writeLocalTemplate($optionalValues);
        $passphrase = 'existing-passphrase';
        [$privatePem, $publicPem] = $this->createSigningKeyPair($passphrase);
        $environment = "APP_SECRET=existing-secret\nACCOUNT_SESSION_HMAC_KEYS={\"v1\":\"a2V5\"}\nDATABASE_URL=postgresql://app:database-secret@database:5432/identity?serverVersion=16&charset=utf8\nPOSTGRES_PASSWORD=database-secret\nREDIS_PASSWORD=redis-secret\nIDP_MFA_ENCRYPTION_KEY=existing-mfa-key\nMAILER_DSN=smtp://mailer:1025\nOAUTH_ENCRYPTION_KEY=existing-oauth-key\nOAUTH_PASSPHRASE={$passphrase}\nOAUTH_PRIVATE_KEY=docker/local/keys/private.pem\nOAUTH_PUBLIC_KEY=docker/local/keys/public.pem\nLOCAL_POLICY=existing-policy\nGEOIP_COUNTRY_DATABASE_PATH=existing-country.mmdb\nGEOIP_IPINFO_TOKEN=existing-ipinfo-token\nSOCIAL_GOOGLE_ENABLED=1\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));
        self::assertNotFalse(mkdir($this->projectDir.'/docker/local/keys', 0700, true));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/private.pem', $privatePem));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/public.pem', $publicPem));
        $dataCenter = 'west-"shared"\\$region';

        $tester = $this->runCommand(['local', 'no', 'yes', ...$this->optionalPromptResponses(['ACCOUNT_PORTAL_DATA_CENTER' => $dataCenter]), 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        $contents = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($contents);
        $values = (new Dotenv())->parse($contents, '.env.dev');
        $optionalValues['GEOIP_COUNTRY_DATABASE_PATH'] = 'existing-country.mmdb';
        self::assertSame('existing-ipinfo-token', $this->readVaultSecret('GEOIP_IPINFO_TOKEN'));
        $optionalValues['SOCIAL_GOOGLE_ENABLED'] = '1';
        $optionalValues['ACCOUNT_PORTAL_DATA_CENTER'] = $dataCenter;
        foreach ($optionalValues as $name => $value) {
            if ($name !== 'GEOIP_IPINFO_TOKEN') {
                self::assertSame($value, $values[$name] ?? null, $name);
            }
            self::assertStringContainsString('Enter optional value for '.$name, $tester->getDisplay());
        }
        self::assertStringContainsString('GEOIP_IPINFO_TOKEN (input hidden)', $tester->getDisplay());
        self::assertStringNotContainsString('existing-ipinfo-token', $tester->getDisplay());
        self::assertSame(0600, fileperms($this->projectDir.'/.env.dev') & 0777);
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalSetupRejectsExistingSigningKeysWithoutTheirOAuthPassphrase(): void
    {
        $this->writeLocalTemplate();
        $environment = "APP_SECRET=preserve-me\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));
        self::assertNotFalse(mkdir($this->projectDir.'/docker/local/keys', 0700, true));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/private.pem', 'existing private key'));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/public.pem', 'existing public key'));

        $tester = $this->runCommand(['local', 'no']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('missing its generated OAuth key configuration', $tester->getDisplay());
        $environmentAfterSetup = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environmentAfterSetup);
        $values = (new Dotenv())->parse($environmentAfterSetup, '.env.dev');
        self::assertSame('replace-with-openssl-rand-hex-32', $values['APP_SECRET'] ?? null);
        self::assertSame('docker/local/keys/private.pem', $values['OAUTH_PRIVATE_KEY'] ?? null);
        self::assertSame('docker/local/keys/public.pem', $values['OAUTH_PUBLIC_KEY'] ?? null);
        self::assertSame('generate-with-app-setup', $values['OAUTH_PASSPHRASE'] ?? null);
        self::assertSame('preserve-me', $this->readVaultSecret('APP_SECRET'));
        self::assertSame('existing private key', file_get_contents($this->projectDir.'/docker/local/keys/private.pem'));
        self::assertSame('existing public key', file_get_contents($this->projectDir.'/docker/local/keys/public.pem'));
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalSetupFailsWhenExistingEnvironmentIsMissingAnOAuthKeyFile(): void
    {
        $this->writeLocalTemplate();
        $environment = "OAUTH_PASSPHRASE=existing-passphrase\nOAUTH_PRIVATE_KEY=docker/local/keys/private.pem\nOAUTH_PUBLIC_KEY=docker/local/keys/public.pem\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));
        self::assertNotFalse(mkdir($this->projectDir.'/docker/local/keys', 0700, true));
        self::assertNotFalse(file_put_contents($this->projectDir.'/docker/local/keys/private.pem', 'existing private key'));

        $tester = $this->runCommand(['local', 'no']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('missing its generated OAuth key configuration', $tester->getDisplay());
        self::assertStringContainsString('public.pem', $tester->getDisplay());
        $environmentAfterSetup = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environmentAfterSetup);
        $values = (new Dotenv())->parse($environmentAfterSetup, '.env.dev');
        self::assertSame('generate-with-app-setup', $values['OAUTH_PASSPHRASE'] ?? null);
        self::assertSame('existing-passphrase', $this->readVaultSecret('OAUTH_PASSPHRASE'));
        self::assertSame('docker/local/keys/private.pem', $values['OAUTH_PRIVATE_KEY']);
        self::assertSame('docker/local/keys/public.pem', $values['OAUTH_PUBLIC_KEY']);
        self::assertSame('existing private key', file_get_contents($this->projectDir.'/docker/local/keys/private.pem'));
        self::assertFileDoesNotExist($this->projectDir.'/docker/local/keys/public.pem');
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalSetupRejectsSymlinkedKeyDirectoryBeforeRunningDocker(): void
    {
        $this->writeLocalTemplate();
        $outsideDirectory = $this->projectDir.'/outside';
        self::assertTrue(mkdir($outsideDirectory, 0700));
        self::assertTrue(symlink($outsideDirectory, $this->projectDir.'/docker'));

        $tester = $this->runCommand(['local']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('Unsafe local directory: docker.', $tester->getDisplay());
        self::assertDirectoryDoesNotExist($outsideDirectory.'/local/keys');
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testLocalSetupRejectsSymlinkedEnvironmentTargetWithoutFollowingIt(): void
    {
        $this->writeLocalTemplate();
        $sensitiveFile = $this->projectDir.'/existing';
        $contents = "EXISTING_FILE=keep-me\n";
        self::assertNotFalse(file_put_contents($sensitiveFile, $contents));
        self::assertTrue(symlink($sensitiveFile, $this->projectDir.'/.env.dev'));

        $tester = $this->runCommand(['local']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertSame($contents, file_get_contents($sensitiveFile));
        self::assertDirectoryDoesNotExist($this->projectDir.'/docker');
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testProductionSetupWritesProtectedEnvAndValidatesBeforeBuild(): void
    {
        $template = "APP_ENV=prod\nAPP_SECRET=<inject-from-secret-manager>\nPUBLIC_LABEL=<public-label>\nIDENTITY_TERMS_POLICY_URL=https://example.invalid/terms\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', $template));
        $secret = 'production-app-secret';

        $tester = $this->runCommand([$secret, 'ciam production', 'https://identity.example.test/terms', 'yes'], setupEnvironment: 'prod');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('[Setup] Production environment selected', $tester->getDisplay());
        self::assertStringNotContainsString('Choose the CIAM environment to set up', $tester->getDisplay());
        self::assertStringContainsString('Production setup plan', $tester->getDisplay());
        self::assertStringContainsString('Validate production Compose and build the image (if confirmed)', $tester->getDisplay());
        self::assertStringContainsString('Production Docker image build', $tester->getDisplay());
        self::assertStringContainsString('Built', $tester->getDisplay());
        $environment = file_get_contents($this->projectDir.'/.env.prod');
        self::assertSame("APP_ENV=prod\nPUBLIC_LABEL=\"ciam production\"\nIDENTITY_TERMS_POLICY_URL=\"https://identity.example.test/terms\"\n", $environment);
        self::assertSame($secret, $this->readVaultSecret('APP_SECRET', 'prod'));
        self::assertStringNotContainsString($secret, $environment);
        self::assertSame(0600, fileperms($this->projectDir.'/.env.prod') & 0777);
        self::assertFalse(is_link($this->projectDir.'/.env.prod'));
        self::assertStringContainsString('ciam production', $tester->getDisplay());
        self::assertStringContainsString('https://identity.example.test/terms', $tester->getDisplay());
        self::assertStringNotContainsString($secret, $tester->getDisplay());

        $commands = file_get_contents($this->dockerLog);
        self::assertIsString($commands);
        self::assertStringContainsString('config --quiet', $commands);
        self::assertStringContainsString('build --pull', $commands);
        self::assertLessThan(strpos($commands, 'build --pull'), strpos($commands, 'config --quiet'));
    }

    public function testProductionSetupRepromptsAfterBlankTermsPolicyUrlBeforeSkippingDocker(): void
    {
        $template = "APP_ENV=prod\nPUBLIC_LABEL=<public-label>\nIDENTITY_TERMS_POLICY_URL=https://example.invalid/terms\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', $template));

        $tester = $this->runCommand(['prod', 'ciam production', '', 'https://identity.example.test/terms', 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame(2, substr_count($tester->getDisplay(), 'Enter required value for IDENTITY_TERMS_POLICY_URL'));
        self::assertStringContainsString('IDENTITY_TERMS_POLICY_URL="https://identity.example.test/terms"', (string) file_get_contents($this->projectDir.'/.env.prod'));
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testProductionSetupRepromptsAfterWhitespaceOnlyTermsPolicyUrlBeforeSkippingDocker(): void
    {
        $template = "APP_ENV=prod\nPUBLIC_LABEL=<public-label>\nIDENTITY_TERMS_POLICY_URL=https://example.invalid/terms\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', $template));

        $tester = $this->runCommand(['prod', 'ciam production', " \t ", 'https://identity.example.test/terms', 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame(2, substr_count($tester->getDisplay(), 'Enter required value for IDENTITY_TERMS_POLICY_URL'));
        self::assertStringContainsString('IDENTITY_TERMS_POLICY_URL="https://identity.example.test/terms"', (string) file_get_contents($this->projectDir.'/.env.prod'));
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testProductionSetupRepromptsAfterBlankPrivacyPolicyUrlBeforeSkippingDocker(): void
    {
        $template = "APP_ENV=prod\nIDENTITY_PRIVACY_POLICY_URL=https://example.invalid/privacy\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', $template));

        $tester = $this->runCommand(['prod', '', 'https://identity.example.test/privacy', 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame(2, substr_count($tester->getDisplay(), 'Enter required value for IDENTITY_PRIVACY_POLICY_URL'));
        self::assertStringContainsString('IDENTITY_PRIVACY_POLICY_URL="https://identity.example.test/privacy"', (string) file_get_contents($this->projectDir.'/.env.prod'));
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testProductionSetupRepromptsForBlankRequiredSettingsAndSkipsDocker(): void
    {
        $requiredValues = [
            'DATABASE_URL' => 'postgresql://identity:database-secret@database:5432/identity?serverVersion=16&charset=utf8',
            'POSTGRES_USER' => 'identity',
            'POSTGRES_PASSWORD' => 'database-secret',
            'REDIS_PASSWORD' => 'redis-secret',
            'DEFAULT_URI' => 'https://identity.example.test',
            'IDENTITY_FROM_EMAIL' => 'no-reply@identity.example.test',
            'IDENTITY_PUBLIC_BASE_URL' => 'https://identity.example.test',
            'MAILER_DSN' => 'smtp://mailer:1025',
            'MESSENGER_TRANSPORT_DSN' => 'redis://:redis-secret@redis:6379/async',
        ];
        $template = ['APP_ENV=prod'];
        $inputs = ['prod'];
        foreach ($requiredValues as $name => $value) {
            $template[] = $name.'=<required-value>';
            $inputs[] = '';
            $inputs[] = " \t ";
            $inputs[] = $value;
        }
        $inputs[] = 'no';
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', implode(PHP_EOL, $template).PHP_EOL));

        $tester = $this->runCommand($inputs);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        $environment = file_get_contents($this->projectDir.'/.env.prod');
        self::assertIsString($environment);
        $values = (new Dotenv())->parse($environment, '.env.prod');
        $secretNames = ['DATABASE_URL', 'POSTGRES_PASSWORD', 'REDIS_PASSWORD', 'MAILER_DSN', 'MESSENGER_TRANSPORT_DSN'];
        foreach ($requiredValues as $name => $value) {
            if (in_array($name, $secretNames, true)) {
                self::assertSame($value, $this->readVaultSecret($name, 'prod'), $name);
                self::assertArrayNotHasKey($name, $values, $name);
                self::assertStringNotContainsString($value, $tester->getDisplay(), $name);
            } else {
                self::assertSame($value, $values[$name] ?? null, $name);
            }
            self::assertSame(3, substr_count($tester->getDisplay(), 'Enter required value for '.$name));
        }
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testProductionDatabaseUrlPromptShowsPostgreSqlSample(): void
    {
        $databaseUrl = 'postgresql://identity:database-secret@database.example.test:5432/identity?serverVersion=16&charset=utf8';
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', "APP_ENV=prod\nDATABASE_URL=<required-value>\n"));

        $tester = $this->runCommand(['prod', $databaseUrl, 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('Example: postgresql://USER:PASSWORD@HOST:5432/DATABASE?serverVersion=16&charset=utf8', $tester->getDisplay());
        self::assertSame($databaseUrl, $this->readVaultSecret('DATABASE_URL', 'prod'));
        self::assertStringNotContainsString($databaseUrl, $tester->getDisplay());
    }

    public function testProductionDatabaseUrlRejectsNonPostgreSqlAndReprompts(): void
    {
        $databaseUrl = 'postgresql://identity:database-secret@database.example.test:5432/identity?serverVersion=16&charset=utf8';
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', "APP_ENV=prod\nDATABASE_URL=<required-value>\n"));

        $tester = $this->runCommand(['prod', 'mysql://identity:secret@database:3306/identity', $databaseUrl, 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame(2, substr_count($tester->getDisplay(), 'Enter required value for DATABASE_URL'));
        self::assertStringContainsString('DATABASE_URL must be a PostgreSQL connection URL', $tester->getDisplay());
        self::assertSame($databaseUrl, $this->readVaultSecret('DATABASE_URL', 'prod'));
    }

    public function testLocalSetupRepromptsForBlankRequiredValuesBeforeSkippingDocker(): void
    {
        $this->writeLocalTemplate();

        $tester = $this->runCommand(['local', '', " \t ", 'configured local policy', 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame(3, substr_count($tester->getDisplay(), 'Enter required value for LOCAL_POLICY'));
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        self::assertSame('configured local policy', (new Dotenv())->parse($environment, '.env.dev')['LOCAL_POLICY']);
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testProductionSetupDoesNotStartDockerWhenRequiredValueRemainsBlank(): void
    {
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', "APP_ENV=prod\nDEFAULT_URI=<identity-uri>\n"));

        $tester = $this->runCommand(['prod', '']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertSame(2, substr_count($tester->getDisplay(), 'Enter required value for DEFAULT_URI'));
        self::assertStringContainsString('DEFAULT_URI=<identity-uri>', (string) file_get_contents($this->projectDir.'/.env.prod'));
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testProductionSecretPromptIsNotDisplayed(): void
    {
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', "APP_SECRET=<inject-from-secret-manager>\n"));
        $secret = 'never-display-this-secret';

        $tester = $this->runCommand(['prod', $secret, 'yes']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('APP_SECRET (input hidden)', $tester->getDisplay());
        self::assertStringNotContainsString($secret, $tester->getDisplay());
        self::assertSame('never-display-this-secret', $this->readVaultSecret('APP_SECRET', 'prod'));
        self::assertStringNotContainsString('APP_SECRET=', (string) file_get_contents($this->projectDir.'/.env.prod'));
        self::assertSame(0600, fileperms($this->projectDir.'/.env.prod') & 0777);

        $commands = file_get_contents($this->dockerLog);
        self::assertIsString($commands);
        self::assertStringNotContainsString($secret, $commands);
    }

    public function testSocialSsoOptOutDisablesProvidersAndSkipsSocialPrompts(): void
    {
        $optionalValues = $this->optionalEnvironmentValues();
        $optionalValues['SOCIAL_GOOGLE_ENABLED'] = '1';
        $optionalValues['SOCIAL_FACEBOOK_ENABLED'] = '1';
        $optionalValues['SOCIAL_GOOGLE_CLIENT_ID'] = 'existing-google-client';
        $this->writeLocalTemplate($optionalValues);

        $tester = $this->runCommand([
            'configured local policy',
            'no',
            ...array_slice($this->optionalPromptResponses(), 0, 15),
            'no',
        ], setupEnvironment: 'local');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('Do you want to configure social SSO settings?', $tester->getDisplay());
        self::assertStringNotContainsString('Enter optional value for SOCIAL_', $tester->getDisplay());
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        $values = (new Dotenv())->parse($environment, '.env.dev');
        self::assertSame('0', $values['SOCIAL_GOOGLE_ENABLED']);
        self::assertSame('0', $values['SOCIAL_FACEBOOK_ENABLED']);
        self::assertSame('0', $values['SOCIAL_GITHUB_ENABLED']);
        self::assertSame('0', $values['SOCIAL_MICROSOFT_ENABLED']);
        self::assertSame('existing-google-client', $values['SOCIAL_GOOGLE_CLIENT_ID']);
    }

    public function testBlankSocialSsoConfirmationPreservesExistingProviderStates(): void
    {
        $optionalValues = $this->optionalEnvironmentValues();
        $optionalValues['SOCIAL_GOOGLE_ENABLED'] = '1';
        $optionalValues['SOCIAL_FACEBOOK_ENABLED'] = '1';
        $this->writeLocalTemplate($optionalValues);

        $tester = $this->runCommand([
            'configured local policy',
            '',
            ...$this->optionalPromptResponses(),
            'no',
        ], setupEnvironment: 'local');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        $values = (new Dotenv())->parse($environment, '.env.dev');
        self::assertSame('1', $values['SOCIAL_GOOGLE_ENABLED']);
        self::assertSame('1', $values['SOCIAL_FACEBOOK_ENABLED']);
        self::assertSame('0', $values['SOCIAL_GITHUB_ENABLED']);
        self::assertSame('0', $values['SOCIAL_MICROSOFT_ENABLED']);
    }

    public function testSocialSsoOptInPromptsForProviderValues(): void
    {
        $this->writeLocalTemplate($this->optionalEnvironmentValues());

        $tester = $this->runCommand([
            'configured local policy',
            'yes',
            ...$this->optionalPromptResponses(['SOCIAL_GOOGLE_ENABLED' => '1', 'SOCIAL_GOOGLE_CLIENT_ID' => 'google-client']),
            'no',
        ], setupEnvironment: 'local');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertStringContainsString('Do you want to configure social SSO settings?', $tester->getDisplay());
        self::assertStringContainsString('Social sign-in is enabled only when its *_ENABLED value is 1.', $tester->getDisplay());
        foreach (array_filter(self::OPTIONAL_ENVIRONMENT_VARIABLES, static fn (string $name): bool => str_starts_with($name, 'SOCIAL_')) as $name) {
            self::assertStringContainsString('Enter optional value for '.$name, $tester->getDisplay(), $name);
        }
        $environment = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environment);
        $values = (new Dotenv())->parse($environment, '.env.dev');
        self::assertSame('1', $values['SOCIAL_GOOGLE_ENABLED']);
        self::assertSame('google-client', $values['SOCIAL_GOOGLE_CLIENT_ID']);
    }

    public function testProductionPromptsOptionalValuesPreservesDefaultsAndHidesSecrets(): void
    {
        $optionalValues = $this->optionalEnvironmentValues();
        $template = ['APP_ENV=prod'];
        foreach ($optionalValues as $name => $value) {
            $template[] = $name.'='.$value;
        }
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', implode(PHP_EOL, $template).PHP_EOL));
        $secret = "new'\"\\client\$secret";

        $tester = $this->runCommand(['prod', 'yes', ...$this->optionalPromptResponses(['SOCIAL_GOOGLE_CLIENT_SECRET' => $secret]), 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        $contents = file_get_contents($this->projectDir.'/.env.prod');
        self::assertIsString($contents);
        $values = (new Dotenv())->parse($contents, '.env.prod');
        $optionalValues['SOCIAL_GOOGLE_CLIENT_SECRET'] = $secret;
        self::assertSame($secret, $this->readVaultSecret('SOCIAL_GOOGLE_CLIENT_SECRET', 'prod'));
        self::assertArrayNotHasKey('SOCIAL_GOOGLE_CLIENT_SECRET', $values);
        foreach ($optionalValues as $name => $value) {
            if ($name !== 'SOCIAL_GOOGLE_CLIENT_SECRET') {
                self::assertSame($value, $values[$name] ?? null, $name);
            }
            self::assertStringContainsString('Enter optional value for '.$name, $tester->getDisplay());
        }
        self::assertStringContainsString('SOCIAL_GOOGLE_CLIENT_SECRET (input hidden)', $tester->getDisplay());
        self::assertStringNotContainsString($secret, $tester->getDisplay());
        self::assertStringNotContainsString('Enter required value for GEOIP_IPINFO_TOKEN', $tester->getDisplay());
        self::assertStringNotContainsString('Enter required value for MAXMIND_LICENSE_KEY', $tester->getDisplay());
        self::assertSame(0600, fileperms($this->projectDir.'/.env.prod') & 0777);
        self::assertFileDoesNotExist($this->dockerLog);

        $tester = $this->runCommand(['prod', 'yes', ...$this->optionalPromptResponses(), 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame($secret, $this->readVaultSecret('SOCIAL_GOOGLE_CLIENT_SECRET', 'prod'));
        self::assertStringNotContainsString($secret, $tester->getDisplay());
    }

    public function testProductionSetupPresentsEveryTemplateVariableWithoutExposingSecrets(): void
    {
        $template = "APP_ENV=prod\nAPP_SECRET=<inject-from-secret-manager>\nPUBLIC_LABEL=\"ciam production\"\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', $template));
        $secret = 'never-display-this-secret';

        $tester = $this->runCommand([$secret, 'no'], setupEnvironment: 'prod');

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        foreach ($this->templateVariableNames($template) as $name) {
            self::assertStringContainsString($name, $tester->getDisplay(), $name);
        }
        self::assertStringContainsString('secret values are hidden', $tester->getDisplay());
        self::assertStringContainsString('ciam production', $tester->getDisplay());
        self::assertStringNotContainsString($secret, $tester->getDisplay());
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testProductionPreservesExistingValuesAndSkipsDockerWhenNotConfirmed(): void
    {
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', "APP_ENV=prod\nAPP_SECRET=<inject-from-secret-manager>\nPUBLIC_LABEL=<public-label>\nWEBAUTHN_RP_ID=<rp-id>\n"));
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod', "APP_SECRET=existing-secret\nPUBLIC_LABEL=<public-label>\n"));

        $tester = $this->runCommand(['prod', 'configured label', 'configured-rp-id', 'no']);

        self::assertSame(Command::SUCCESS, $tester->getStatusCode());
        self::assertSame('existing-secret', $this->readVaultSecret('APP_SECRET', 'prod'));
        self::assertSame("PUBLIC_LABEL=\"configured label\"\nAPP_ENV=prod\nWEBAUTHN_RP_ID=\"configured-rp-id\"\n", file_get_contents($this->projectDir.'/.env.prod'));
        self::assertSame(0600, fileperms($this->projectDir.'/.env.prod') & 0777);
        self::assertFileDoesNotExist($this->dockerLog);

        $display = $tester->getDisplay();
        $valuePromptPosition = strpos($display, 'Enter required value for PUBLIC_LABEL');
        $optionalPromptPosition = strpos($display, 'Enter optional value for WEBAUTHN_RP_ID');
        $reviewPosition = strpos($display, 'Review the current values below.');
        $dockerPromptPosition = strpos($display, 'Validate and build the production Docker image now?');
        self::assertIsInt($valuePromptPosition);
        self::assertIsInt($optionalPromptPosition);
        self::assertIsInt($reviewPosition);
        self::assertIsInt($dockerPromptPosition);
        self::assertLessThan($reviewPosition, $valuePromptPosition);
        self::assertLessThan($reviewPosition, $optionalPromptPosition);
        self::assertLessThan($dockerPromptPosition, $reviewPosition);
        self::assertStringContainsString('configured label', $display);
        self::assertStringContainsString('configured-rp-id', $display);
        self::assertStringNotContainsString('<public-label>', $display);
        self::assertStringNotContainsString('<rp-id>', $display);
        self::assertStringNotContainsString('existing-secret', $display);
    }

    public function testProductionRejectsSymlinkEnvironmentFileBeforeCompose(): void
    {
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', "APP_ENV=prod\n"));
        self::assertTrue(symlink($this->projectDir.'/.env.prod.example', $this->projectDir.'/.env.prod'));

        $tester = $this->runCommand(['prod']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('.env.prod must be a regular file, not a symlink.', $tester->getDisplay());
        self::assertTrue(is_link($this->projectDir.'/.env.prod'));
        self::assertFileDoesNotExist($this->dockerLog);
    }

    public function testProductionRejectsRemainingPlaceholdersBeforeCompose(): void
    {
        $template = "APP_ENV=prod\n# unresolved <operator-value>\nPUBLIC_LABEL=complete\n";
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod.example', $template));

        $tester = $this->runCommand(['prod']);

        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('still contains template placeholders', $tester->getDisplay());
        self::assertFileDoesNotExist($this->dockerLog);
    }

    /**
     * @param list<string>       $inputs
     * @param 8|16|32|64|128|256 $verbosity
     */
    private function runCommand(array $inputs, bool $interactive = true, string $environment = 'dev', int $verbosity = OutputInterface::VERBOSITY_NORMAL, ?string $setupEnvironment = null): CommandTester
    {
        $kernel = $this->createStub(KernelInterface::class);
        $kernel->method('getEnvironment')->willReturn($environment);
        $command = new SetupCiamCommand($kernel, $this->projectDir);
        $command->setHelperSet(new HelperSet([new DebugFormatterHelper(), new ProcessHelper()]));
        $tester = new CommandTester($command, verbosity: $verbosity);
        $tester->setInputs($inputs);
        $arguments = null === $setupEnvironment ? [] : ['environment' => $setupEnvironment];
        $tester->execute($arguments, ['interactive' => $interactive]);

        return $tester;
    }

    private function writeFakeConsole(): void
    {
        self::assertNotFalse(mkdir($this->projectDir.'/bin', 0700));
        $script = <<<'PHP'
<?php
$arguments = array_slice($argv, 1);
$command = array_shift($arguments);
$environment = 'dev';
$name = null;
foreach ($arguments as $argument) {
    if (str_starts_with($argument, '--env=')) {
        $environment = substr($argument, strlen('--env='));
    } elseif ($argument !== '-') {
        $name = $argument;
    }
}
$projectDir = dirname(__DIR__);
$vaultPath = $projectDir.'/.vault.json';
$vault = is_file($vaultPath) ? json_decode((string) file_get_contents($vaultPath), true, flags: JSON_THROW_ON_ERROR) : [];
if ($command === 'secrets:set' && is_string($name)) {
    $value = stream_get_contents(STDIN);
    $failurePath = $projectDir.'/.fail-secret-name';
    if (is_file($failurePath) && trim((string) file_get_contents($failurePath)) === $name) {
        exit(1);
    }
    $vault[$environment][$name] = base64_encode((string) $value);
    file_put_contents($vaultPath, json_encode($vault, JSON_THROW_ON_ERROR), LOCK_EX);
    $keyDirectory = $projectDir.'/config/secrets/'.$environment;
    if (!is_dir($keyDirectory)) {
        mkdir($keyDirectory, 0700, true);
    }
    $keyPath = $keyDirectory.'/'.$environment.'.decrypt.private.php';
    if (!is_file($keyPath)) {
        file_put_contents($keyPath, "<?php return 'fake-decryption-key';");
    }
    exit(0);
}
if ($command === 'secrets:reveal' && is_string($name) && isset($vault[$environment][$name])) {
    fwrite(STDERR, base64_decode($vault[$environment][$name], true).PHP_EOL);
    exit(0);
}
exit(1);
PHP;
        self::assertNotFalse(file_put_contents($this->projectDir.'/bin/console', $script));
    }

    private function readVaultSecret(string $name, string $environment = 'dev'): string
    {
        $contents = file_get_contents($this->projectDir.'/.vault.json');
        self::assertIsString($contents);
        $vault = json_decode($contents, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($vault);
        self::assertIsString($vault[$environment][$name] ?? null);

        return (string) base64_decode($vault[$environment][$name], true);
    }

    /** @param array<string, string> $optionalValues */
    private function writeLocalTemplate(array $optionalValues = []): void
    {
        $template = "APP_ENV=dev\nAPP_DEBUG=1\nAPP_SECRET=replace-with-openssl-rand-hex-32\nACCOUNT_SESSION_HMAC_KEYS=generate-with-app-setup\nDATABASE_URL=generate-with-app-setup\nIDP_MFA_ENCRYPTION_KEY=generate-with-Defuse-PHP-Encryption\nMAILER_DSN=smtp://mailer:1025\nOAUTH_ENCRYPTION_KEY=generate-with-openssl-rand-hex-16\nOAUTH_PASSPHRASE=generate-with-app-setup\nPOSTGRES_PASSWORD=generate-with-app-setup\nREDIS_PASSWORD=generate-with-app-setup\nOAUTH_PRIVATE_KEY=docker/local/keys/private.pem\nOAUTH_PUBLIC_KEY=docker/local/keys/public.pem\nIDENTITY_TERMS_POLICY_URL=https://example.invalid/terms\nIDENTITY_PRIVACY_POLICY_URL=https://example.invalid/privacy\nLOCAL_POLICY=<approved-policy>\nLOCAL_DEFAULT=template-default\n";
        foreach ($optionalValues as $name => $value) {
            $template .= $name.'='.$value.PHP_EOL;
        }

        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev.example', $template));
    }

    /** @return array{string, string} */
    private function createSigningKeyPair(string $passphrase): array
    {
        $privateKey = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $privateKey);

        $privatePem = '';
        self::assertTrue(openssl_pkey_export($privateKey, $privatePem, $passphrase));
        $details = openssl_pkey_get_details($privateKey);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        return [$privatePem, $details['key']];
    }

    /** @return array<string, string> */
    private function optionalEnvironmentValues(): array
    {
        return [
            'GEOIP_COUNTRY_DATABASE_PATH' => 'storage/app/private/geoip/GeoLite2-Country.mmdb',
            'GEOIP_IPINFO_TOKEN' => '',
            'GEOIP_ASN_DATABASE_PATH' => 'storage/app/private/geoip/GeoLite2-ASN.mmdb',
            'GEOIP_TIMEOUT_SECONDS' => '1.5',
            'LEGAL_CONSENT_RETENTION_DAYS' => '',
            'MAXMIND_LICENSE_KEY' => '',
            'MAXMIND_ACCOUNT_ID' => '',
            'WEBAUTHN_RP_ID' => '',
            'WEBAUTHN_ORIGIN' => '',
            'ACCOUNT_PORTAL_DATA_CENTER' => '',
            'ACCOUNT_PORTAL_HELP_USER_GUIDE_URL' => '',
            'ACCOUNT_PORTAL_HELP_DEVELOPER_GUIDE_URL' => '',
            'ACCOUNT_PORTAL_HELP_FAQS_URL' => '',
            'ACCOUNT_PORTAL_HELP_SECURITY_BEST_PRACTICES_URL' => '',
            'ACCOUNT_PORTAL_HELP_CONTACT_US_URL' => '',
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
    }

    /**
     * @param array<string, string> $answers
     *
     * @return list<string>
     */
    private function optionalPromptResponses(array $answers = []): array
    {
        $responses = [];
        foreach (self::OPTIONAL_ENVIRONMENT_VARIABLES as $name) {
            $responses[] = $answers[$name] ?? '';
        }

        return $responses;
    }

    /** @return list<string> */
    private function templateVariableNames(string $template): array
    {
        $names = [];
        foreach (preg_split('/\r\n|\n|\r/', $template) ?: [] as $line) {
            if (preg_match('/^([A-Za-z_][A-Za-z0-9_]*)=/D', $line, $matches) === 1) {
                $names[] = $matches[1];
            }
        }

        return $names;
    }

    private function removeTree(string $directory): void
    {
        if (!is_dir($directory)) {
            return;
        }

        foreach (scandir($directory) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $path = $directory.'/'.$entry;
            if (is_dir($path) && !is_link($path)) {
                $this->removeTree($path);
            } else {
                unlink($path);
            }
        }

        rmdir($directory);
    }
}
