<?php

declare(strict_types=1);

namespace App\Tests\Unit\Command;

use App\Command\InitializeLocalEnvironmentCommand;
use Defuse\Crypto\Key;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Dotenv\Dotenv;
use Symfony\Component\HttpKernel\KernelInterface;

final class InitializeLocalEnvironmentCommandTest extends TestCase
{
    private string $projectDir;

    protected function setUp(): void
    {
        $this->projectDir = sys_get_temp_dir().'/initialize-local-env-'.bin2hex(random_bytes(12));

        if (!mkdir($this->projectDir, 0700)) {
            throw new \RuntimeException('Unable to create test directory.');
        }

        $example = file_get_contents(dirname(__DIR__, 3).'/.env.dev.example');

        if (!is_string($example) || file_put_contents($this->projectDir.'/.env.dev.example', $example) === false) {
            throw new \RuntimeException('Unable to copy the environment template.');
        }
    }

    protected function tearDown(): void
    {
        $this->removeTree($this->projectDir);
    }

    public function testCreatesUsableLocalEnvironmentAndLeavesProductionEnvironmentUntouched(): void
    {
        $productionEnvironment = 'PRODUCTION_SECRET=keep-this-value'.PHP_EOL;
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.prod', $productionEnvironment));

        $tester = $this->runCommand();

        self::assertSame(0, $tester->getStatusCode());
        self::assertSame($productionEnvironment, file_get_contents($this->projectDir.'/.env.prod'));

        $environmentContents = file_get_contents($this->projectDir.'/.env.dev');
        self::assertIsString($environmentContents);
        $values = (new Dotenv())->parse($environmentContents, '.env.dev');

        self::assertSame('dev', $values['APP_ENV'] ?? null);
        self::assertSame('5433', $values['POSTGRES_HOST_PORT'] ?? null);
        self::assertSame('postgresql://app:local-development-only@127.0.0.1:5433/identity?serverVersion=16&charset=utf8', $values['DATABASE_URL'] ?? null);
        self::assertSame('smtp://localhost:1025', $values['MAILER_DSN'] ?? null);
        self::assertSame('local-development-only', $values['REDIS_PASSWORD'] ?? null);
        self::assertSame('redis://:local-development-only@redis:6379/async/messenger', $values['MESSENGER_TRANSPORT_DSN'] ?? null);
        self::assertSame('docker/local/keys/private.pem', $values['OAUTH_PRIVATE_KEY'] ?? null);
        self::assertSame('docker/local/keys/public.pem', $values['OAUTH_PUBLIC_KEY'] ?? null);
        self::assertDoesNotMatchRegularExpression('/^(APP_SECRET=replace-|IDP_MFA_ENCRYPTION_KEY=generate-|OAUTH_ENCRYPTION_KEY=generate-|OAUTH_PASSPHRASE=generate-)/m', $environmentContents);

        $appSecret = $values['APP_SECRET'] ?? '';
        $mfaKey = $values['IDP_MFA_ENCRYPTION_KEY'] ?? '';
        $oauthKey = $values['OAUTH_ENCRYPTION_KEY'] ?? '';
        $passphrase = $values['OAUTH_PASSPHRASE'] ?? '';

        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $appSecret);
        self::assertInstanceOf(Key::class, Key::loadFromAsciiSafeString($mfaKey));
        self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $oauthKey);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $passphrase);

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

        self::assertTrue(is_readable($this->projectDir.'/.env.dev'));
        self::assertFileDoesNotExist($this->projectDir.'/.env');
        self::assertTrue(is_readable($privatePath));
        self::assertTrue(is_readable($publicPath));
        self::assertSame(0600, fileperms($this->projectDir.'/.env.dev') & 0777);
        self::assertSame(0700, fileperms($this->projectDir.'/docker/local/keys') & 0777);
        self::assertSame(0600, fileperms($privatePath) & 0777);
        self::assertSame(0644, fileperms($publicPath) & 0777);
    }

    public function testDecliningOverwriteLeavesExistingEnvironmentFileUntouched(): void
    {
        $existing = 'EXISTING_LOCAL_ENVIRONMENT=keep-me'.PHP_EOL;
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $existing));

        $tester = $this->runCommand(inputs: ['no']);

        self::assertSame(1, $tester->getStatusCode());
        self::assertStringContainsString('Existing local targets already exist and were not overwritten:', $tester->getDisplay());
        self::assertStringContainsString('.env.dev', $tester->getDisplay());
        self::assertSame($existing, file_get_contents($this->projectDir.'/.env.dev'));
        self::assertDirectoryDoesNotExist($this->projectDir.'/docker/local/keys');
    }

    #[DataProvider('existingKeyNames')]
    public function testRefusesToOverwriteEitherExistingSigningKey(string $keyName): void
    {
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertTrue(mkdir($keyDirectory, 0700, true));
        $existing = 'EXISTING_SIGNING_KEY=keep-me'.PHP_EOL;
        self::assertNotFalse(file_put_contents($keyDirectory.'/'.$keyName, $existing));

        $tester = $this->runCommand(inputs: ['no']);

        self::assertSame(1, $tester->getStatusCode());
        self::assertStringContainsString('docker/local/keys/'.$keyName, $tester->getDisplay());
        self::assertSame($existing, file_get_contents($keyDirectory.'/'.$keyName));
        self::assertFileDoesNotExist($keyDirectory.'/'.($keyName === 'private.pem' ? 'public.pem' : 'private.pem'));
        self::assertFileDoesNotExist($this->projectDir.'/.env.dev');
    }

    public function testRejectsExistingTargetsEvenWhenOverwriteIsConfirmed(): void
    {
        $environmentSecret = 'preserve-environment-secret';
        $environment = 'EXISTING_LOCAL_ENVIRONMENT='.$environmentSecret.PHP_EOL;
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));
        self::assertTrue(mkdir($keyDirectory, 0750, true));
        self::assertTrue(chmod($this->projectDir.'/.env.dev', 0640));
        $privateSecret = 'preserve-private-signing-key-secret';
        $publicSecret = 'preserve-public-signing-key-secret';
        $privateKey = 'EXISTING_PRIVATE_KEY='.$privateSecret.PHP_EOL;
        $publicKey = 'EXISTING_PUBLIC_KEY='.$publicSecret.PHP_EOL;
        self::assertNotFalse(file_put_contents($keyDirectory.'/private.pem', $privateKey));
        self::assertNotFalse(file_put_contents($keyDirectory.'/public.pem', $publicKey));
        self::assertTrue(chmod($keyDirectory.'/private.pem', 0600));
        self::assertTrue(chmod($keyDirectory.'/public.pem', 0640));

        $tester = $this->runCommand(inputs: ['yes']);

        self::assertSame(1, $tester->getStatusCode());
        self::assertStringContainsString('.env.dev', $tester->getDisplay());
        self::assertStringContainsString('docker/local/keys/private.pem', $tester->getDisplay());
        self::assertStringContainsString('docker/local/keys/public.pem', $tester->getDisplay());
        self::assertStringNotContainsString('Overwrite them?', $tester->getDisplay());
        self::assertSame($environment, file_get_contents($this->projectDir.'/.env.dev'));
        self::assertSame($privateKey, file_get_contents($keyDirectory.'/private.pem'));
        self::assertSame($publicKey, file_get_contents($keyDirectory.'/public.pem'));
        self::assertSame(0640, fileperms($this->projectDir.'/.env.dev') & 0777);
        self::assertSame(0750, fileperms($keyDirectory) & 0777);
        self::assertSame(0600, fileperms($keyDirectory.'/private.pem') & 0777);
        self::assertSame(0640, fileperms($keyDirectory.'/public.pem') & 0777);

        foreach ([$environmentSecret, $privateSecret, $publicSecret] as $secret) {
            self::assertStringNotContainsString($secret, $tester->getDisplay());
        }
    }

    public function testInteractiveModeRefusesEveryExistingTargetWithoutPrompting(): void
    {
        $environment = 'EXISTING_LOCAL_ENVIRONMENT=keep-me'.PHP_EOL;
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));
        self::assertTrue(mkdir($keyDirectory, 0700, true));
        $privateKey = 'EXISTING_PRIVATE_KEY=keep-me'.PHP_EOL;
        $publicKey = 'EXISTING_PUBLIC_KEY=keep-me'.PHP_EOL;
        self::assertNotFalse(file_put_contents($keyDirectory.'/private.pem', $privateKey));
        self::assertNotFalse(file_put_contents($keyDirectory.'/public.pem', $publicKey));
        self::assertTrue(chmod($keyDirectory, 0750));

        $tester = $this->runCommand();

        self::assertSame(1, $tester->getStatusCode());
        self::assertStringNotContainsString('Overwrite them?', $tester->getDisplay());
        self::assertStringContainsString('.env.dev', $tester->getDisplay());
        self::assertStringContainsString('docker/local/keys/private.pem', $tester->getDisplay());
        self::assertStringContainsString('docker/local/keys/public.pem', $tester->getDisplay());
        self::assertSame($environment, file_get_contents($this->projectDir.'/.env.dev'));
        self::assertSame($privateKey, file_get_contents($keyDirectory.'/private.pem'));
        self::assertSame($publicKey, file_get_contents($keyDirectory.'/public.pem'));
        self::assertSame(0750, fileperms($keyDirectory) & 0777);
    }

    public function testNonInteractiveModeRefusesEveryExistingTargetWithoutPrompting(): void
    {
        $environment = 'EXISTING_LOCAL_ENVIRONMENT=keep-me'.PHP_EOL;
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));
        self::assertTrue(mkdir($keyDirectory, 0700, true));
        $privateKey = 'EXISTING_PRIVATE_KEY=keep-me'.PHP_EOL;
        $publicKey = 'EXISTING_PUBLIC_KEY=keep-me'.PHP_EOL;
        self::assertNotFalse(file_put_contents($keyDirectory.'/private.pem', $privateKey));
        self::assertNotFalse(file_put_contents($keyDirectory.'/public.pem', $publicKey));

        $tester = $this->runCommand(interactive: false);

        self::assertSame(1, $tester->getStatusCode());
        self::assertStringNotContainsString('Overwrite them?', $tester->getDisplay());
        self::assertStringContainsString('.env.dev', $tester->getDisplay());
        self::assertStringContainsString('docker/local/keys/private.pem', $tester->getDisplay());
        self::assertStringContainsString('docker/local/keys/public.pem', $tester->getDisplay());
        self::assertSame($environment, file_get_contents($this->projectDir.'/.env.dev'));
        self::assertSame($privateKey, file_get_contents($keyDirectory.'/private.pem'));
        self::assertSame($publicKey, file_get_contents($keyDirectory.'/public.pem'));
    }

    /** @return array<array{string}> */
    public static function existingKeyNames(): array
    {
        return [['private.pem'], ['public.pem']];
    }

    public function testNonDevEnvironmentRefusesBeforeCreatingDestinations(): void
    {
        $tester = $this->runCommand('test');

        self::assertSame(1, $tester->getStatusCode());
        self::assertFileDoesNotExist($this->projectDir.'/.env.dev');
        self::assertDirectoryDoesNotExist($this->projectDir.'/docker');
    }

    public function testNonDevEnvironmentLeavesExistingDestinationsUntouched(): void
    {
        $environment = 'EXISTING_LOCAL_ENVIRONMENT=keep-me'.PHP_EOL;
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev', $environment));
        self::assertTrue(mkdir($keyDirectory, 0700, true));
        $key = 'EXISTING_PRIVATE_KEY=keep-me'.PHP_EOL;
        self::assertNotFalse(file_put_contents($keyDirectory.'/private.pem', $key));

        $tester = $this->runCommand('prod');

        self::assertSame(1, $tester->getStatusCode());
        self::assertSame($environment, file_get_contents($this->projectDir.'/.env.dev'));
        self::assertSame($key, file_get_contents($keyDirectory.'/private.pem'));
        self::assertFileDoesNotExist($keyDirectory.'/public.pem');
    }

    public function testTemplateFailureLeavesNoPartialSecretFiles(): void
    {
        self::assertNotFalse(file_put_contents($this->projectDir.'/.env.dev.example', "APP_ENV=dev\n"));

        $tester = $this->runCommand();

        self::assertSame(1, $tester->getStatusCode());
        self::assertFileDoesNotExist($this->projectDir.'/.env.dev');
        self::assertDirectoryDoesNotExist($this->projectDir.'/docker');
    }

    public function testRefusesSymlinkEnvironmentDestinationWithoutFollowingIt(): void
    {
        $sensitiveFile = $this->projectDir.'/existing';
        $contents = 'EXISTING_FILE=keep-me'.PHP_EOL;
        self::assertNotFalse(file_put_contents($sensitiveFile, $contents));
        self::assertTrue(symlink($sensitiveFile, $this->projectDir.'/.env.dev'));

        $tester = $this->runCommand();

        self::assertSame(1, $tester->getStatusCode());
        self::assertSame($contents, file_get_contents($sensitiveFile));
        self::assertDirectoryDoesNotExist($this->projectDir.'/docker');
    }

    /** @param list<string> $inputs */
    private function runCommand(string $environment = 'dev', array $inputs = [], bool $interactive = true): CommandTester
    {
        $kernel = $this->createStub(KernelInterface::class);
        $kernel->method('getEnvironment')->willReturn($environment);
        $tester = new CommandTester(new InitializeLocalEnvironmentCommand($kernel, $this->projectDir));
        $tester->setInputs($inputs);
        $tester->execute([], ['interactive' => $interactive]);

        return $tester;
    }

    private function removeTree(string $directory): void
    {
        if (is_link($directory) || !is_dir($directory)) {
            @unlink($directory);

            return;
        }

        $entries = scandir($directory);

        if (!is_array($entries)) {
            return;
        }

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $path = $directory.'/'.$entry;
            $this->removeTree($path);
        }

        @rmdir($directory);
    }
}
