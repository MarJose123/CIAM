<?php

declare(strict_types=1);

namespace App\Command;

use Defuse\Crypto\Key;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\ProcessHelper;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\NullOutput;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\ConfirmationQuestion;
use Symfony\Component\Console\Question\Question;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\Dotenv\Dotenv;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Process\Exception\ProcessStartFailedException;
use Symfony\Component\Process\Process;

#[AsCommand(
    name: 'app:setup',
    description: 'Set up local development or production Docker configuration.',
)]
final class SetupCiamCommand extends Command
{
    private const PLACEHOLDER_PATTERN = '/<[^>]+>|https:\/\/example\.invalid\/(?:terms|privacy)|(?:generate|replace)-with-[A-Za-z0-9-]+|(?i:^null$)|(?im:^[A-Za-z_][A-Za-z0-9_]*=["\']?null["\']?\s*$)/';

    private const SECRET_NAME_PATTERN = '/SECRET|PASSWORD|PASSPHRASE|TOKEN|KEY|DSN|DATABASE_URL/i';

    private const NON_SECRET_KEY_PATH_VARIABLES = ['OAUTH_PRIVATE_KEY', 'OAUTH_PUBLIC_KEY', 'OAUTH_PRIVATE_KEY_FILE', 'OAUTH_PUBLIC_KEY_FILE'];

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

    private const OPTIONAL_LOCAL_VARIABLES = ['IDENTITY_TERMS_POLICY_URL', 'IDENTITY_PRIVACY_POLICY_URL'];

    public function __construct(
        private readonly KernelInterface $kernel,
        #[Autowire('%kernel.project_dir%')]
        private readonly string $projectDir,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('environment', InputArgument::OPTIONAL, 'The environment to set up (local or prod).', null, ['local', 'prod']);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $environment = $input->getArgument('environment');

        if (null !== $environment && !in_array($environment, ['local', 'prod'], true)) {
            $io->error('Environment must be either "local" or "prod".');

            return Command::FAILURE;
        }

        try {
            if (!$input->isInteractive()) {
                if (null !== $environment) {
                    $this->assertEnvironmentFileIsAbsent('local' === $environment ? '.env.dev' : '.env.prod');
                }

                $io->error('Setup must be run from an interactive terminal.');

                return Command::FAILURE;
            }

            $io->title('CIAM environment setup');
            $environment ??= $io->choice('Choose the CIAM environment to set up', ['local', 'prod']);
            $this->assertEnvironmentFileIsAbsent('local' === $environment ? '.env.dev' : '.env.prod');

            $environmentName = 'local' === $environment ? 'Local' : 'Production';
            $io->text(sprintf('[Setup] %s environment selected', $environmentName));
            $io->section(sprintf('%s setup plan', $environmentName));
            $io->listing(
                'local' === $environment
                    ? ['Prepare the local environment and OAuth key configuration', 'Start local Docker support services (if confirmed)']
                    : ['Prepare the protected production environment', 'Validate production Compose and build the image (if confirmed)'],
            );

            if ($environment === 'local') {
                $dockerCompleted = $this->setupLocal($io);
                $dockerAction = 'Local Docker support services';
                $dockerStatus = $dockerCompleted ? 'Started' : 'Skipped';
                $io->success('Local environment is ready.');
            } else {
                $dockerCompleted = $this->setupProduction($io);
                $dockerAction = 'Production Docker image build';
                $dockerStatus = $dockerCompleted ? 'Built' : 'Skipped';
                $io->success('Production environment is ready.');
            }

            $io->section('Setup summary');
            $io->table(['Action', 'Status'], [
                ['Environment preparation', 'Completed'],
                [$dockerAction, $dockerStatus],
            ]);
        } catch (\RuntimeException $exception) {
            $io->error($exception->getMessage());

            return Command::FAILURE;
        }

        return Command::SUCCESS;
    }

    private function setupLocal(SymfonyStyle $io): bool
    {
        $this->assertEnvironmentFileIsAbsent('.env.dev');

        if ($this->kernel->getEnvironment() !== 'dev') {
            throw new \RuntimeException('Local setup is available only in the dev environment.');
        }

        $this->assertSafeLocalKeyTargets();
        $keyPaths = $this->localSigningKeyPaths();
        $hasExistingKeyFiles = $this->pathExists($keyPaths['private']) || $this->pathExists($keyPaths['public']);
        $generateSigningKeys = true;
        if ($hasExistingKeyFiles) {
            $question = new ConfirmationQuestion('Local OAuth signing PEM key file(s) already exist. Force-overwrite them? [y/N] ', false);
            $generateSigningKeys = (bool) $io->askQuestion($question);
        }

        $environmentFile = $this->projectDir.'/.env.dev';
        $existingEnvironment = $this->pathExists($environmentFile);
        if ($existingEnvironment) {
            $this->protectExistingLocalEnvironment();
            $this->migrateExistingSecrets($environmentFile, 'dev');
        } else {
            $this->initializeLocalEnvironment($generateSigningKeys);
        }

        $this->mergeMissingEnvironmentVariables($environmentFile, $this->projectDir.'/.env.dev.example');
        if ($existingEnvironment && $hasExistingKeyFiles) {
            $this->assertExistingLocalKeyConfiguration($environmentFile);
            if ($generateSigningKeys) {
                $this->regenerateExistingLocalSigningKeys();
            }
        } elseif ($existingEnvironment && $generateSigningKeys) {
            $this->generateMissingLocalSigningKeys($environmentFile);
        }

        $this->generateMissingLocalSecrets($environmentFile);
        $this->promptRequiredValues($environmentFile, $io, 'dev', self::OPTIONAL_LOCAL_VARIABLES);
        $this->promptOptionalValues($environmentFile, $io, 'dev');
        if (!$generateSigningKeys) {
            $this->assertExistingLocalKeyConfiguration($environmentFile);
            $this->assertLocalSigningKeyPair();
        }
        $this->displayEnvironmentVariables($environmentFile, $io, 'dev');

        if (!$io->confirm('Start the local Docker support services now?', false)) {
            return false;
        }

        $this->requireDocker($io);

        $localCompose = ['docker', 'compose', '--env-file', '.env.dev', '-f', 'docker/dev/compose.yaml', '-f', 'docker/dev/compose.override.yaml'];
        $this->runSubprocess(
            $io,
            [...$localCompose, 'up', '--detach', '--wait', 'database', 'mailer', 'redis'],
            'Local Docker support services startup',
            $this->dockerSecretEnvironment('dev', ['POSTGRES_PASSWORD', 'REDIS_PASSWORD']),
        );

        return true;
    }

    private function initializeLocalEnvironment(bool $generateSigningKeys): void
    {
        $createdFiles = [];
        $createdDirectories = [];
        $existingKeys = [];
        $keyDirectory = $this->projectDir.'/docker/dev/keys';
        $previousKeyDirectoryMode = $this->preflightLocalEnvironment();

        try {
            $template = $this->readFile($this->projectDir.'/.env.dev.example', '.env.dev.example');
            $privatePem = '';
            $publicPem = '';
            $environment = $this->createLocalEnvironment($template, $privatePem, $publicPem, $generateSigningKeys);
            if ($generateSigningKeys) {
                $existingKeys = $this->snapshotLocalFiles(array_values($this->localSigningKeyPaths()));
            }
            $previousUmask = umask(0077);

            try {
                $this->ensureKeyDirectories($createdDirectories);

                if (!@chmod($keyDirectory, 0700)) {
                    throw new \RuntimeException('Unable to protect the local OAuth key directory.');
                }

                if ($generateSigningKeys) {
                    foreach (['private.pem' => [$privatePem, 0600], 'public.pem' => [$publicPem, 0644]] as $keyFile => [$contents, $mode]) {
                        $path = $keyDirectory.'/'.$keyFile;
                        if ($this->pathExists($path)) {
                            $this->replaceProtectedFile($path, $contents, $mode);
                        } else {
                            $this->writeNewFile($path, $contents, $mode, $createdFiles);
                        }
                    }
                }
                $this->writeNewFile($this->projectDir.'/.env.dev', $environment, 0600, $createdFiles);
            } finally {
                umask($previousUmask);
            }
        } catch (\Throwable $exception) {
            $this->rollbackLocalEnvironment($createdFiles, $existingKeys, $createdDirectories, $keyDirectory, $previousKeyDirectoryMode);
            $existingTargets = $this->existingLocalTargets();

            if ($existingTargets !== []) {
                throw new \RuntimeException(sprintf('Existing local targets already exist and were not overwritten: %s.', implode(', ', $existingTargets)), 0, $exception);
            }

            throw new \RuntimeException('Unable to initialize the local environment safely.', 0, $exception);
        }
    }

    private function preflightLocalEnvironment(): ?int
    {
        $template = $this->projectDir.'/.env.dev.example';
        if (is_link($template) || !is_file($template) || !is_readable($template)) {
            throw new \RuntimeException('Missing or unsafe .env.dev.example.');
        }

        $existingTargets = $this->existingLocalTargets();
        if ($existingTargets !== []) {
            throw new \RuntimeException(sprintf('Local target already exists; preserve it and resolve manually: %s', implode(', ', $existingTargets)));
        }

        $this->assertSafeLocalKeyTargets();

        $keyDirectory = $this->projectDir.'/docker/dev/keys';
        if (!is_dir($keyDirectory)) {
            return null;
        }

        $permissions = fileperms($keyDirectory);
        if (!is_int($permissions)) {
            throw new \RuntimeException('Unable to inspect the local OAuth key directory.');
        }

        return $permissions & 0777;
    }

    /** @return array{private: string, public: string} */
    private function localSigningKeyPaths(): array
    {
        $keyDirectory = $this->projectDir.'/docker/dev/keys';

        return [
            'private' => $keyDirectory.'/private.pem',
            'public' => $keyDirectory.'/public.pem',
        ];
    }

    private function assertSafeLocalKeyTargets(): void
    {
        foreach ([$this->projectDir.'/docker', $this->projectDir.'/docker/dev', $this->projectDir.'/docker/dev/keys'] as $directory) {
            if ($this->pathExists($directory) && (is_link($directory) || !is_dir($directory))) {
                throw new \RuntimeException(sprintf('Unsafe local directory: %s.', substr($directory, strlen($this->projectDir) + 1)));
            }
        }

        foreach ($this->localSigningKeyPaths() as $keyType => $path) {
            if ($this->pathExists($path) && (is_link($path) || !is_file($path))) {
                throw new \RuntimeException(sprintf('Unsafe local OAuth key file: %s.pem.', $keyType));
            }
        }
    }

    private function protectExistingLocalEnvironment(): void
    {
        $environmentFile = $this->projectDir.'/.env.dev';
        if (is_link($environmentFile) || !is_file($environmentFile) || !is_readable($environmentFile)) {
            throw new \RuntimeException('.env.dev must be a readable regular file, not a symlink.');
        }

        $this->assertSafeLocalKeyTargets();

        if (!@chmod($environmentFile, 0600)) {
            throw new \RuntimeException('Unable to protect .env.dev with mode 600.');
        }
    }

    private function assertExistingLocalKeyConfiguration(string $environmentFile): void
    {
        $this->assertLocalSigningKeyPaths($environmentFile);

        if (!$this->hasSecret('OAUTH_PASSPHRASE', 'dev')) {
            throw new \RuntimeException('Existing .env.dev is missing its generated OAuth key configuration or key files. Restore the matching key configuration before running setup.');
        }

        foreach (['private.pem', 'public.pem'] as $keyFile) {
            if (!$this->pathExists($this->projectDir.'/docker/dev/keys/'.$keyFile)) {
                throw new \RuntimeException(sprintf('Existing .env.dev is missing its generated OAuth key configuration or key files. Restore %s before running setup.', $keyFile));
            }
        }
    }

    private function assertLocalSigningKeyPaths(string $environmentFile): void
    {
        try {
            $values = (new Dotenv())->parse($this->readFile($environmentFile, '.env.dev'), '.env.dev');
        } catch (\Throwable $exception) {
            throw new \RuntimeException('Existing .env.dev is missing its generated OAuth key configuration or key files.', 0, $exception);
        }

        if (($values['OAUTH_PRIVATE_KEY'] ?? null) !== 'docker/dev/keys/private.pem'
            || ($values['OAUTH_PUBLIC_KEY'] ?? null) !== 'docker/dev/keys/public.pem') {
            throw new \RuntimeException('Existing .env.dev is missing its generated OAuth key configuration or key files. Restore the matching key configuration before running setup.');
        }
    }

    private function generateMissingLocalSigningKeys(string $environmentFile): void
    {
        $this->assertLocalSigningKeyPaths($environmentFile);
        $keyDirectory = $this->projectDir.'/docker/dev/keys';
        $previousKeyDirectoryMode = null;
        if ($this->pathExists($keyDirectory)) {
            $permissions = fileperms($keyDirectory);
            if (!is_int($permissions)) {
                throw new \RuntimeException('Unable to inspect the local OAuth key directory.');
            }

            $previousKeyDirectoryMode = $permissions & 0777;
        }

        $passphrase = '';
        $privatePem = '';
        $publicPem = '';
        $this->generateLocalSigningKeyPair($passphrase, $privatePem, $publicPem);
        $createdFiles = [];
        $createdDirectories = [];

        try {
            $this->ensureKeyDirectories($createdDirectories);
            if (!@chmod($keyDirectory, 0700)) {
                throw new \RuntimeException('Unable to protect the local OAuth key directory.');
            }

            $keyPaths = $this->localSigningKeyPaths();
            $this->writeNewFile($keyPaths['private'], $privatePem, 0600, $createdFiles);
            $this->writeNewFile($keyPaths['public'], $publicPem, 0644, $createdFiles);
            $this->storeSecret('OAUTH_PASSPHRASE', $passphrase, 'dev');
        } catch (\Throwable $exception) {
            $this->rollbackLocalEnvironment($createdFiles, [], $createdDirectories, $keyDirectory, $previousKeyDirectoryMode);
            throw new \RuntimeException('Unable to generate the local OAuth signing keys safely.', 0, $exception);
        }
    }

    private function assertLocalSigningKeyPair(): void
    {
        $privatePem = $this->readFile($this->localSigningKeyPaths()['private'], 'private.pem');
        $publicPem = $this->readFile($this->localSigningKeyPaths()['public'], 'public.pem');
        $privateKey = openssl_pkey_get_private($privatePem, $this->revealSecret('OAUTH_PASSPHRASE', 'dev'));

        if (!$privateKey instanceof \OpenSSLAsymmetricKey) {
            throw new \RuntimeException('Existing local OAuth signing key files do not match .env.dev.');
        }

        $details = openssl_pkey_get_details($privateKey);
        if (!is_array($details) || ($details['key'] ?? null) !== $publicPem) {
            throw new \RuntimeException('Existing local OAuth signing key files do not match .env.dev.');
        }
    }

    private function regenerateExistingLocalSigningKeys(): void
    {
        $keyPaths = $this->localSigningKeyPaths();
        $originalFiles = $this->snapshotLocalFiles(array_values($keyPaths));
        $originalPassphrase = $this->revealSecret('OAUTH_PASSPHRASE', 'dev');
        $passphrase = '';
        $privatePem = '';
        $publicPem = '';
        $this->generateLocalSigningKeyPair($passphrase, $privatePem, $publicPem);
        try {
            $this->storeSecret('OAUTH_PASSPHRASE', $passphrase, 'dev');
            $this->replaceProtectedFile($keyPaths['private'], $privatePem, 0600);
            $this->replaceProtectedFile($keyPaths['public'], $publicPem, 0644);
        } catch (\Throwable $exception) {
            $this->restoreLocalFiles($originalFiles);
            $this->storeSecret('OAUTH_PASSPHRASE', $originalPassphrase, 'dev');
            throw new \RuntimeException('Unable to overwrite the local OAuth signing keys safely.', 0, $exception);
        }
    }

    /** @param list<string> $paths
     *
     * @return array<string, array{contents: string, mode: int}>
     */
    private function snapshotLocalFiles(array $paths): array
    {
        $files = [];
        foreach ($paths as $path) {
            if (!$this->pathExists($path)) {
                continue;
            }

            $permissions = fileperms($path);
            if (!is_int($permissions)) {
                throw new \RuntimeException(sprintf('Unable to inspect %s.', basename($path)));
            }

            $files[$path] = [
                'contents' => $this->readFile($path, basename($path)),
                'mode' => $permissions & 0777,
            ];
        }

        return $files;
    }

    /** @param array<string, array{contents: string, mode: int}> $files */
    private function restoreLocalFiles(array $files): void
    {
        foreach ($files as $path => $file) {
            $this->replaceProtectedFile($path, $file['contents'], $file['mode']);
        }
    }

    private function createLocalEnvironment(string $template, string &$privatePem, string &$publicPem, bool $generateSigningKeys): string
    {
        $appSecret = bin2hex(random_bytes(32));
        $values = ['APP_SECRET' => $appSecret];
        if ($generateSigningKeys) {
            $mfaKey = Key::createNewRandomKey()->saveToAsciiSafeString();
            $oauthEncryptionKey = bin2hex(random_bytes(16));
            $databasePassword = bin2hex(random_bytes(32));
            $redisPassword = bin2hex(random_bytes(32));
            $passphrase = '';
            $values = [
                'APP_SECRET' => $appSecret,
                'ACCOUNT_SESSION_HMAC_KEYS' => json_encode(['v1' => base64_encode(random_bytes(32))], JSON_THROW_ON_ERROR),
                'DATABASE_URL' => sprintf('postgresql://app:%s@database:5432/identity?serverVersion=16&charset=utf8', $databasePassword),
                'IDP_MFA_ENCRYPTION_KEY' => $mfaKey,
                'MAILER_DSN' => 'smtp://mailer:1025',
                'OAUTH_ENCRYPTION_KEY' => $oauthEncryptionKey,
                'POSTGRES_PASSWORD' => $databasePassword,
                'REDIS_PASSWORD' => $redisPassword,
            ];
            $this->generateLocalSigningKeyPair($passphrase, $privatePem, $publicPem);
            $values['OAUTH_PASSPHRASE'] = $passphrase;
        }

        foreach ($values as $name => $value) {
            $pattern = '/^'.preg_quote($name, '/').'=.*(?:\r?\n|$)/m';
            $updated = preg_replace($pattern, '', $template, -1, $count);

            if (!is_string($updated) || $count !== 1) {
                throw new \RuntimeException(sprintf('Expected exactly one %s entry in .env.dev.example.', $name));
            }

            $this->storeSecret($name, $value, 'dev');
            $template = $updated;
        }

        return $template;
    }

    private function generateMissingLocalAppSecret(string $environmentFile): void
    {
        $contents = $this->readFile($environmentFile, basename($environmentFile));
        $values = (new Dotenv())->parse($contents, basename($environmentFile));
        $value = (string) ($values['APP_SECRET'] ?? '');
        if (trim($value) !== '' && preg_match(self::PLACEHOLDER_PATTERN, $value) !== 1) {
            return;
        }

        if (!$this->hasSecret('APP_SECRET', 'dev')) {
            $this->storeSecret('APP_SECRET', bin2hex(random_bytes(32)), 'dev');
        }
    }

    private function generateMissingLocalSecrets(string $environmentFile): void
    {
        $this->generateMissingLocalAppSecret($environmentFile);

        $generators = [
            'ACCOUNT_SESSION_HMAC_KEYS' => static fn (): string => json_encode(['v1' => base64_encode(random_bytes(32))], JSON_THROW_ON_ERROR),
            'IDP_MFA_ENCRYPTION_KEY' => static fn (): string => Key::createNewRandomKey()->saveToAsciiSafeString(),
            'OAUTH_ENCRYPTION_KEY' => static fn (): string => bin2hex(random_bytes(16)),
        ];

        foreach ($generators as $name => $generate) {
            if (!$this->hasSecret($name, 'dev')) {
                $this->storeSecret($name, $generate(), 'dev');
            }
        }
    }

    private function generateLocalSigningKeyPair(string &$passphrase, string &$privatePem, string &$publicPem): void
    {
        $passphrase = bin2hex(random_bytes(32));
        $privateKey = openssl_pkey_new([
            'private_key_bits' => 4096,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        if (!$privateKey instanceof \OpenSSLAsymmetricKey) {
            throw new \RuntimeException('Unable to generate the local OAuth signing key.');
        }

        if (!openssl_pkey_export($privateKey, $privatePem, $passphrase)) {
            throw new \RuntimeException('Unable to encrypt the local OAuth signing key.');
        }

        $details = openssl_pkey_get_details($privateKey);
        if (!is_array($details) || !is_string($details['key'] ?? null)) {
            throw new \RuntimeException('Unable to generate the local OAuth public key.');
        }

        $publicPem = $details['key'];
    }

    /** @param list<string> $createdDirectories */
    private function ensureKeyDirectories(array &$createdDirectories): void
    {
        foreach ([$this->projectDir.'/docker', $this->projectDir.'/docker/dev', $this->projectDir.'/docker/dev/keys'] as $directory) {
            if ($this->pathExists($directory)) {
                if (is_link($directory) || !is_dir($directory)) {
                    throw new \RuntimeException('Unsafe local OAuth key directory.');
                }

                continue;
            }

            if (!@mkdir($directory, 0700)) {
                throw new \RuntimeException('Unable to create the local OAuth key directory.');
            }

            $createdDirectories[] = $directory;
        }
    }

    /** @param list<string> $createdFiles */
    private function writeNewFile(string $path, string $contents, int $mode, array &$createdFiles): void
    {
        $temporaryPath = dirname($path).'/.'.basename($path).'.'.bin2hex(random_bytes(16)).'.tmp';
        $previousUmask = umask(0077);
        try {
            $file = @fopen($temporaryPath, 'x');
        } finally {
            umask($previousUmask);
        }

        if (!is_resource($file)) {
            throw new \RuntimeException(sprintf('Unable to create %s safely.', basename($path)));
        }

        $createdFiles[] = $temporaryPath;

        try {
            if (!@chmod($temporaryPath, $mode)) {
                throw new \RuntimeException(sprintf('Unable to protect %s.', basename($path)));
            }

            $offset = 0;
            $length = strlen($contents);
            while ($offset < $length) {
                $written = fwrite($file, substr($contents, $offset));
                if (!is_int($written) || $written === 0) {
                    throw new \RuntimeException(sprintf('Unable to write %s safely.', basename($path)));
                }

                $offset += $written;
            }

            if (!fflush($file)) {
                throw new \RuntimeException(sprintf('Unable to finish %s safely.', basename($path)));
            }

            if (!fclose($file)) {
                $file = false;
                throw new \RuntimeException(sprintf('Unable to finish %s safely.', basename($path)));
            }

            $file = false;

            if (!@link($temporaryPath, $path)) {
                throw new \RuntimeException(sprintf('Unable to publish %s without overwriting an existing file.', basename($path)));
            }

            $createdFiles[] = $path;
        } finally {
            if (is_resource($file)) {
                @fclose($file);
            }

            @unlink($temporaryPath);
        }
    }

    /** @param list<string>                                      $createdFiles
     * @param array<string, array{contents: string, mode: int}> $existingKeys
     * @param list<string>                                      $createdDirectories
     */
    private function rollbackLocalEnvironment(
        array $createdFiles,
        array $existingKeys,
        array $createdDirectories,
        string $keyDirectory,
        ?int $previousKeyDirectoryMode,
    ): void {
        foreach (array_reverse($createdFiles) as $path) {
            @unlink($path);
        }

        $this->restoreLocalFiles($existingKeys);

        if ($previousKeyDirectoryMode !== null) {
            @chmod($keyDirectory, $previousKeyDirectoryMode);
        }

        foreach (array_reverse($createdDirectories) as $directory) {
            @rmdir($directory);
        }
    }

    private function pathExists(string $path): bool
    {
        return file_exists($path) || is_link($path);
    }

    private function assertEnvironmentFileIsAbsent(string $fileName): void
    {
        if ($this->pathExists($this->projectDir.'/'.$fileName)) {
            throw new \RuntimeException(sprintf('%s already exists. Setup will not modify an existing environment; edit %s manually instead.', $fileName, $fileName));
        }
    }

    /** @return list<string> */
    private function existingLocalTargets(): array
    {
        $targets = ['.env.dev'];

        return array_filter(
            $targets,
            fn (string $target): bool => $this->pathExists($this->projectDir.'/'.$target),
        );
    }

    private function setupProduction(SymfonyStyle $io): bool
    {
        $this->assertEnvironmentFileIsAbsent('.env.prod');

        $template = $this->projectDir.'/.env.prod.example';
        $environmentFile = $this->projectDir.'/.env.prod';

        if (is_link($template) || !is_file($template)) {
            throw new \RuntimeException('Missing production environment template.');
        }

        if (!file_exists($environmentFile) && !is_link($environmentFile)) {
            $this->createProtectedFile($environmentFile, $this->readFile($template, '.env.prod.example'));
            $io->text('Created .env.prod with mode 600. Use the approved secret manager for production values when prompted.');
        }

        if (is_link($environmentFile) || !is_file($environmentFile)) {
            throw new \RuntimeException('.env.prod must be a regular file, not a symlink.');
        }

        if (!@chmod($environmentFile, 0600)) {
            throw new \RuntimeException('Unable to protect .env.prod with mode 600.');
        }

        $this->mergeMissingEnvironmentVariables($environmentFile, $template);
        $this->promptRequiredValues($environmentFile, $io, 'prod');
        $this->promptOptionalValues($environmentFile, $io, 'prod');
        if (preg_match(self::PLACEHOLDER_PATTERN, $this->readFile($environmentFile, '.env.prod')) === 1) {
            throw new \RuntimeException('.env.prod still contains template placeholders; provision real values through the approved secret manager before continuing.');
        }
        $this->displayEnvironmentVariables($environmentFile, $io, 'prod');

        if (!$io->confirm('Validate and build the production Docker image now?', false)) {
            return false;
        }

        $this->requireDocker($io);

        $productionCompose = ['docker', 'compose', '--env-file', $this->projectDir.'/.env.prod', '-f', 'docker/prod/compose.yaml'];
        $dockerSecrets = $this->dockerSecretEnvironment('prod', ['POSTGRES_PASSWORD', 'REDIS_PASSWORD']);
        $dockerSecrets['SYMFONY_DECRYPTION_SECRET'] = $this->productionDecryptionKey();
        $this->runSubprocess($io, [...$productionCompose, 'config', '--quiet'], 'Production Compose validation', $dockerSecrets);
        $this->runSubprocess($io, [...$productionCompose, 'build', '--pull'], 'Production image build', $dockerSecrets);

        return true;
    }

    private function requireDocker(SymfonyStyle $io): void
    {
        $this->runSubprocess($io, ['docker', 'compose', 'version'], 'Docker Compose check');
        $this->runSubprocess($io, ['docker', 'info'], 'Docker daemon check');
    }

    private function displayEnvironmentVariables(string $environmentFile, SymfonyStyle $io, string $environment): void
    {
        $contents = $this->readFile($environmentFile, basename($environmentFile));
        $values = (new Dotenv())->parse($contents, basename($environmentFile));
        $templateName = basename($environmentFile).'.example';
        $templateContents = $this->readFile($environmentFile.'.example', $templateName);
        $templateValues = (new Dotenv())->parse($templateContents, $templateName);
        $lines = preg_split('/\r\n|\n|\r/', $contents);
        $templateLines = preg_split('/\r\n|\n|\r/', $templateContents);
        if (!is_array($lines) || !is_array($templateLines)) {
            throw new \RuntimeException('Unable to parse the environment file safely.');
        }

        $environmentNames = [];
        foreach ($lines as $line) {
            if (preg_match('/^([A-Za-z_][A-Za-z0-9_]*)=/D', $line, $matches) === 1) {
                $environmentNames[$matches[1]] = true;
            }
        }
        foreach ($templateLines as $line) {
            if (preg_match('/^([A-Za-z_][A-Za-z0-9_]*)=/D', $line, $matches) === 1 && !isset($environmentNames[$matches[1]])) {
                $lines[] = $line;
                $environmentNames[$matches[1]] = true;
            }
        }

        $table = new Table($io);
        $table->setHeaders(['Environment variable', 'Current value or status']);
        foreach ($lines as $line) {
            if (preg_match('/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/D', $line, $matches) !== 1) {
                continue;
            }

            $name = $matches[1];
            $value = (string) ($values[$name] ?? $templateValues[$name] ?? '');
            if ($this->isSecretVariable($name)) {
                $status = $this->hasSecret($name, $environment)
                    ? 'configured in Symfony secrets vault (hidden)'
                    : (trim($value) === '' ? 'blank (secret input hidden)' : 'template value (secret input hidden)');
            } elseif (trim($value) === '') {
                $status = 'blank';
            } elseif (preg_match(self::PLACEHOLDER_PATTERN, $matches[2]) === 1) {
                $status = 'template placeholder: '.$value;
            } else {
                $status = $value;
            }

            $table->addRow([$name, $status]);
        }

        $io->text('Review the current values below. Press Enter at optional prompts to keep them; secret values are hidden.');
        $table->render();
    }

    /** @param list<string> $optionalVariables */
    private function promptRequiredValues(string $environmentFile, SymfonyStyle $io, string $environment, array $optionalVariables = []): void
    {
        $optionalVariables = [...$optionalVariables, ...self::OPTIONAL_ENVIRONMENT_VARIABLES];
        $contents = $this->readFile($environmentFile, basename($environmentFile));
        $parsedValues = (new Dotenv())->parse($contents, basename($environmentFile));
        $lines = preg_split('/(\r?\n)/', $contents, -1, PREG_SPLIT_DELIM_CAPTURE);
        if (!is_array($lines)) {
            throw new \RuntimeException('Unable to parse the environment file safely.');
        }

        $changed = false;
        for ($index = 0, $count = count($lines); $index < $count; $index += 2) {
            if (preg_match('/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/D', $lines[$index], $matches) !== 1) {
                continue;
            }

            $isSecret = $this->isSecretVariable($matches[1]);
            $value = (string) ($parsedValues[$matches[1]] ?? '');
            $isPlaceholder = preg_match(self::PLACEHOLDER_PATTERN, $value) === 1;
            if ($isSecret && ($isPlaceholder || ($matches[1] === 'APP_SECRET' && trim($value) === '')) && $this->hasSecret($matches[1], $environment)) {
                $this->removeAssignmentLine($lines, $index);
                $changed = true;

                continue;
            }
            if ($isSecret && !$isPlaceholder && trim($value) !== '') {
                $this->storeSecret($matches[1], $value, $environment);
                $this->removeAssignmentLine($lines, $index);
                $changed = true;

                continue;
            }
            if (!$isPlaceholder && !$isSecret && (!in_array($matches[1], $optionalVariables, true) || trim($value) !== '')) {
                continue;
            }
            if (!$isPlaceholder && $isSecret && trim($value) === '' && in_array($matches[1], $optionalVariables, true)) {
                continue;
            }
            if (in_array($matches[1], $optionalVariables, true)) {
                continue;
            }

            $sample = 'DATABASE_URL' === $matches[1]
                ? ' Example: postgresql://USER:PASSWORD@HOST:5432/DATABASE?serverVersion=16&charset=utf8'
                : '';
            $question = new Question(sprintf('Enter required value for %s%s:%s ', $matches[1], $isSecret ? ' (input hidden)' : '', $sample));
            if ($isSecret) {
                $question->setHidden(true);
                $question->setHiddenFallback(false);
            }
            $question->setValidator(static function (mixed $answer) use ($matches): string {
                if (!is_string($answer) || trim($answer) === '') {
                    throw new \RuntimeException(sprintf('A value is required for %s.', $matches[1]));
                }

                if ('DATABASE_URL' === $matches[1]) {
                    $parts = parse_url($answer);
                    if (!is_array($parts)
                        || strtolower((string) ($parts['scheme'] ?? '')) !== 'postgresql'
                        || empty($parts['host'])
                        || empty($parts['path'])
                        || $parts['path'] === '/') {
                        throw new \RuntimeException('DATABASE_URL must be a PostgreSQL connection URL with a host and database name.');
                    }
                }

                return $answer;
            });

            $answer = $io->askQuestion($question);
            if (!is_string($answer) || trim($answer) === '') {
                throw new \RuntimeException(sprintf('A value is required for %s.', $matches[1]));
            }

            if ($isSecret) {
                $this->storeSecret($matches[1], $answer, $environment);
                $this->removeAssignmentLine($lines, $index);
            } else {
                $escapedAnswer = str_replace(['\\', '"', '$'], ['\\\\', '\\"', '\\$'], $answer);
                $lines[$index] = $matches[1].'="'.$escapedAnswer.'"';
            }
            $changed = true;
        }

        if ($changed) {
            $this->replaceProtectedFile($environmentFile, implode('', $lines));
        }
    }

    private function promptOptionalValues(string $environmentFile, SymfonyStyle $io, string $environment): void
    {
        $contents = $this->readFile($environmentFile, basename($environmentFile));
        $lines = preg_split('/(\r?\n)/', $contents, -1, PREG_SPLIT_DELIM_CAPTURE);
        if (!is_array($lines)) {
            throw new \RuntimeException('Unable to parse the environment file safely.');
        }

        $lineIndexes = [];
        for ($index = 0, $count = count($lines); $index < $count; $index += 2) {
            if (preg_match('/^([A-Za-z_][A-Za-z0-9_]*)=/D', $lines[$index], $matches) === 1
                && in_array($matches[1], self::OPTIONAL_ENVIRONMENT_VARIABLES, true)) {
                $lineIndexes[$matches[1]] ??= $index;
            }
        }

        $changed = false;
        $socialVariables = array_filter(
            array_keys($lineIndexes),
            static fn (string $name): bool => str_starts_with($name, 'SOCIAL_'),
        );
        if ($socialVariables !== []) {
            $io->text('Social sign-in is enabled only when its *_ENABLED value is 1.');
            if (!$io->confirm('Do you want to configure social SSO settings?', true)) {
                foreach ($socialVariables as $name) {
                    $lineIndex = $lineIndexes[$name] ?? null;
                    if ($lineIndex !== null && str_ends_with($name, '_ENABLED')) {
                        $lines[$lineIndex] = $name.'=0';
                        $changed = true;
                    }

                    unset($lineIndexes[$name]);
                }
            }
        }

        foreach (self::OPTIONAL_ENVIRONMENT_VARIABLES as $name) {
            if (!isset($lineIndexes[$name])) {
                continue;
            }

            $isSecret = $this->isSecretVariable($name);
            $question = new Question(sprintf('Enter optional value for %s%s (press Enter to keep the current value): ', $name, $isSecret ? ' (input hidden)' : ''));
            if ($isSecret) {
                $question->setHidden(true);
                $question->setHiddenFallback(false);
            }

            $answer = $io->askQuestion($question);
            if (!is_string($answer) || trim($answer) === '') {
                continue;
            }

            if ($isSecret) {
                $this->storeSecret($name, $answer, $environment);
                $this->removeAssignmentLine($lines, $lineIndexes[$name]);
            } else {
                $escapedAnswer = str_replace(['\\', '"', '$'], ['\\\\', '\\"', '\\$'], $answer);
                $lines[$lineIndexes[$name]] = $name.'="'.$escapedAnswer.'"';
            }
            $changed = true;
        }

        if ($changed) {
            $this->replaceProtectedFile($environmentFile, implode('', $lines));
        }
    }

    private function migrateExistingSecrets(string $environmentFile, string $environment): void
    {
        $contents = $this->readFile($environmentFile, basename($environmentFile));
        $parsedValues = (new Dotenv())->parse($contents, basename($environmentFile));
        $lines = preg_split('/(\r?\n)/', $contents, -1, PREG_SPLIT_DELIM_CAPTURE);
        if (!is_array($lines)) {
            throw new \RuntimeException('Unable to parse the environment file safely.');
        }

        $changed = false;
        for ($index = 0, $count = count($lines); $index < $count; $index += 2) {
            if (preg_match('/^([A-Za-z_][A-Za-z0-9_]*)=/D', $lines[$index], $matches) !== 1 || !$this->isSecretVariable($matches[1])) {
                continue;
            }

            $value = (string) ($parsedValues[$matches[1]] ?? '');
            if (trim($value) === '' || preg_match(self::PLACEHOLDER_PATTERN, $value) === 1) {
                continue;
            }

            $this->storeSecret($matches[1], $value, $environment);
            $lines[$index] = '';
            $changed = true;
        }

        if ($changed) {
            $this->replaceProtectedFile($environmentFile, implode('', $lines));
        }
    }

    private function isSecretVariable(string $name): bool
    {
        return !in_array($name, self::NON_SECRET_KEY_PATH_VARIABLES, true)
            && preg_match(self::SECRET_NAME_PATTERN, $name) === 1;
    }

    /** @param array<int, string> $lines */
    private function removeAssignmentLine(array &$lines, int $index): void
    {
        $lines[$index] = '';
        if (isset($lines[$index + 1]) && preg_match('/^\r?\n$/D', $lines[$index + 1]) === 1) {
            $lines[$index + 1] = '';
        }
    }

    private function storeSecret(string $name, string $value, string $environment): void
    {
        $process = new Process([
            PHP_BINARY,
            $this->projectDir.'/bin/console',
            'secrets:set',
            '--env='.$environment,
            $name,
            '-',
        ], $this->projectDir);
        $process->setInput($value);
        $process->disableOutput();
        $process->setTimeout(60);

        try {
            $process->run();
        } catch (ProcessStartFailedException) {
            throw new \RuntimeException(sprintf('Unable to store %s in the Symfony secrets vault.', $name));
        }

        if ($process->getExitCode() !== 0) {
            throw new \RuntimeException(sprintf('Unable to store %s in the Symfony secrets vault.', $name));
        }
    }

    private function revealSecret(string $name, string $environment): string
    {
        $process = new Process([
            PHP_BINARY,
            $this->projectDir.'/bin/console',
            'secrets:reveal',
            '--env='.$environment,
            $name,
        ], $this->projectDir, [$name => '']);
        $process->setTimeout(60);

        try {
            $process->run();
        } catch (ProcessStartFailedException) {
            throw new \RuntimeException(sprintf('Unable to read %s from the Symfony secrets vault.', $name));
        }

        if ($process->getExitCode() !== 0) {
            throw new \RuntimeException(sprintf('Unable to read %s from the Symfony secrets vault.', $name));
        }

        return rtrim($process->getErrorOutput(), "\r\n");
    }

    private function hasSecret(string $name, string $environment): bool
    {
        try {
            return trim($this->revealSecret($name, $environment)) !== '';
        } catch (\RuntimeException) {
            return false;
        }
    }

    /** @param list<string> $names
     *
     * @return array<string, string>
     */
    private function dockerSecretEnvironment(string $environment, array $names): array
    {
        $variables = [];
        foreach ($names as $name) {
            if ($this->hasSecret($name, $environment)) {
                $variables[$name] = $this->revealSecret($name, $environment);
            }
        }

        return $variables;
    }

    private function productionDecryptionKey(): string
    {
        $keyFile = $this->projectDir.'/config/secrets/prod/prod.decrypt.private.php';
        if (is_link($keyFile) || !is_file($keyFile) || !is_readable($keyFile)) {
            throw new \RuntimeException('The production Symfony secrets decryption key is unavailable.');
        }

        $key = require $keyFile;
        if (!is_string($key) || $key === '') {
            throw new \RuntimeException('The production Symfony secrets decryption key is invalid.');
        }

        return $key;
    }

    private function mergeMissingEnvironmentVariables(string $environmentFile, string $templateFile): void
    {
        if (is_link($templateFile) || !is_file($templateFile) || !is_readable($templateFile)) {
            throw new \RuntimeException(sprintf('Missing or unsafe %s.', basename($templateFile)));
        }

        $contents = $this->readFile($environmentFile, basename($environmentFile));
        $template = $this->readFile($templateFile, basename($templateFile));
        $existingNames = [];

        foreach (preg_split('/\r\n|\n|\r/', $contents) ?: [] as $line) {
            if (preg_match('/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=/D', $line, $matches) === 1) {
                $existingNames[$matches[1]] = true;
            }
        }

        $missingLines = [];
        foreach (preg_split('/\r\n|\n|\r/', $template) ?: [] as $line) {
            if (preg_match('/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=/D', $line, $matches) !== 1 || isset($existingNames[$matches[1]])) {
                continue;
            }

            $missingLines[] = $line;
            $existingNames[$matches[1]] = true;
        }

        if ($missingLines === []) {
            return;
        }

        $newline = str_contains($contents, "\r\n") ? "\r\n" : "\n";
        if ($contents !== '' && !str_ends_with($contents, "\n") && !str_ends_with($contents, "\r")) {
            $contents .= $newline;
        }

        $this->replaceProtectedFile($environmentFile, $contents.implode($newline, $missingLines).$newline);
    }

    /**
     * @param list<string>          $arguments
     * @param array<string, string> $environmentVariables
     */
    private function runSubprocess(SymfonyStyle $io, array $arguments, string $step, array $environmentVariables = []): void
    {
        $io->text($step.'...');

        $process = new Process($arguments, $this->projectDir);
        if ($environmentVariables !== []) {
            $process->setEnv($environmentVariables);
        }
        $process->disableOutput();

        $processHelper = $this->getHelper('process');
        if (!$processHelper instanceof ProcessHelper) {
            throw new \LogicException('The process helper is not configured.');
        }

        try {
            $processHelper->run(new NullOutput(), $process);
        } catch (ProcessStartFailedException) {
            throw new \RuntimeException(sprintf('%s could not start; verify Docker and Compose are installed.', $step));
        }

        $exitCode = $process->getExitCode();
        if ($exitCode !== 0) {
            throw new \RuntimeException(sprintf('%s failed with exit code %s.', $step, $exitCode ?? 'unknown'));
        }
    }

    private function readFile(string $path, string $name): string
    {
        $contents = @file_get_contents($path);
        if (!is_string($contents)) {
            throw new \RuntimeException(sprintf('Unable to read %s.', $name));
        }

        return $contents;
    }

    private function createProtectedFile(string $path, string $contents): void
    {
        $previousUmask = umask(0077);
        try {
            $handle = @fopen($path, 'xb');
        } finally {
            umask($previousUmask);
        }

        if (!is_resource($handle)) {
            throw new \RuntimeException('Unable to create .env.prod without overwriting an existing file.');
        }

        try {
            if (!@chmod($path, 0600) || (strlen($contents) > 0 && fwrite($handle, $contents) !== strlen($contents)) || !fflush($handle)) {
                throw new \RuntimeException('Unable to create .env.prod safely.');
            }
        } catch (\Throwable $exception) {
            fclose($handle);
            @unlink($path);
            throw new \RuntimeException('Unable to create .env.prod safely.', 0, $exception);
        }

        fclose($handle);
    }

    private function replaceProtectedFile(string $path, string $contents, int $mode = 0600): void
    {
        $temporaryPath = dirname($path).'/.'.basename($path).'.'.bin2hex(random_bytes(16)).'.tmp';
        $previousUmask = umask(0077);
        try {
            $handle = @fopen($temporaryPath, 'xb');
        } finally {
            umask($previousUmask);
        }

        if (!is_resource($handle)) {
            throw new \RuntimeException(sprintf('Unable to update %s safely.', basename($path)));
        }

        try {
            if (!@chmod($temporaryPath, $mode) || (strlen($contents) > 0 && fwrite($handle, $contents) !== strlen($contents)) || !fflush($handle)) {
                throw new \RuntimeException(sprintf('Unable to update %s safely.', basename($path)));
            }
        } catch (\Throwable $exception) {
            fclose($handle);
            @unlink($temporaryPath);
            throw new \RuntimeException(sprintf('Unable to update %s safely.', basename($path)), 0, $exception);
        }

        fclose($handle);
        if (!@rename($temporaryPath, $path)) {
            @unlink($temporaryPath);
            throw new \RuntimeException(sprintf('Unable to update %s safely.', basename($path)));
        }
    }
}
