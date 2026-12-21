<?php

declare(strict_types=1);

namespace App\Command;

use Defuse\Crypto\Key;
use OpenSSLAsymmetricKey;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpKernel\KernelInterface;
use Throwable;

#[AsCommand(
    name: 'app:dev:env:init',
    description: 'Initialize local development secrets and OAuth signing keys.',
)]
final class InitializeLocalEnvironmentCommand extends Command
{
    public function __construct(
        private readonly KernelInterface $kernel,
        #[Autowire('%kernel.project_dir%')]
        private readonly string $projectDir,
    ) {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);

        if ($this->kernel->getEnvironment() !== 'dev') {
            $io->error('This command is available only in the dev environment.');

            return Command::FAILURE;
        }

        $createdFiles = [];
        $createdDirectories = [];
        $keyDirectory = $this->projectDir.'/docker/local/keys';
        $previousKeyDirectoryMode = null;
        $existingTargets = [];

        try {
            $previousKeyDirectoryMode = $this->preflight();
            $existingTargets = $this->existingTargetPaths();

            if ($existingTargets !== []) {
                $io->error(sprintf(
                    'Existing local targets already exist and were not overwritten: %s.',
                    implode(', ', $existingTargets),
                ));

                return Command::FAILURE;
            }

            $template = @file_get_contents($this->projectDir.'/.env.example');

            if (!is_string($template)) {
                throw new \RuntimeException();
            }

            $privatePem = '';
            $publicPem = '';
            $environment = $this->createEnvironment($template, $privatePem, $publicPem);
            $previousUmask = umask(0077);

            try {
                $this->ensureKeyDirectories($createdDirectories);

                if (!@chmod($keyDirectory, 0700)) {
                    throw new \RuntimeException();
                }

                $this->writeNewFile($keyDirectory.'/private.pem', $privatePem, 0600, $createdFiles);
                $this->writeNewFile($keyDirectory.'/public.pem', $publicPem, 0644, $createdFiles);
                $this->writeNewFile($this->projectDir.'/.env', $environment, 0600, $createdFiles);
            } finally {
                umask($previousUmask);
            }
        } catch (Throwable) {
            $this->rollback(
                $createdFiles,
                $createdDirectories,
                $keyDirectory,
                $previousKeyDirectoryMode,
            );
            $existingTargets = $this->existingTargetPaths();

            if ($existingTargets !== []) {
                $io->error(sprintf(
                    'Existing local targets already exist and were not overwritten: %s.',
                    implode(', ', $existingTargets),
                ));
            } else {
                $io->error('Unable to initialize the local environment safely.');
            }

            return Command::FAILURE;
        }

        $io->success('Local development environment and OAuth signing keys were created.');

        return Command::SUCCESS;
    }

    private function preflight(): ?int
    {
        $template = $this->projectDir.'/.env.example';

        if (is_link($template) || !is_file($template) || !is_readable($template)) {
            throw new \RuntimeException();
        }

        foreach (['.env', 'docker/local/keys/private.pem', 'docker/local/keys/public.pem'] as $target) {
            $path = $this->projectDir.'/'.$target;

            if ($this->pathExists($path) && (is_link($path) || !is_file($path))) {
                throw new \RuntimeException();
            }
        }

        foreach ([$this->projectDir.'/docker', $this->projectDir.'/docker/local', $this->projectDir.'/docker/local/keys'] as $directory) {
            if ($this->pathExists($directory) && (is_link($directory) || !is_dir($directory))) {
                throw new \RuntimeException();
            }
        }

        $keyDirectory = $this->projectDir.'/docker/local/keys';

        if (!is_dir($keyDirectory)) {
            return null;
        }

        $permissions = fileperms($keyDirectory);

        if (!is_int($permissions)) {
            throw new \RuntimeException();
        }

        return $permissions & 0777;
    }

    private function createEnvironment(string $template, string &$privatePem, string &$publicPem): string
    {
        $appSecret = bin2hex(random_bytes(32));
        $mfaKey = Key::createNewRandomKey()->saveToAsciiSafeString();
        $oauthEncryptionKey = bin2hex(random_bytes(16));
        $passphrase = bin2hex(random_bytes(32));
        $privateKey = openssl_pkey_new([
            'private_key_bits' => 4096,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        if (!$privateKey instanceof OpenSSLAsymmetricKey) {
            throw new \RuntimeException();
        }

        if (!openssl_pkey_export($privateKey, $privatePem, $passphrase)) {
            throw new \RuntimeException();
        }

        $details = openssl_pkey_get_details($privateKey);

        if (!is_array($details) || !is_string($details['key'] ?? null)) {
            throw new \RuntimeException();
        }

        $publicPem = $details['key'];
        $values = [
            'APP_SECRET' => $appSecret,
            'IDP_MFA_ENCRYPTION_KEY' => $mfaKey,
            'OAUTH_ENCRYPTION_KEY' => $oauthEncryptionKey,
            'OAUTH_PASSPHRASE' => $passphrase,
        ];

        foreach ($values as $name => $value) {
            $pattern = '/^'.preg_quote($name, '/').'=.*$/m';
            $updated = preg_replace($pattern, $name.'='.$value, $template, -1, $count);

            if (!is_string($updated) || $count !== 1) {
                throw new \RuntimeException();
            }

            $template = $updated;
        }

        return $template;
    }

    /** @param list<string> $createdDirectories */
    private function ensureKeyDirectories(array &$createdDirectories): void
    {
        foreach ([$this->projectDir.'/docker', $this->projectDir.'/docker/local', $this->projectDir.'/docker/local/keys'] as $directory) {
            if ($this->pathExists($directory)) {
                if (is_link($directory) || !is_dir($directory)) {
                    throw new \RuntimeException();
                }

                continue;
            }

            if (!@mkdir($directory, 0700)) {
                throw new \RuntimeException();
            }

            $createdDirectories[] = $directory;
        }
    }

    /** @param list<string> $createdFiles */
    private function writeNewFile(string $path, string $contents, int $mode, array &$createdFiles): void
    {
        $file = @fopen($path, 'x');

        if (!is_resource($file)) {
            throw new \RuntimeException();
        }

        $createdFiles[] = $path;

        try {
            if (!@chmod($path, $mode)) {
                throw new \RuntimeException();
            }

            $offset = 0;
            $length = strlen($contents);

            while ($offset < $length) {
                $written = fwrite($file, substr($contents, $offset));

                if (!is_int($written) || $written === 0) {
                    throw new \RuntimeException();
                }

                $offset += $written;
            }

            if (!@fclose($file)) {
                $file = false;
                throw new \RuntimeException();
            }

            $file = false;
        } finally {
            if (is_resource($file)) {
                @fclose($file);
            }
        }
    }

    /** @param list<string> $createdFiles
     *  @param list<string> $createdDirectories
     */
    private function rollback(
        array $createdFiles,
        array $createdDirectories,
        string $keyDirectory,
        ?int $previousKeyDirectoryMode,
    ): void {
        foreach (array_reverse($createdFiles) as $path) {
            @unlink($path);
        }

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

    /** @return list<string> */
    private function existingTargetPaths(): array
    {
        $targets = ['.env', 'docker/local/keys/private.pem', 'docker/local/keys/public.pem'];

        return array_values(array_filter(
            $targets,
            fn (string $target): bool => $this->pathExists($this->projectDir.'/'.$target),
        ));
    }
}