<?php

declare(strict_types=1);

namespace App\Identity;

use Symfony\Component\DependencyInjection\Attribute\Autowire;

final readonly class PerformanceSandboxProvisioningGuard
{
    private const ISSUER = 'https://idp.test:9443';

    public function __construct(
        #[Autowire('%kernel.project_dir%')]
        private string $projectDir,
        private PerformanceSandboxOutputWriterInterface $writer,
    ) {
    }

    public static function canonicalSiblingPath(string $projectDirectory, string $siblingName): string
    {
        if (!str_starts_with($projectDirectory, DIRECTORY_SEPARATOR)
            || $siblingName === ''
            || $siblingName !== basename($siblingName)
            || in_array($siblingName, ['.', '..'], true)
        ) {
            throw new \InvalidArgumentException('The sibling path is unsafe.');
        }

        $parentDirectory = dirname($projectDirectory);
        $parentDirectory = $parentDirectory === DIRECTORY_SEPARATOR ? '' : rtrim($parentDirectory, DIRECTORY_SEPARATOR);

        return $parentDirectory.DIRECTORY_SEPARATOR.$siblingName;
    }

    /**
     * @return array{demo: resource, performance: resource, demo_path: string, performance_path: string}
     */
    public function reserve(
        string $environment,
        string $sandboxFlag,
        string $defaultUri,
        string $identityPublicBaseUrl,
        string $databaseUrl,
    ): array {
        if ($environment !== 'performance'
            || $sandboxFlag !== '1'
            || $defaultUri !== self::ISSUER
            || $identityPublicBaseUrl !== self::ISSUER
        ) {
            throw new \InvalidArgumentException('Performance sandbox provisioning is not enabled for this environment.');
        }

        $database = parse_url($databaseUrl);
        if (!is_array($database)
            || ($database['host'] ?? null) !== 'database'
            || ($database['path'] ?? null) !== '/identity'
        ) {
            throw new \InvalidArgumentException('Performance sandbox provisioning requires the isolated database target.');
        }

        $paths = $this->outputPaths();
        foreach ($paths as $path) {
            if (file_exists($path) || is_link($path)) {
                throw new \InvalidArgumentException('A performance sandbox output already exists; no files were changed.');
            }
        }

        $handles = [];
        $previousUmask = umask(0077);

        try {
            foreach ($paths as $key => $path) {
                $handle = @fopen($path, 'x+b');
                if (!is_resource($handle)) {
                    throw new \RuntimeException('Performance sandbox output files could not be reserved safely.');
                }

                $handles[$key] = $handle;
                if (!@chmod($path, 0600)) {
                    throw new \RuntimeException('Performance sandbox output files could not be secured.');
                }

                $fileStat = fstat($handle);
                if (!is_array($fileStat) || ($fileStat['mode'] & 0777) !== 0600) {
                    throw new \RuntimeException('Performance sandbox output files could not be secured.');
                }
            }
        } catch (\Throwable $exception) {
            $this->discard([
                'demo' => $handles['demo'] ?? null,
                'performance' => $handles['performance'] ?? null,
                'demo_path' => $paths['demo'],
                'performance_path' => $paths['performance'],
            ]);

            throw $exception;
        } finally {
            umask($previousUmask);
        }

        return [
            'demo' => $handles['demo'],
            'performance' => $handles['performance'],
            'demo_path' => $paths['demo'],
            'performance_path' => $paths['performance'],
        ];
    }

    /**
     * @param array{demo: resource, performance: resource, demo_path: string, performance_path: string} $reservation
     */
    public function write(array $reservation, string $demoContents, string $performanceContents): void
    {
        try {
            $this->writer->write($reservation['demo'], $demoContents);
            $this->writer->write($reservation['performance'], $performanceContents);
        } catch (\Throwable $exception) {
            $this->discard($reservation);

            throw $exception;
        }
    }

    /**
     * @param array{demo: resource, performance: resource, demo_path: string, performance_path: string} $reservation
     */
    public function complete(array $reservation): void
    {
        fclose($reservation['demo']);
        fclose($reservation['performance']);
    }

    /**
     * @param array{demo: resource|null, performance: resource|null, demo_path: string, performance_path: string} $reservation
     */
    public function discard(array $reservation): void
    {
        foreach (['demo', 'performance'] as $key) {
            $handle = $reservation[$key];
            if (!is_resource($handle)) {
                continue;
            }

            $fileStat = fstat($handle);
            fclose($handle);

            $path = $reservation[$key.'_path'];
            clearstatcache(true, $path);
            $pathStat = @lstat($path);
            if (is_array($fileStat)
                && is_array($pathStat)
                && $fileStat['dev'] === $pathStat['dev']
                && $fileStat['ino'] === $pathStat['ino']
            ) {
                @unlink($path);
            }
        }
    }

    /**
     * @return array{demo: string, performance: string}
     */
    private function outputPaths(): array
    {
        $projectDirectory = realpath($this->projectDir);
        if (!is_string($projectDirectory) || !is_dir($projectDirectory)) {
            throw new \InvalidArgumentException('The project output directory is unsafe.');
        }

        $demoDirectory = self::canonicalSiblingPath($projectDirectory, 'ciam-demo');
        if (is_link($demoDirectory) || realpath($demoDirectory) !== $demoDirectory || !is_dir($demoDirectory)) {
            throw new \InvalidArgumentException('The sibling demo output directory is unsafe.');
        }

        $ignoreFile = $demoDirectory.'/.gitignore';
        if (is_link($ignoreFile) || !is_file($ignoreFile) || realpath($ignoreFile) !== $ignoreFile) {
            throw new \InvalidArgumentException('The sibling demo output directory is unsafe.');
        }

        $ignoreRules = @file_get_contents($ignoreFile);
        if (!is_string($ignoreRules)) {
            throw new \InvalidArgumentException('The sibling demo output directory is unsafe.');
        }

        $ignoreRules = array_map(trim(...), preg_split('/\R/', $ignoreRules) ?: []);
        if (!in_array('.env', $ignoreRules, true) || !in_array('.env.performance', $ignoreRules, true)) {
            throw new \InvalidArgumentException('The demo credential output files are not ignored.');
        }

        return [
            'demo' => $demoDirectory.'/.env',
            'performance' => $demoDirectory.'/.env.performance',
        ];
    }
}
