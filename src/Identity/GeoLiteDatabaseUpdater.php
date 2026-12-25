<?php

declare(strict_types=1);

namespace App\Identity;

use GeoIp2\Database\Reader;
use MaxMind\Db\Reader\InvalidDatabaseException;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

final readonly class GeoLiteDatabaseUpdater
{
    private const MAX_ARCHIVE_BYTES = 100_000_000;
    private const MAX_ARCHIVE_ENTRIES = 32;
    private const MAX_ARCHIVE_UNCOMPRESSED_BYTES = 150_000_000;
    private const MAX_ARCHIVE_PROCESSING_NANOSECONDS = 10_000_000_000;
    private const MAX_DATABASE_BYTES = 100_000_000;
    private const MAX_DURATION_SECONDS = 120;
    private const MAX_REDIRECTS = 3;
    private const REDIRECT_HOST = 'mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com';

    public function __construct(
        private HttpClientInterface $httpClient,
        private string $accountId,
        private string $licenseKey,
        private string $countryDatabasePath,
        private string $asnDatabasePath,
        #[Autowire('%kernel.project_dir%')]
        private string $projectDir,
    ) {
    }

    /** @return list<string> */
    public function update(): array
    {
        if (trim($this->accountId) === '' || trim($this->licenseKey) === '') {
            throw new \RuntimeException('Configure MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY before updating GeoLite2 databases.');
        }

        $countryPath = $this->targetPath($this->countryDatabasePath);
        $asnPath = $this->targetPath($this->asnDatabasePath);
        if ($countryPath === $asnPath) {
            throw new \RuntimeException('GeoLite2 Country and ASN database paths must be different.');
        }

        $prepared = [];
        try {
            $prepared[] = $this->prepareDatabase(
                'GeoLite2-Country',
                'GeoLite2-Country.mmdb',
                'GeoLite2-Country',
                $countryPath,
            );
            $prepared[] = $this->prepareDatabase(
                'GeoLite2-ASN',
                'GeoLite2-ASN.mmdb',
                'GeoLite2-ASN',
                $asnPath,
            );

            $this->installDatabases($prepared);
        } finally {
            foreach ($prepared as $database) {
                if (is_file($database['temporaryPath'])) {
                    @unlink($database['temporaryPath']);
                }
            }
        }

        return ['GeoLite2-Country.mmdb', 'GeoLite2-ASN.mmdb'];
    }

    /** @return array{path: string, temporaryPath: string} */
    private function prepareDatabase(string $edition, string $filename, string $databaseType, string $targetPath): array
    {
        $directory = dirname($targetPath);
        $archivePath = $this->temporaryPath($directory, '.geolite2-download-', '.tar.gz');
        $databasePath = null;

        try {
            $databasePath = $this->temporaryPath($directory, '.geolite2-validated-', '.mmdb');
            $this->downloadArchive($edition, $archivePath);
            $this->extractDatabase($archivePath, $filename, $edition, $databasePath);
            $this->validateDatabase($databasePath, $databaseType);
            if (!@chmod($databasePath, 0644)) {
                throw new \RuntimeException('Unable to set database permissions.');
            }

            return ['path' => $targetPath, 'temporaryPath' => $databasePath];
        } catch (\RuntimeException $exception) {
            if ($databasePath !== null) {
                @unlink($databasePath);
            }

            throw $exception;
        } finally {
            @unlink($archivePath);
        }
    }

    private function downloadArchive(string $edition, string $archivePath): void
    {
        $url = sprintf('https://download.maxmind.com/geoip/databases/%s/download?suffix=tar.gz', $edition);
        $authenticated = true;

        for ($redirects = 0; $redirects <= self::MAX_REDIRECTS; ++$redirects) {
            $response = null;
            try {
                $options = [
                    'timeout' => 20,
                    'max_duration' => self::MAX_DURATION_SECONDS,
                    'max_redirects' => 0,
                    'buffer' => false,
                ];
                if ($authenticated) {
                    $options['auth_basic'] = [$this->accountId, $this->licenseKey];
                }

                $response = $this->httpClient->request('GET', $url, $options);
                $statusCode = $response->getStatusCode();
                if ($statusCode === 200) {
                    $this->writeResponse($response, $archivePath);

                    return;
                }

                if (!in_array($statusCode, [301, 302, 303, 307, 308], true) || $redirects === self::MAX_REDIRECTS) {
                    throw new \RuntimeException('MaxMind did not return a usable database download.');
                }

                $location = $response->getHeaders(false)['location'][0] ?? null;
                $url = $this->validatedRedirect($location);
                $authenticated = false;
            } catch (ExceptionInterface|\RuntimeException $exception) {
                throw new \RuntimeException('Unable to download the GeoLite2 database from MaxMind.', previous: $exception);
            } finally {
                $response?->cancel();
            }
        }

        throw new \RuntimeException('Unable to download the GeoLite2 database from MaxMind.');
    }

    private function writeResponse(ResponseInterface $response, string $path): void
    {
        $output = @fopen($path, 'wb');
        if ($output === false) {
            throw new \RuntimeException('Unable to write the GeoLite2 download.');
        }

        $bytesWritten = 0;
        try {
            foreach ($this->httpClient->stream($response, self::MAX_DURATION_SECONDS) as $chunk) {
                if ($chunk->isTimeout()) {
                    throw new \RuntimeException('The GeoLite2 download timed out.');
                }

                $content = $chunk->getContent();
                $bytesWritten += strlen($content);
                if ($bytesWritten > self::MAX_ARCHIVE_BYTES) {
                    throw new \RuntimeException('The GeoLite2 download exceeded its size limit.');
                }

                $offset = 0;
                $contentLength = strlen($content);
                while ($offset < $contentLength) {
                    $written = fwrite($output, substr($content, $offset));
                    if ($written === false || $written === 0) {
                        throw new \RuntimeException('Unable to write the GeoLite2 download.');
                    }
                    $offset += $written;
                }
            }

            if ($bytesWritten === 0 || !fflush($output)) {
                throw new \RuntimeException('The GeoLite2 download was empty or incomplete.');
            }
        } finally {
            fclose($output);
        }
    }

    private function validatedRedirect(?string $location): string
    {
        if ($location === null) {
            throw new \RuntimeException('MaxMind returned an invalid database redirect.');
        }

        $parts = parse_url($location);
        if (
            !is_array($parts)
            || ($parts['scheme'] ?? null) !== 'https'
            || strtolower($parts['host'] ?? '') !== self::REDIRECT_HOST
            || isset($parts['user'])
            || isset($parts['pass'])
            || (isset($parts['port']) && $parts['port'] !== 443)
        ) {
            throw new \RuntimeException('MaxMind returned an untrusted database redirect.');
        }

        return $location;
    }

    private function extractDatabase(string $archivePath, string $filename, string $edition, string $databasePath): void
    {
        try {
            $archive = new \PharData($archivePath);
            $matches = [];
            $entryCount = 0;
            $uncompressedBytes = 0;
            $deadline = hrtime(true) + self::MAX_ARCHIVE_PROCESSING_NANOSECONDS;
            foreach (new \RecursiveIteratorIterator($archive) as $entry) {
                if (++$entryCount > self::MAX_ARCHIVE_ENTRIES || hrtime(true) > $deadline) {
                    throw new \RuntimeException('The GeoLite2 archive exceeded its processing limits.');
                }

                if ($entry instanceof \PharFileInfo && $entry->isFile()) {
                    $entrySize = $entry->getSize();
                    $uncompressedBytes += $entrySize;
                    if ($entrySize > self::MAX_DATABASE_BYTES || $uncompressedBytes > self::MAX_ARCHIVE_UNCOMPRESSED_BYTES) {
                        throw new \RuntimeException('The GeoLite2 archive exceeded its expanded-size limit.');
                    }
                }

                if (!$entry instanceof \PharFileInfo || $entry->getFilename() !== $filename) {
                    continue;
                }

                $relativePath = $this->archiveRelativePath($entry->getPathName(), basename($archivePath));
                $expectedPath = '/^'.preg_quote($edition, '/').'_[0-9]{8}\/'.preg_quote($filename, '/').'$/D';
                if (
                    $relativePath === null
                    || preg_match($expectedPath, $relativePath) !== 1
                    || !$entry->isFile()
                    || $entry->isLink()
                    || $entry->getSize() < 1
                    || $entry->getSize() > self::MAX_DATABASE_BYTES
                ) {
                    throw new \RuntimeException('The GeoLite2 archive contains an invalid database entry.');
                }

                $matches[] = $entry;
            }

            if (count($matches) !== 1) {
                throw new \RuntimeException('The GeoLite2 archive did not contain exactly one expected database.');
            }

            $input = @fopen($matches[0]->getPathName(), 'rb');
            if ($input === false) {
                throw new \RuntimeException('Unable to read the GeoLite2 database from its archive.');
            }
            $output = @fopen($databasePath, 'wb');
            if ($output === false) {
                fclose($input);
                throw new \RuntimeException('Unable to stage the GeoLite2 database.');
            }

            try {
                $copiedBytes = stream_copy_to_stream($input, $output, self::MAX_DATABASE_BYTES + 1);
                if ($copiedBytes === false || $copiedBytes < 1 || $copiedBytes > self::MAX_DATABASE_BYTES || !fflush($output)) {
                    throw new \RuntimeException('The extracted GeoLite2 database was invalid or oversized.');
                }
            } finally {
                fclose($input);
                fclose($output);
            }
        } catch (\Exception $exception) {
            @unlink($databasePath);

            throw new \RuntimeException('Unable to extract the expected GeoLite2 database.', previous: $exception);
        }
    }

    private function archiveRelativePath(string $path, string $archiveName): ?string
    {
        $marker = '/'.$archiveName.'/';
        $position = strrpos($path, $marker);

        return $position === false ? null : substr($path, $position + strlen($marker));
    }

    private function validateDatabase(string $path, string $expectedType): void
    {
        $reader = null;
        try {
            $reader = new Reader($path);
            if ($reader->metadata()->databaseType !== $expectedType) {
                throw new \RuntimeException('The downloaded MMDB has an unexpected database type.');
            }
        } catch (InvalidDatabaseException|\RuntimeException|\BadMethodCallException|\InvalidArgumentException|\UnexpectedValueException $exception) {
            throw new \RuntimeException('The downloaded MMDB is invalid or has an unexpected database type.', previous: $exception);
        } finally {
            $reader?->close();
        }
    }

    /** @param list<array{path: string, temporaryPath: string}> $prepared */
    private function installDatabases(array $prepared): void
    {
        /** @var array<string, string> $backups */
        $backups = [];
        /** @var list<string> $installed */
        $installed = [];
        $retainBackups = false;

        try {
            foreach ($prepared as $database) {
                $targetPath = $database['path'];
                if (is_link($targetPath) || (file_exists($targetPath) && !is_file($targetPath))) {
                    throw new \RuntimeException('A GeoLite2 target is not a regular file.');
                }

                if (is_file($targetPath)) {
                    $backupPath = $this->temporaryPath(dirname($targetPath), '.geolite2-previous-');
                    if (!@copy($targetPath, $backupPath) || !@chmod($backupPath, 0644)) {
                        @unlink($backupPath);
                        throw new \RuntimeException('Unable to preserve the existing GeoLite2 database.');
                    }
                    $backups[$targetPath] = $backupPath;
                }

                if (!@rename($database['temporaryPath'], $targetPath)) {
                    throw new \RuntimeException('Unable to install the updated GeoLite2 database.');
                }
                $installed[] = $targetPath;
            }
        } catch (\RuntimeException $exception) {
            foreach (array_reverse($installed) as $targetPath) {
                if (isset($backups[$targetPath])) {
                    if (@rename($backups[$targetPath], $targetPath)) {
                        unset($backups[$targetPath]);
                    } else {
                        $retainBackups = true;
                    }
                } elseif (!@unlink($targetPath)) {
                    $retainBackups = true;
                }
            }

            throw new \RuntimeException($retainBackups ? 'GeoLite2 installation failed; a previous database copy was retained for recovery.' : 'GeoLite2 installation failed; existing databases were restored.', previous: $exception);
        } finally {
            if (!$retainBackups) {
                foreach ($backups as $backupPath) {
                    @unlink($backupPath);
                }
            }
        }
    }

    private function targetPath(string $configuredPath): string
    {
        if (trim($configuredPath) === '') {
            throw new \RuntimeException('Configure both GeoLite2 database paths before updating.');
        }

        $path = str_starts_with($configuredPath, DIRECTORY_SEPARATOR)
            ? $configuredPath
            : $this->projectDir.'/'.$configuredPath;
        $directory = dirname($path);
        if (!is_dir($directory) && !@mkdir($directory, 0755, true) && !is_dir($directory)) {
            throw new \RuntimeException('Unable to create the GeoLite2 database directory.');
        }

        $resolvedDirectory = realpath($directory);
        if ($resolvedDirectory === false || !is_writable($resolvedDirectory)) {
            throw new \RuntimeException('The GeoLite2 database directory is not writable.');
        }

        return $resolvedDirectory.'/'.basename($path);
    }

    private function temporaryPath(string $directory, string $prefix, string $suffix = ''): string
    {
        $temporaryPath = @tempnam($directory, $prefix);
        if ($temporaryPath === false) {
            throw new \RuntimeException('Unable to create a temporary GeoLite2 file.');
        }

        if ($suffix === '') {
            return $temporaryPath;
        }

        $pathWithSuffix = $temporaryPath.$suffix;
        if (!@rename($temporaryPath, $pathWithSuffix)) {
            @unlink($temporaryPath);

            throw new \RuntimeException('Unable to prepare a temporary GeoLite2 archive.');
        }

        return $pathWithSuffix;
    }
}
