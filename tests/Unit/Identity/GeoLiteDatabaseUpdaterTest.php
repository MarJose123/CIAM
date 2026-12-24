<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Identity\GeoLiteDatabaseUpdater;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

final class GeoLiteDatabaseUpdaterTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir().'/geolite-updater-'.bin2hex(random_bytes(8));
        mkdir($this->directory, 0700);
    }

    protected function tearDown(): void
    {
        foreach (new \DirectoryIterator($this->directory) as $file) {
            if ($file->isDot()) {
                continue;
            }

            if ($file->isFile() || $file->isLink()) {
                unlink($file->getPathname());
            }
        }

        rmdir($this->directory);
    }

    public function testMissingCredentialsDoNotMakeRequests(): void
    {
        $requests = 0;
        $client = new MockHttpClient(static function () use (&$requests): MockResponse {
            ++$requests;

            return new MockResponse('');
        });
        $updater = $this->updater($client, '', '');

        try {
            $updater->update();
            self::fail('An update without credentials must fail.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('MAXMIND_ACCOUNT_ID', $exception->getMessage());
        }

        self::assertSame(0, $requests);
    }

    public function testRejectsUntrustedRedirectWithoutChangingExistingDatabases(): void
    {
        $this->writeExistingDatabases();
        $requests = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests): MockResponse {
            $requests[] = [$url, $options];

            return new MockResponse('', [
                'http_code' => 302,
                'response_headers' => ['location' => 'http://127.0.0.1/private'],
            ]);
        });
        $updater = $this->updater($client);

        try {
            $updater->update();
            self::fail('An untrusted download redirect must fail.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('MaxMind', $exception->getMessage());
        }

        self::assertCount(1, $requests);
        self::assertSame(
            'https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz',
            $requests[0][0],
        );
        self::assertContains(
            'Authorization: Basic '.base64_encode('test-account:test-license'),
            $requests[0][1]['headers'],
        );
        self::assertSame('old-country', file_get_contents($this->countryPath()));
        self::assertSame('old-asn', file_get_contents($this->asnPath()));
    }

    public function testValidatesArchiveAndDatabaseTypeBeforeReplacingExistingFiles(): void
    {
        $this->writeExistingDatabases();
        $archive = $this->archiveWithDatabase('not an MMDB');
        $requests = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, $archive): MockResponse {
            $requests[] = [$url, $options];

            if (count($requests) === 1) {
                return new MockResponse('', [
                    'http_code' => 302,
                    'response_headers' => ['location' => 'https://mm-prod-geoip-databases.a2649acb697e2c09b632799562c076f2.r2.cloudflarestorage.com/download?sig=test'],
                ]);
            }

            return new MockResponse($archive);
        });
        $updater = $this->updater($client);

        try {
            $updater->update();
            self::fail('An invalid MMDB must not replace the current databases.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('MMDB', $exception->getMessage());
        }

        self::assertCount(2, $requests);
        self::assertContains(
            'Authorization: Basic '.base64_encode('test-account:test-license'),
            $requests[0][1]['headers'],
        );
        self::assertSame([], array_filter(
            $requests[1][1]['headers'] ?? [],
            static fn (string $header): bool => str_starts_with(strtolower($header), 'authorization:'),
        ));
        self::assertSame('old-country', file_get_contents($this->countryPath()));
        self::assertSame('old-asn', file_get_contents($this->asnPath()));
    }

    public function testRejectsArchivesWithTooManyMembersWithoutReplacingExistingFiles(): void
    {
        $this->writeExistingDatabases();
        $archive = $this->archiveWithTooManyMembers();
        $client = new MockHttpClient(static fn (): MockResponse => new MockResponse($archive));
        $updater = $this->updater($client);

        try {
            $updater->update();
            self::fail('An archive with too many members must fail.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('GeoLite2', $exception->getMessage());
        }

        self::assertSame('old-country', file_get_contents($this->countryPath()));
        self::assertSame('old-asn', file_get_contents($this->asnPath()));
    }

    private function updater(MockHttpClient $client, string $accountId = 'test-account', string $licenseKey = 'test-license'): GeoLiteDatabaseUpdater
    {
        return new GeoLiteDatabaseUpdater(
            $client,
            $accountId,
            $licenseKey,
            $this->countryPath(),
            $this->asnPath(),
            $this->directory,
        );
    }

    private function writeExistingDatabases(): void
    {
        file_put_contents($this->countryPath(), 'old-country');
        file_put_contents($this->asnPath(), 'old-asn');
    }

    private function countryPath(): string
    {
        return $this->directory.'/GeoLite2-Country.mmdb';
    }

    private function asnPath(): string
    {
        return $this->directory.'/GeoLite2-ASN.mmdb';
    }

    private function archiveWithDatabase(string $database): string
    {
        $tarPath = $this->directory.'/maxmind-fixture.tar';
        $archivePath = $tarPath.'.gz';
        $tar = new \PharData($tarPath);
        $tar->addFromString('GeoLite2-Country_20261223/GeoLite2-Country.mmdb', $database);
        $tar->compress(\Phar::GZ);
        unset($tar);

        $contents = file_get_contents($archivePath);
        if (!is_string($contents)) {
            throw new \RuntimeException('Unable to build the GeoLite2 test archive.');
        }

        unlink($archivePath);
        unlink($tarPath);

        return $contents;
    }

    private function archiveWithTooManyMembers(): string
    {
        $tarPath = $this->directory.'/maxmind-many-members.tar';
        $archivePath = $tarPath.'.gz';
        $tar = new \PharData($tarPath);
        for ($index = 0; $index < 40; ++$index) {
            $tar->addFromString(sprintf('GeoLite2-Country_20261223/member-%d.txt', $index), 'x');
        }
        $tar->compress(\Phar::GZ);
        unset($tar);

        $contents = file_get_contents($archivePath);
        if (!is_string($contents)) {
            throw new \RuntimeException('Unable to build the GeoLite2 test archive.');
        }

        unlink($archivePath);
        unlink($tarPath);

        return $contents;
    }
}
