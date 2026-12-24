<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Identity\GeoIpResolver;
use App\Identity\ResolvedIpMetadata;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Yaml\Yaml;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class GeoIpResolverTest extends TestCase
{
    public function testKeepsIpqueryFirstWhenItsPayloadCannotBeUsed(): void
    {
        $requests = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests): MockResponse {
            $requests[] = [$method, $url, $options];

            return new MockResponse(json_encode(['location' => 'not-an-object'], JSON_THROW_ON_ERROR));
        });
        $resolver = new GeoIpResolver($client, 'test-token', '', '');

        self::assertNull($resolver->resolve('8.8.8.8'));

        self::assertSame([
            'https://api.ipquery.io/8.8.8.8?format=json',
            'https://api.ipinfo.io/lite/8.8.8.8',
        ], array_column($requests, 1));
        self::assertSame('https://api.ipquery.io/8.8.8.8?format=json', $requests[0][1]);
        self::assertStringNotContainsString('test-token', $requests[1][1]);
        self::assertContains('Authorization: Bearer test-token', $requests[1][2]['headers']);
    }

    public function testFallsThroughIpqueryToIpinfoLiteAndMapsLiteFields(): void
    {
        $requests = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests): MockResponse {
            $requests[] = [$method, $url, $options];

            return count($requests) === 1
                ? new MockResponse('', ['http_code' => 503])
                : new MockResponse(json_encode([
                    'country_code' => 'us',
                    'country' => 'United States',
                    'asn' => 'AS15169',
                    'as_name' => 'Google LLC',
                ], JSON_THROW_ON_ERROR));
        });
        $resolver = new GeoIpResolver($client, 'mock-provider-token', '', '');

        self::assertEquals(
            new ResolvedIpMetadata('US', 'United States', 'AS15169 Google LLC'),
            $resolver->resolve('8.8.8.8'),
        );

        self::assertSame([
            'https://api.ipquery.io/8.8.8.8?format=json',
            'https://api.ipinfo.io/lite/8.8.8.8',
        ], array_column($requests, 1));
        self::assertStringNotContainsString('mock-provider-token', $requests[1][1]);
        self::assertSame('GET', $requests[1][0]);
        self::assertContains('Accept: application/json', $requests[1][2]['headers']);
        self::assertContains('Authorization: Bearer mock-provider-token', $requests[1][2]['headers']);
        self::assertSame(1.5, $requests[1][2]['timeout']);
        self::assertSame(1.5, $requests[1][2]['max_duration']);
        self::assertSame(0, $requests[1][2]['max_redirects']);
    }

    public function testGeoIpClientUsesThePlatformFactoryWithoutProfilerTagging(): void
    {
        $config = Yaml::parseFile(dirname(__DIR__, 3).'/config/services.yaml');
        if (!is_array($config)) {
            self::fail('The service configuration must be a YAML mapping.');
        }

        $services = $config['services'] ?? null;
        if (!is_array($services)) {
            self::fail('The service configuration must define services.');
        }

        $client = $services['geoip.http_client'] ?? null;
        if (!is_array($client)) {
            self::fail('The dedicated GeoIP HTTP client must be configured.');
        }

        $resolver = $services[GeoIpResolver::class] ?? null;
        if (!is_array($resolver)) {
            self::fail('The GeoIP resolver must be configured.');
        }

        $arguments = $resolver['arguments'] ?? null;
        if (!is_array($arguments)) {
            self::fail('The GeoIP resolver must receive explicit client configuration.');
        }

        self::assertSame(HttpClientInterface::class, $client['class'] ?? null);
        self::assertSame([HttpClient::class, 'create'], $client['factory'] ?? null);
        self::assertFalse($client['autoconfigure'] ?? true);
        self::assertArrayNotHasKey('tags', $client);
        self::assertSame('@geoip.http_client', $arguments['$httpClient'] ?? null);
    }

    public function testUnavailableProvidersAndNonPublicAddressesFailClosedWithoutNetworkCalls(): void
    {
        $requests = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests): MockResponse {
            $requests[] = [$method, $url, $options];

            return new MockResponse('', ['http_code' => 503]);
        });
        $resolver = new GeoIpResolver($client, '', '/missing/test-country.mmdb', '');

        self::assertNull($resolver->resolve('8.8.8.8'));
        self::assertSame(1, count($requests));

        self::assertNull($resolver->resolve('10.0.0.10'));
        self::assertNull($resolver->resolve('127.0.0.1'));
        self::assertSame(1, count($requests));
    }

    public function testUsesIntlToNormalizeKnownCountryAndResolveItsName(): void
    {
        $client = new MockHttpClient(static fn (): MockResponse => new MockResponse(json_encode([
            'location' => ['country_code' => 'us'],
            'isp' => ['asn' => 'AS15169', 'org' => 'Google LLC'],
        ], JSON_THROW_ON_ERROR)));
        $resolver = new GeoIpResolver($client, '', '', '');

        self::assertEquals(
            new ResolvedIpMetadata('US', 'United States', 'AS15169 Google LLC'),
            $resolver->resolve('8.8.8.8'),
        );
    }

    public function testRejectsUnknownCountryCodes(): void
    {
        $client = new MockHttpClient(static fn (): MockResponse => new MockResponse(json_encode([
            'location' => ['country_code' => 'ZZ', 'country' => 'Unknown'],
        ], JSON_THROW_ON_ERROR)));
        $resolver = new GeoIpResolver($client, '', '', '');

        self::assertNull($resolver->resolve('8.8.8.8'));
    }
}
