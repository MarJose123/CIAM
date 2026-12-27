<?php

declare(strict_types=1);

namespace App\Tests\Functional\Oidc;

use App\Oidc\AtomicRedisOAuthEndpointRateLimiter;
use App\Tests\Support\OidcOAuthEndpointRateLimiterRedis;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

final class OidcOAuthEndpointRateLimitTest extends WebTestCase
{
    private const CLIENT_ID = 'oauth-endpoint-rate-limit-client';
    private const INVALID_CLIENT_SECRET = 'invalid-test-client-secret';

    private KernelBrowser $client;
    private OidcOAuthEndpointRateLimiterRedis $redis;
    private AtomicRedisOAuthEndpointRateLimiter $limiter;

    protected function setUp(): void
    {
        parent::setUp();
        $this->client = static::createClient();
        $this->client->disableReboot();
        $this->client->setServerParameter('REMOTE_ADDR', '198.51.100.220');
        $this->redis = new OidcOAuthEndpointRateLimiterRedis();
        $this->limiter = new AtomicRedisOAuthEndpointRateLimiter(
            $this->redis,
            ['token' => 1, 'revoke' => 1],
            'test-only-oauth-rate-limit-key',
            new NullLogger(),
        );
        static::getContainer()->set('app.oidc.introspection_redis', $this->redis);
        static::getContainer()->set(AtomicRedisOAuthEndpointRateLimiter::class, $this->limiter);
    }

    public function testTokenEndpointRateLimitRunsBeforeClientSecretVerification(): void
    {
        $this->exhaustLimiter('token');
        $this->expectClientSecretVerificationNotCalled();
        $this->requestToken();
        $this->assertRateLimitedResponse();

        $this->client->request('GET', '/token');
        self::assertSame(405, $this->client->getResponse()->getStatusCode());
        $this->client->request('POST', '/token/extra');
        self::assertSame(404, $this->client->getResponse()->getStatusCode());
    }

    public function testRevocationEndpointRateLimitRunsBeforeClientSecretVerification(): void
    {
        $this->exhaustLimiter('revoke');
        $this->expectClientSecretVerificationNotCalled();
        $this->requestRevocation();
        $this->assertRateLimitedResponse();

        $this->client->request('GET', '/revoke');
        self::assertSame(405, $this->client->getResponse()->getStatusCode());
        $this->client->request('POST', '/revoke/extra');
        self::assertSame(404, $this->client->getResponse()->getStatusCode());
    }

    public function testTokenEndpointReturns503WhenLimiterRedisWriteFails(): void
    {
        $this->redis->failWrites();
        $this->expectClientSecretVerificationNotCalled();

        $this->requestToken();

        $this->assertStorageUnavailableResponse();
    }

    public function testRevocationEndpointReturns503WhenLimiterRedisReadFails(): void
    {
        $this->redis->failReads();
        $this->expectClientSecretVerificationNotCalled();

        $this->requestRevocation();

        $this->assertStorageUnavailableResponse();
    }

    public function testTokenEndpointReturns503WhenLimiterTransactionFails(): void
    {
        $this->redis->failTransactions();
        $this->expectClientSecretVerificationNotCalled();

        $this->requestToken();

        $this->assertStorageUnavailableResponse();
    }

    private function requestToken(): void
    {
        $this->client->request('POST', '/token', ['grant_type' => 'client_credentials'], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode(self::CLIENT_ID.':'.self::INVALID_CLIENT_SECRET),
        ]);
        $this->assertCurrentRequest('oauth2_token', '/token');
    }

    private function requestRevocation(): void
    {
        $this->client->request('POST', '/revoke', ['token' => 'unknown-token'], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode(self::CLIENT_ID.':'.self::INVALID_CLIENT_SECRET),
        ]);
        $this->assertCurrentRequest('oidc_revoke', '/revoke');
    }

    private function assertCurrentRequest(string $route, string $path): void
    {
        $request = $this->client->getRequest();
        self::assertSame($route, $request->attributes->get('_route'));
        self::assertSame($path, $request->getPathInfo());
        self::assertSame('198.51.100.220', $request->getClientIp());
    }

    private function expectClientSecretVerificationNotCalled(): void
    {
        $passwordHasher = $this->createMock(PasswordHasherInterface::class);
        $passwordHasher->expects(self::never())->method('verify');

        static::getContainer()->set('league.oauth2_server.password_hasher', $passwordHasher);
    }

    private function assertRateLimitedResponse(): void
    {
        $response = $this->client->getResponse();
        self::assertSame(429, $response->getStatusCode());
        self::assertSame(['error' => 'rate_limited'], json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR));
        $retryAfter = $response->headers->get('Retry-After');
        self::assertIsString($retryAfter);
        self::assertMatchesRegularExpression('/\A[1-9][0-9]*\z/D', $retryAfter);
        self::assertLessThanOrEqual(61, (int) $retryAfter);
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
    }

    private function assertStorageUnavailableResponse(): void
    {
        $response = $this->client->getResponse();
        self::assertSame(503, $response->getStatusCode());
        self::assertSame(['error' => 'temporarily_unavailable'], json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR));
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
    }

    private function exhaustLimiter(string $endpoint): void
    {
        self::assertNull($this->limiter->admit($endpoint, '198.51.100.220'));
    }
}
