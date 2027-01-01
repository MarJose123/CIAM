<?php

declare(strict_types=1);

namespace App\Tests\Unit\Oidc;

use App\EventSubscriber\OidcOAuthEndpointRateLimitSubscriber;
use App\Oidc\AtomicRedisOAuthEndpointRateLimiter;
use App\Oidc\OidcRedisConnectionProviderInterface;
use App\Tests\Support\OidcOAuthEndpointRateLimiterRedis;
use App\Tests\Support\PhpErrorLogCapture;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

final class OidcOAuthEndpointRateLimitSubscriberTest extends TestCase
{
    private const KEY_SECRET = 'test-only-oauth-rate-limit-key';

    public function testTokenEndpointReturnsNoStore429WithRetryAfterWhenLimited(): void
    {
        $redis = new OidcOAuthEndpointRateLimiterRedis();
        $limiter = $this->rateLimiter($redis, tokenLimit: 1);
        self::assertNull($limiter->admit('token', '198.51.100.25'));
        $event = $this->event('/token', Request::METHOD_POST, 'oauth2_token');

        (new OidcOAuthEndpointRateLimitSubscriber($limiter))->limitOAuthEndpoint($event);

        $response = $event->getResponse();
        self::assertInstanceOf(Response::class, $response);
        self::assertSame(Response::HTTP_TOO_MANY_REQUESTS, $response->getStatusCode());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
        self::assertGreaterThanOrEqual(1, (int) $response->headers->get('Retry-After'));
        self::assertLessThanOrEqual(60, (int) $response->headers->get('Retry-After'));
        self::assertSame(['error' => 'rate_limited'], json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR));
    }

    public function testRevocationEndpointUsesItsOwnIpLimiter(): void
    {
        $limiter = $this->rateLimiter(new OidcOAuthEndpointRateLimiterRedis(), revokeLimit: 1);
        self::assertNull($limiter->admit('revoke', '198.51.100.25'));
        $event = $this->event('/revoke', Request::METHOD_POST, 'oidc_revoke');

        (new OidcOAuthEndpointRateLimitSubscriber($limiter))->limitOAuthEndpoint($event);

        $response = $event->getResponse();
        self::assertInstanceOf(Response::class, $response);
        self::assertSame(Response::HTTP_TOO_MANY_REQUESTS, $response->getStatusCode());
    }

    public function testAcceptedTokenRequestIsNotInterrupted(): void
    {
        $event = $this->event('/token', Request::METHOD_POST, 'oauth2_token');

        (new OidcOAuthEndpointRateLimitSubscriber($this->rateLimiter(new OidcOAuthEndpointRateLimiterRedis())))->limitOAuthEndpoint($event);

        self::assertNull($event->getResponse());
    }

    public function testFailedRedisWriteReturnsFailClosed503(): void
    {
        $redis = new OidcOAuthEndpointRateLimiterRedis();
        $redis->failWrites();
        $event = $this->event('/token', Request::METHOD_POST, 'oauth2_token');

        (new OidcOAuthEndpointRateLimitSubscriber($this->rateLimiter($redis)))->limitOAuthEndpoint($event);

        $this->assertUnavailableResponse($event);
    }

    public function testFailedRedisReadReturnsFailClosed503(): void
    {
        $redis = new OidcOAuthEndpointRateLimiterRedis();
        $redis->failReads();
        $event = $this->event('/revoke', Request::METHOD_POST, 'oidc_revoke');

        (new OidcOAuthEndpointRateLimitSubscriber($this->rateLimiter($redis)))->limitOAuthEndpoint($event);

        $this->assertUnavailableResponse($event);
    }

    public function testRedisTransactionFailureReturnsFailClosed503(): void
    {
        $redis = new OidcOAuthEndpointRateLimiterRedis();
        $redis->failTransactions();
        $event = $this->event('/token', Request::METHOD_POST, 'oauth2_token');

        (new OidcOAuthEndpointRateLimitSubscriber($this->rateLimiter($redis)))->limitOAuthEndpoint($event);

        $this->assertUnavailableResponse($event);
    }

    public function testRedisConnectionFailureReturnsFailClosed503(): void
    {
        $provider = $this->createMock(OidcRedisConnectionProviderInterface::class);
        $provider->expects(self::once())
            ->method('create')
            ->willThrowException(new \RedisException('Redis connection failed.'));
        $limiter = new AtomicRedisOAuthEndpointRateLimiter(
            $provider,
            ['token' => 60, 'revoke' => 60],
            self::KEY_SECRET,
            new NullLogger(),
        );
        $event = $this->event('/token', Request::METHOD_POST, 'oauth2_token');

        (new OidcOAuthEndpointRateLimitSubscriber($limiter))->limitOAuthEndpoint($event);

        $this->assertUnavailableResponse($event);
    }

    public function testWatchedTransactionConflictRetriesBeforeAdmission(): void
    {
        $redis = new OidcOAuthEndpointRateLimiterRedis();
        $redis->forceTransactionConflicts(1);
        $limiter = $this->rateLimiter($redis, tokenLimit: 1);

        self::assertNull($limiter->admit('token', '198.51.100.25'));
        self::assertCount(8, $redis->recordedKeys());
        $fingerprint = hash_hmac('sha256', '198.51.100.25', self::KEY_SECRET);
        self::assertTrue(array_any($redis->recordedKeys(), static fn (string $key): bool => str_contains($key, $fingerprint)));
        foreach ($redis->recordedKeys() as $key) {
            self::assertStringNotContainsString('198.51.100.25', $key);
        }
    }

    public function testRepeatedWatchConflictsFailClosed503(): void
    {
        $redis = new OidcOAuthEndpointRateLimiterRedis();
        $redis->forceTransactionConflicts(5);
        $event = $this->event('/token', Request::METHOD_POST, 'oauth2_token');

        (new OidcOAuthEndpointRateLimitSubscriber($this->rateLimiter($redis)))->limitOAuthEndpoint($event);

        $this->assertUnavailableResponse($event);
    }

    public function testUniqueSourceIpAdmissionIsCappedAndResetsAtTheNextWindow(): void
    {
        $redis = new OidcOAuthEndpointRateLimiterRedis();
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())
            ->method('warning')
            ->with('oidc.oauth.rate_limit.unique_ip_capacity_reached', ['unique_ip_limit' => 1, 'window_seconds' => 60]);
        $limiter = $this->rateLimiter($redis, maxUniqueIps: 1, logger: $logger);

        self::assertNull($limiter->admit('token', '198.51.100.25'));
        self::assertIsInt($limiter->admit('revoke', '198.51.100.26'));
        self::assertIsInt($limiter->admit('token', '198.51.100.27'));
        self::assertNull($limiter->admit('revoke', '198.51.100.25'));

        $redis->advanceWindow();

        self::assertNull($limiter->admit('token', '198.51.100.26'));
    }

    public function testUniqueIpCapacityLoggerErrorDoesNotChangeTheRateLimitDecision(): void
    {
        $logger = $this->createStub(LoggerInterface::class);
        $logger->method('warning')->willThrowException(new \Error('Logger unavailable.'));
        $limiter = $this->rateLimiter(new OidcOAuthEndpointRateLimiterRedis(), maxUniqueIps: 1, logger: $logger);

        $captured = PhpErrorLogCapture::capture(static fn (): array => [
            $limiter->admit('token', '198.51.100.25'),
            $limiter->admit('token', '198.51.100.26'),
        ]);

        self::assertNull($captured['result'][0]);
        self::assertIsInt($captured['result'][1]);
        self::assertStringContainsString('unique source-IP rate-limit capacity warning could not reach the configured logger', $captured['errorLog']);
    }

    public function testUniqueIpLimitRejectsValuesAboveTheHardMaximum(): void
    {
        $provider = new class implements OidcRedisConnectionProviderInterface {
            public function create(): \Redis
            {
                throw new \LogicException('The validation test must not connect to Redis.');
            }
        };

        new AtomicRedisOAuthEndpointRateLimiter(
            $provider,
            ['token' => 60, 'revoke' => 60],
            self::KEY_SECRET,
            new NullLogger(),
            maxUniqueIpsPerWindow: 50000,
        );

        $this->expectException(\InvalidArgumentException::class);
        new AtomicRedisOAuthEndpointRateLimiter(
            $provider,
            ['token' => 60, 'revoke' => 60],
            self::KEY_SECRET,
            new NullLogger(),
            maxUniqueIpsPerWindow: 50001,
        );
    }

    public function testOtherRoutesAndMethodsAreNotLimited(): void
    {
        $provider = $this->createMock(OidcRedisConnectionProviderInterface::class);
        $provider->expects(self::never())->method('create');
        $limiter = new AtomicRedisOAuthEndpointRateLimiter(
            $provider,
            ['token' => 60, 'revoke' => 60],
            self::KEY_SECRET,
            new NullLogger(),
        );
        $subscriber = new OidcOAuthEndpointRateLimitSubscriber($limiter);
        $getTokenEvent = $this->event('/token', Request::METHOD_GET, 'oauth2_token');
        $otherRouteEvent = $this->event('/not-token', Request::METHOD_POST, 'another_route');

        $subscriber->limitOAuthEndpoint($getTokenEvent);
        $subscriber->limitOAuthEndpoint($otherRouteEvent);

        self::assertNull($getTokenEvent->getResponse());
        self::assertNull($otherRouteEvent->getResponse());
    }

    private function rateLimiter(
        OidcOAuthEndpointRateLimiterRedis $redis,
        int $tokenLimit = 60,
        int $revokeLimit = 60,
        int $maxUniqueIps = 10000,
        ?LoggerInterface $logger = null,
    ): AtomicRedisOAuthEndpointRateLimiter {
        return new AtomicRedisOAuthEndpointRateLimiter(
            $redis,
            ['token' => $tokenLimit, 'revoke' => $revokeLimit],
            self::KEY_SECRET,
            $logger ?? new NullLogger(),
            maxUniqueIpsPerWindow: $maxUniqueIps,
        );
    }

    private function assertUnavailableResponse(RequestEvent $event): void
    {
        $response = $event->getResponse();
        self::assertInstanceOf(Response::class, $response);
        self::assertSame(Response::HTTP_SERVICE_UNAVAILABLE, $response->getStatusCode());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        self::assertSame('no-cache', $response->headers->get('Pragma'));
        self::assertSame(['error' => 'temporarily_unavailable'], json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR));
    }

    private function event(string $path, string $method, string $route): RequestEvent
    {
        $request = Request::create('https://identity.example.test'.$path, $method, server: ['REMOTE_ADDR' => '198.51.100.25']);
        $request->attributes->set('_route', $route);

        return new RequestEvent(
            $this->createStub(HttpKernelInterface::class),
            $request,
            HttpKernelInterface::MAIN_REQUEST,
        );
    }
}
