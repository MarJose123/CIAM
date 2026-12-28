<?php

declare(strict_types=1);

namespace App\Tests\Unit\Oidc;

use App\Oidc\OAuthClientFailureLimiter;
use PHPUnit\Framework\TestCase;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

final class OAuthClientFailureLimiterTest extends TestCase
{
    public function testClientIsBlockedAfterConfiguredFailuresAndOthersAreUnaffected(): void
    {
        $limiter = new OAuthClientFailureLimiter(new RateLimiterFactory(
            ['id' => 'test', 'policy' => 'fixed_window', 'limit' => 3, 'interval' => '15 minutes'],
            new InMemoryStorage(),
        ));

        for ($i = 0; $i < 3; ++$i) {
            self::assertNull($limiter->blockedRetryAfter('client-a', '198.51.100.1', 'token'));
            $limiter->recordFailure('client-a', '198.51.100.1', 'token');
        }

        $retryAfter = $limiter->blockedRetryAfter('client-a', '198.51.100.1', 'token');
        self::assertIsInt($retryAfter);
        self::assertGreaterThanOrEqual(1, $retryAfter);
        self::assertLessThanOrEqual(901, $retryAfter);
        self::assertNull($limiter->blockedRetryAfter('client-b', '198.51.100.1', 'token'));
    }

    public function testFailuresAreScopedToTheClientSourceAndEndpoint(): void
    {
        $limiter = new OAuthClientFailureLimiter(new RateLimiterFactory(
            ['id' => 'test', 'policy' => 'fixed_window', 'limit' => 1, 'interval' => '15 minutes'],
            new InMemoryStorage(),
        ));

        $limiter->recordFailure('client-a', '198.51.100.1', 'token');

        self::assertNotNull($limiter->blockedRetryAfter('client-a', '198.51.100.1', 'token'));
        self::assertNull($limiter->blockedRetryAfter('client-a', '198.51.100.2', 'token'));
        self::assertNull($limiter->blockedRetryAfter('client-a', '198.51.100.1', 'revoke'));
    }
}
