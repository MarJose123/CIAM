<?php

declare(strict_types=1);

namespace App\Tests\Integration\Oidc;

use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Symfony\Component\Process\Process;

final class AtomicRedisOAuthEndpointRateLimiterRedisTest extends TestCase
{
    public function testParallelWatchedTransactionsNeverAdmitBeyondTheConfiguredLimit(): void
    {
        $secret = bin2hex(random_bytes(32));
        $limit = 5;
        $attempts = 32;
        $admissions = $this->runConcurrentRequests($secret, $limit, array_fill(0, $attempts, '198.51.100.91'));

        self::assertSame($attempts, count($admissions));
        self::assertSame($limit, count(array_filter($admissions, static fn (string $admitted): bool => $admitted === '1')));
        self::assertSame($attempts - $limit, count(array_filter($admissions, static fn (string $admitted): bool => $admitted !== '1')));
    }

    public function testParallelDistinctSourceIpsNeverAdmitBeyondTheUniqueIpWindowCapacity(): void
    {
        $redis = $this->redisConnection();
        $redis->del([
            'ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips',
            'ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips-window',
            'ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips-capacity-alert',
        ]);

        $secret = bin2hex(random_bytes(32));
        $maxUniqueIpsPerWindow = 4;
        $attempts = 32;
        $sourceIps = array_map(static fn (int $ip): string => '198.51.100.'.$ip, range(1, $attempts));
        $admissions = $this->runConcurrentRequests($secret, $attempts, $sourceIps, $maxUniqueIpsPerWindow);
        $admittedCount = count(array_filter($admissions, static fn (string $admitted): bool => $admitted === '1'));

        self::assertSame($attempts, count($admissions));
        self::assertGreaterThan(0, $admittedCount);
        self::assertLessThanOrEqual($maxUniqueIpsPerWindow, $admittedCount);
    }

    public function testRedisWindowRolloverResetsTheCapacityAlertMarker(): void
    {
        $redis = $this->redisConnection();
        $secret = bin2hex(random_bytes(32));
        $redis->del([
            'ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips',
            'ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips-window',
            'ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips-capacity-alert',
        ]);
        $redis->set('ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips-window', 'stale-window', ['ex' => 30]);
        $redis->sAdd('ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips', hash_hmac('sha256', 'previous-ip', $secret));
        $redis->expire('ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips', 30);
        $redis->set('ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips-capacity-alert', '1', ['ex' => 30]);
        $provider = new class($redis) implements \App\Oidc\OidcRedisConnectionProviderInterface {
            public function __construct(private readonly \Redis $redis)
            {
            }

            public function create(): \Redis
            {
                return $this->redis;
            }
        };
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())
            ->method('warning')
            ->with('oidc.oauth.rate_limit.unique_ip_capacity_reached', ['unique_ip_limit' => 1, 'window_seconds' => 60]);
        $limiter = new \App\Oidc\AtomicRedisOAuthEndpointRateLimiter(
            $provider,
            ['token' => 60, 'revoke' => 60],
            $secret,
            $logger,
            maxUniqueIpsPerWindow: 1,
        );

        self::assertNull($limiter->admit('token', '198.51.100.91'));
        self::assertIsInt($limiter->admit('revoke', '198.51.100.92'));
        self::assertSame('1', $redis->get('ciam:oidc:{oauth-endpoint-rate-limit}:unique-ips-capacity-alert'));
    }

    private function redisConnection(): \Redis
    {
        $host = getenv('OIDC_RATE_LIMIT_TEST_REDIS_HOST');
        if (!is_string($host) || $host === '') {
            self::markTestSkipped('A dedicated Redis test service is not configured.');
        }

        $port = getenv('OIDC_RATE_LIMIT_TEST_REDIS_PORT');
        $redis = new \Redis();
        if (!$redis->connect($host, is_string($port) ? (int) $port : 6379, 2.0) || !$redis->select(15)) {
            self::fail('Dedicated Redis test service is unavailable.');
        }

        return $redis;
    }

    /**
     * @param list<string> $sourceIps
     *
     * @return list<string>
     */
    private function runConcurrentRequests(string $secret, int $limit, array $sourceIps, int $maxUniqueIpsPerWindow = 10000): array
    {
        $host = getenv('OIDC_RATE_LIMIT_TEST_REDIS_HOST');
        if (!is_string($host) || $host === '') {
            self::markTestSkipped('A dedicated Redis test service is not configured.');
        }

        $root = dirname(__DIR__, 3);
        $redis = $this->redisConnection();
        $barrier = bin2hex(random_bytes(12));
        $readyKey = 'test:oauth-rate-limit:'.$barrier.':ready';
        $releaseKey = 'test:oauth-rate-limit:'.$barrier.':release';
        $redis->set($readyKey, '0', ['ex' => 30]);
        $workerScript = <<<'PHP'
require getenv('CIAM_TEST_PROJECT_ROOT').'/vendor/autoload.php';
$redis = new \Redis();
if (!$redis->connect(getenv('CIAM_TEST_REDIS_HOST'), (int) getenv('CIAM_TEST_REDIS_PORT'), 2.0) || !$redis->select(15)) {
    fwrite(STDERR, 'Dedicated Redis test service is unavailable.');
    exit(2);
}
$readyKey = getenv('CIAM_TEST_RATE_LIMIT_READY_KEY');
$releaseKey = getenv('CIAM_TEST_RATE_LIMIT_RELEASE_KEY');
$redis->incr($readyKey);
$deadline = microtime(true) + 15;
while (false === $redis->get($releaseKey) && microtime(true) < $deadline) {
    usleep(1000);
}
if (false === $redis->get($releaseKey)) {
    exit(3);
}
$provider = new class($redis) implements \App\Oidc\OidcRedisConnectionProviderInterface {
    public function __construct(private readonly \Redis $redis) {}
    public function create(): \Redis { return $this->redis; }
};
$limit = (int) getenv('CIAM_TEST_RATE_LIMIT');
$limiter = new \App\Oidc\AtomicRedisOAuthEndpointRateLimiter(
    $provider,
    ['token' => $limit, 'revoke' => $limit],
    getenv('CIAM_TEST_RATE_LIMIT_SECRET'),
    new \Psr\Log\NullLogger(),
    maxUniqueIpsPerWindow: (int) getenv('CIAM_TEST_RATE_LIMIT_MAX_UNIQUE_IPS'),
);
try {
    echo $limiter->admit('token', getenv('CIAM_TEST_RATE_LIMIT_IP')) === null ? '1' : '0';
} catch (\RedisException) {
    echo 'E';
}
PHP;
        $workers = [];

        foreach ($sourceIps as $sourceIp) {
            $worker = new Process(
                [PHP_BINARY, '-r', $workerScript],
                $root,
                [
                    'CIAM_TEST_PROJECT_ROOT' => $root,
                    'CIAM_TEST_REDIS_HOST' => $host,
                    'CIAM_TEST_REDIS_PORT' => getenv('OIDC_RATE_LIMIT_TEST_REDIS_PORT') ?: '6379',
                    'CIAM_TEST_RATE_LIMIT_SECRET' => $secret,
                    'CIAM_TEST_RATE_LIMIT_IP' => $sourceIp,
                    'CIAM_TEST_RATE_LIMIT' => (string) $limit,
                    'CIAM_TEST_RATE_LIMIT_MAX_UNIQUE_IPS' => (string) $maxUniqueIpsPerWindow,
                    'CIAM_TEST_RATE_LIMIT_READY_KEY' => $readyKey,
                    'CIAM_TEST_RATE_LIMIT_RELEASE_KEY' => $releaseKey,
                ],
            );
            $worker->setTimeout(20);
            $worker->start();
            $workers[] = $worker;
        }

        $allWorkersReady = false;
        $deadline = microtime(true) + 10;
        try {
            do {
                $readyCount = $redis->get($readyKey);
                $allWorkersReady = is_string($readyCount) && (int) $readyCount === count($sourceIps);
                if (!$allWorkersReady) {
                    usleep(10_000);
                }
            } while (!$allWorkersReady && microtime(true) < $deadline);
        } finally {
            $redis->set($releaseKey, '1', ['ex' => 30]);
        }

        $admissions = [];
        foreach ($workers as $worker) {
            $worker->wait();
            self::assertTrue($worker->isSuccessful(), $worker->getErrorOutput());
            $admissions[] = trim($worker->getOutput());
        }

        self::assertTrue($allWorkersReady, 'Every worker must reach the Redis start barrier before admission begins.');

        return $admissions;
    }
}
