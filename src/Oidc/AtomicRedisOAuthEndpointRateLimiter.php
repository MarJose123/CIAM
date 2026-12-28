<?php

declare(strict_types=1);

namespace App\Oidc;

use Psr\Log\LoggerInterface;

final class AtomicRedisOAuthEndpointRateLimiter
{
    private const MAX_UNIQUE_IPS_PER_WINDOW = 50000;

    private const MAX_TRANSACTION_ATTEMPTS = 5;

    private const KEY_PREFIX = 'ciam:oidc:{oauth-endpoint-rate-limit}:';

    /**
     * @param array{token: int, revoke: int} $limits
     */
    public function __construct(
        private readonly OidcRedisConnectionProviderInterface $redisConnectionProvider,
        private readonly array $limits,
        private readonly string $keySecret,
        private readonly LoggerInterface $logger,
        private readonly int $windowSeconds = 60,
        private readonly int $maxUniqueIpsPerWindow = 10000,
    ) {
        if (
            $windowSeconds < 1
            || $maxUniqueIpsPerWindow < 1
            || $maxUniqueIpsPerWindow > self::MAX_UNIQUE_IPS_PER_WINDOW
            || $keySecret === ''
        ) {
            throw new \InvalidArgumentException('OAuth endpoint rate-limit settings must be valid.');
        }
    }

    public function admit(string $endpoint, string $ip): ?int
    {
        $limit = $this->limits[$endpoint] ?? null;
        if (!is_int($limit) || $limit < 1) {
            throw new \RedisException('OAuth endpoint rate limiting is not configured.');
        }

        try {
            $redis = $this->redis ??= $this->redisConnectionProvider->create();
            $ipFingerprint = hash_hmac('sha256', $ip, $this->keySecret);
            $counterKey = self::KEY_PREFIX.$endpoint.':'.$ipFingerprint;
            $uniqueIpsKey = self::KEY_PREFIX.'unique-ips';
            $windowKey = self::KEY_PREFIX.'unique-ips-window';
            $capacityAlertKey = self::KEY_PREFIX.'unique-ips-capacity-alert';
            $watchedKeys = [$counterKey, $uniqueIpsKey, $windowKey, $capacityAlertKey];

            for ($attempt = 0; $attempt < self::MAX_TRANSACTION_ATTEMPTS; ++$attempt) {
                $watchActive = false;
                $transactionActive = false;

                try {
                    if (!$redis->clearLastError() || false === $redis->watch($watchedKeys)) {
                        throw new \RedisException('OAuth endpoint rate limiting is unavailable.');
                    }
                    $watchActive = true;
                    $this->assertNoRedisError($redis);

                    $state = $this->readState($redis, $counterKey, $uniqueIpsKey, $windowKey, $capacityAlertKey, $ipFingerprint, $limit);
                    $commands = $this->stateUpdateCommands($state, $uniqueIpsKey, $windowKey, $capacityAlertKey, $counterKey, $ipFingerprint);

                    if ($commands === []) {
                        $this->unwatch($redis);
                        $watchActive = false;

                        return $state['admitted'] ? null : $state['retry_after'];
                    }

                    $committed = $this->executeTransaction($redis, $commands, $transactionActive);
                    $watchActive = false;
                    if (!$committed) {
                        continue;
                    }

                    if ($state['log_capacity_warning']) {
                        $this->logCapacityWarning();
                    }

                    return $state['admitted'] ? null : $state['retry_after'];
                } catch (\RedisException $exception) {
                    $this->clearTransactionState($redis, $watchActive, $transactionActive);

                    throw $exception;
                }
            }

            throw new \RedisException('OAuth endpoint rate-limit transaction contention exceeded its retry limit.');
        } catch (\RedisException $exception) {
            $this->redis = null;

            throw $exception;
        }
    }

    /**
     * @return array{admitted: bool, log_capacity_warning: bool, retry_after: int, window: int, window_changed: bool, add_ip: bool, unique_ip_count: int, count: int}
     */
    private function readState(\Redis $redis, string $counterKey, string $uniqueIpsKey, string $windowKey, string $capacityAlertKey, string $ipFingerprint, int $limit): array
    {
        $serverTime = $redis->time();
        $windowValue = $redis->get($windowKey);
        $counterValue = $redis->get($counterKey);
        $isMember = $redis->sIsMember($uniqueIpsKey, $ipFingerprint);
        $uniqueIpCount = $redis->sCard($uniqueIpsKey);
        $alertValue = $redis->get($capacityAlertKey);
        $this->assertNoRedisError($redis);

        if (
            !is_array($serverTime)
            || !is_string($windowValue) && $windowValue !== false
            || !is_string($counterValue) && $counterValue !== false
            || !is_bool($isMember)
            || !is_int($uniqueIpCount)
            || !is_string($alertValue) && $alertValue !== false
        ) {
            throw new \RedisException('OAuth endpoint rate limiting returned invalid Redis state.');
        }

        $timestamp = filter_var((string) $serverTime[0], FILTER_VALIDATE_INT);
        if (!is_int($timestamp) || $timestamp < 1) {
            throw new \RedisException('OAuth endpoint rate limiting returned invalid Redis time.');
        }

        $window = intdiv($timestamp, $this->windowSeconds);
        $retryAfter = (($window + 1) * $this->windowSeconds) - $timestamp;
        $windowChanged = $windowValue !== (string) $window;
        $count = $windowChanged ? 0 : $this->readCounter($counterValue, $window);
        $uniqueIpCount = $windowChanged ? 0 : $uniqueIpCount;
        $isMember = !$windowChanged && $isMember === true;
        $addIp = !$isMember;
        $capacityReached = $addIp && $uniqueIpCount >= $this->maxUniqueIpsPerWindow;
        $limited = $capacityReached || $count >= $limit;
        $alertMissing = $alertValue === false || $windowChanged;

        return [
            'admitted' => !$limited,
            'log_capacity_warning' => $capacityReached && $alertMissing,
            'retry_after' => $retryAfter,
            'window' => $window,
            'window_changed' => $windowChanged,
            'add_ip' => !$capacityReached && $addIp,
            'unique_ip_count' => $uniqueIpCount,
            'count' => $count,
        ];
    }

    private function readCounter(string|false $value, int $currentWindow): int
    {
        if ($value === false) {
            return 0;
        }

        if (preg_match('/\A([0-9]+):([0-9]+)\z/D', $value, $matches) !== 1) {
            throw new \RedisException('OAuth endpoint rate-limit counter is invalid.');
        }

        $storedWindow = filter_var($matches[1], FILTER_VALIDATE_INT);
        $count = filter_var($matches[2], FILTER_VALIDATE_INT);
        if (!is_int($storedWindow) || !is_int($count) || $count < 0) {
            throw new \RedisException('OAuth endpoint rate-limit counter is invalid.');
        }

        return $storedWindow === $currentWindow ? $count : 0;
    }

    /**
     * @param array{admitted: bool, log_capacity_warning: bool, retry_after: int, window: int, window_changed: bool, add_ip: bool, unique_ip_count: int, count: int} $state
     *
     * @return list<array{0: 'del', 1: string}|array{0: 'set', 1: string, 2: string, 3: int}|array{0: 'sAdd', 1: string, 2: string}|array{0: 'expire', 1: string, 2: int}>
     */
    private function stateUpdateCommands(array $state, string $uniqueIpsKey, string $windowKey, string $capacityAlertKey, string $counterKey, string $ipFingerprint): array
    {
        $commands = [];
        if ($state['window_changed']) {
            $commands[] = ['del', $uniqueIpsKey];
            $commands[] = ['del', $capacityAlertKey];
            $commands[] = ['set', $windowKey, (string) $state['window'], $state['retry_after']];
        }

        if ($state['log_capacity_warning']) {
            $commands[] = ['set', $capacityAlertKey, '1', min($state['retry_after'], 30)];
        }

        if ($state['add_ip']) {
            $commands[] = ['sAdd', $uniqueIpsKey, $ipFingerprint];
            if ($state['unique_ip_count'] === 0 || $state['window_changed']) {
                $commands[] = ['expire', $uniqueIpsKey, $state['retry_after']];
            }
        }

        if ($state['admitted']) {
            $commands[] = ['set', $counterKey, $state['window'].':'.($state['count'] + 1), $state['retry_after']];
        }

        return $commands;
    }

    /**
     * @param list<array{0: 'del', 1: string}|array{0: 'set', 1: string, 2: string, 3: int}|array{0: 'sAdd', 1: string, 2: string}|array{0: 'expire', 1: string, 2: int}> $commands
     */
    private function executeTransaction(\Redis $redis, array $commands, bool &$transactionActive): bool
    {
        if (false === $redis->multi(\Redis::MULTI)) {
            throw new \RedisException('OAuth endpoint rate-limit transaction could not start.');
        }
        $transactionActive = true;

        foreach ($commands as $command) {
            $queued = match ($command[0]) {
                'del' => $redis->del($command[1]),
                'set' => $redis->set($command[1], $command[2], ['EX' => $command[3]]),
                'sAdd' => $redis->sAdd($command[1], $command[2]),
                'expire' => $redis->expire($command[1], $command[2]),
            };
            if ($queued === false || $queued !== $redis) {
                throw new \RedisException('OAuth endpoint rate-limit transaction could not queue a command.');
            }
        }

        $results = $redis->exec();
        $transactionActive = false;
        $this->assertNoRedisError($redis);

        if ($results === false || $results === []) {
            return false;
        }
        if (!is_array($results) || count($results) !== count($commands)) {
            throw new \RedisException('OAuth endpoint rate-limit transaction returned invalid results.');
        }
        foreach ($results as $result) {
            if ($result === false || $result instanceof \RedisException) {
                throw new \RedisException('OAuth endpoint rate-limit transaction did not apply every command.');
            }
        }

        return true;
    }

    private function unwatch(\Redis $redis): void
    {
        if (false === $redis->unwatch()) {
            throw new \RedisException('OAuth endpoint rate-limit watch could not be cleared.');
        }
        $this->assertNoRedisError($redis);
    }

    private function assertNoRedisError(\Redis $redis): void
    {
        $error = $redis->getLastError();
        if ($error !== null && $error !== '') {
            throw new \RedisException('OAuth endpoint rate limiting is unavailable.');
        }
    }

    private function clearTransactionState(\Redis $redis, bool $watchActive, bool $transactionActive): void
    {
        try {
            if ($transactionActive) {
                $redis->discard();
            } elseif ($watchActive) {
                $redis->unwatch();
            }
        } catch (\RedisException) {
            // Preserve the original storage error; the request still fails closed.
        }
    }

    private function logCapacityWarning(): void
    {
        try {
            $this->logger->warning('oidc.oauth.rate_limit.unique_ip_capacity_reached', [
                'unique_ip_limit' => $this->maxUniqueIpsPerWindow,
                'window_seconds' => $this->windowSeconds,
            ]);
        } catch (\Throwable) {
            // Logging must not change the rate-limit decision already made by Redis.
            error_log('CIAM OAuth unique source-IP rate-limit capacity warning could not reach the configured logger.');
        }
    }

    private ?\Redis $redis = null;
}
