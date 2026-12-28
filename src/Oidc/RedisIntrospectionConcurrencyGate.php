<?php

declare(strict_types=1);

namespace App\Oidc;

final class RedisIntrospectionConcurrencyGate implements IntrospectionConcurrencyGateInterface
{
    private const SLOT_COUNT = 32;
    private const LEASE_SECONDS = 30;

    private ?\Redis $redis = null;

    public function __construct(private readonly OidcRedisConnectionFactory $redisConnectionFactory)
    {
    }

    public function acquire(): ?string
    {
        $token = bin2hex(random_bytes(16));
        try {
            for ($slot = 0; $slot < self::SLOT_COUNT; ++$slot) {
                $key = sprintf('ciam:introspection:inflight:%02d', $slot);
                if ($this->connection()->set($key, $token, ['nx', 'ex' => self::LEASE_SECONDS])) {
                    return $slot.':'.$token;
                }
            }
        } catch (\RedisException $exception) {
            $this->redis = null;
            throw $exception;
        }

        return null;
    }

    public function release(string $lease): void
    {
        if (preg_match('/\A(0|[1-9][0-9]?):([a-f0-9]{32})\z/D', $lease, $matches) !== 1) {
            return;
        }

        $slot = (int) $matches[1];
        if ($slot >= self::SLOT_COUNT) {
            return;
        }

        $key = sprintf('ciam:introspection:inflight:%02d', $slot);
        $script = 'if redis.call("GET", KEYS[1]) == ARGV[1] then return redis.call("DEL", KEYS[1]) else return 0 end';
        try {
            if ($this->connection()->eval($script, [$key, $matches[2]], 1) === false) {
                throw new \RedisException('Redis request protection is unavailable.');
            }
        } catch (\RedisException $exception) {
            $this->redis = null;
            throw $exception;
        }
    }

    private function connection(): \Redis
    {
        return $this->redis ??= $this->redisConnectionFactory->create();
    }
}
