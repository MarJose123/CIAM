<?php

declare(strict_types=1);

namespace App\Oidc;

final readonly class OidcRedisConnectionFactory implements OidcRedisConnectionProviderInterface
{
    public function __construct(
        private string $messengerDsn,
        private string $passwordFile,
    ) {
    }

    public function create(): \Redis
    {
        try {
            if ($this->passwordFile !== '') {
                $passwordContents = file_get_contents($this->passwordFile);
                if (!is_string($passwordContents) || trim($passwordContents) === '') {
                    throw new \RedisException('Redis request protection credentials are unavailable.');
                }
                $password = trim($passwordContents);
                $host = 'redis';
                $port = 6379;
            } else {
                $parts = parse_url($this->messengerDsn);
                if (
                    !is_array($parts)
                    || ($parts['scheme'] ?? null) !== 'redis'
                    || !is_string($parts['host'] ?? null)
                    || $parts['host'] === ''
                    || !is_string($parts['pass'] ?? null)
                ) {
                    throw new \RedisException('Redis request protection is not configured.');
                }
                $password = rawurldecode($parts['pass']);
                $host = $parts['host'];
                $port = $parts['port'] ?? 6379;
            }

            if ($password === '') {
                throw new \RedisException('Redis request protection credentials are unavailable.');
            }

            $redis = new \Redis();
            if (!$redis->connect($host, $port, 1.0)) {
                throw new \RedisException('Redis request protection is unavailable.');
            }
            if (!$redis->setOption(\Redis::OPT_READ_TIMEOUT, 1.0)) {
                throw new \RedisException('Redis request protection is unavailable.');
            }
            if (!$redis->auth($password) || !$redis->select(2)) {
                throw new \RedisException('Redis request protection is unavailable.');
            }

            return $redis;
        } catch (\RedisException $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new \RedisException('Redis request protection is unavailable.', 0, $exception);
        }
    }
}
