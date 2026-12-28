<?php

declare(strict_types=1);

namespace App\Tests\Support;

final class OidcOAuthEndpointRateLimiterRedis extends \Redis implements \App\Oidc\OidcRedisConnectionProviderInterface
{
    private int $time = 1_800_000_001;

    /** @var array<string, string> */
    private array $values = [];

    /** @var array<string, array<string, true>> */
    private array $sets = [];

    /** @var array<string, int> */
    private array $expiresAt = [];

    /** @var array<string, int> */
    private array $versions = [];

    /** @var array<string, int> */
    private array $watchedVersions = [];

    /** @var list<string> */
    private array $keys = [];

    /** @var list<array{type: 'del', key: string}|array{type: 'set', key: string, value: string, ttl: int}|array{type: 'sAdd', key: string, value: string}|array{type: 'expire', key: string, ttl: int}> */
    private array $queuedCommands = [];

    private ?string $lastError = null;

    private bool $readFailure = false;

    private bool $writeFailure = false;

    private bool $transactionFailure = false;

    private int $forcedConflicts = 0;

    private bool $inTransaction = false;

    /** @param list<string>|string $key */
    public function watch(array|string $key, string ...$other_keys): \Redis|bool
    {
        if ($this->readFailure) {
            $this->lastError = 'Redis watch failed.';

            return false;
        }

        $keys = is_array($key) ? $key : [$key, ...$other_keys];
        foreach ($keys as $watchedKey) {
            $this->expireIfNeeded($watchedKey);
            $this->watchedVersions[$watchedKey] = $this->versions[$watchedKey] ?? 0;
            $this->keys[] = $watchedKey;
        }

        return $this;
    }

    /** @return array{int, int} */
    public function time(): array
    {
        if ($this->readFailure) {
            $this->lastError = 'Redis time read failed.';

            return [0, 0];
        }

        return [$this->time, 0];
    }

    public function get(string $key): mixed
    {
        if ($this->readFailure) {
            $this->lastError = 'Redis read failed.';

            return false;
        }

        $this->expireIfNeeded($key);

        return $this->values[$key] ?? false;
    }

    public function sIsMember(string $key, mixed $value): bool
    {
        if ($this->readFailure || !is_string($value)) {
            $this->lastError = 'Redis set membership read failed.';

            return false;
        }

        $this->expireIfNeeded($key);

        return isset($this->sets[$key][$value]);
    }

    public function sCard(string $key): int|false
    {
        if ($this->readFailure) {
            $this->lastError = 'Redis set cardinality read failed.';

            return false;
        }

        $this->expireIfNeeded($key);

        return count($this->sets[$key] ?? []);
    }

    public function multi(int $value = \Redis::MULTI): \Redis|bool
    {
        if ($value !== \Redis::MULTI || $this->inTransaction) {
            return false;
        }

        $this->inTransaction = true;
        $this->queuedCommands = [];

        return $this;
    }

    /** @param array{EX?: int, ex?: int}|int|null $options */
    public function set(string $key, mixed $value, mixed $options = null): \Redis|string|bool
    {
        if ($this->writeFailure || !is_string($value)) {
            $this->lastError = 'Redis write failed.';

            return false;
        }

        if ($this->inTransaction) {
            $ttl = is_array($options) ? ($options['EX'] ?? $options['ex'] ?? null) : null;
            if (!is_int($ttl)) {
                $this->lastError = 'Redis transaction expiration is invalid.';

                return false;
            }
            $this->queuedCommands[] = ['type' => 'set', 'key' => $key, 'value' => $value, 'ttl' => $ttl];

            return $this;
        }

        $ttl = is_array($options) ? ($options['EX'] ?? $options['ex'] ?? null) : null;
        $this->setValue($key, $value, is_int($ttl) ? $ttl : null);

        return 'OK';
    }

    public function sAdd(string $key, mixed $value, mixed ...$other_values): \Redis|int|false
    {
        if ($this->writeFailure || !is_string($value) || $other_values !== []) {
            $this->lastError = 'Redis set write failed.';

            return false;
        }

        if ($this->inTransaction) {
            $this->queuedCommands[] = ['type' => 'sAdd', 'key' => $key, 'value' => $value];

            return $this;
        }

        $this->expireIfNeeded($key);
        $wasAdded = !isset($this->sets[$key][$value]);
        $this->sets[$key][$value] = true;
        if ($wasAdded) {
            $this->markModified($key);
        }

        return $wasAdded ? 1 : 0;
    }

    /** @param list<string>|string $key */
    public function del(array|string $key, string ...$other_keys): \Redis|int|false
    {
        $keys = is_array($key) ? $key : [$key, ...$other_keys];
        if ($this->writeFailure) {
            $this->lastError = 'Redis delete failed.';

            return false;
        }

        if ($this->inTransaction) {
            foreach ($keys as $itemKey) {
                $this->queuedCommands[] = ['type' => 'del', 'key' => $itemKey];
            }

            return $this;
        }

        $deleted = 0;
        foreach ($keys as $itemKey) {
            if (isset($this->values[$itemKey]) || isset($this->sets[$itemKey])) {
                unset($this->values[$itemKey], $this->sets[$itemKey], $this->expiresAt[$itemKey]);
                $this->markModified($itemKey);
                ++$deleted;
            }
        }

        return $deleted;
    }

    public function expire(string $key, int $timeout, ?string $mode = null): \Redis|bool
    {
        if ($this->writeFailure || $timeout < 1 || $mode !== null) {
            $this->lastError = 'Redis expiration update failed.';

            return false;
        }

        if ($this->inTransaction) {
            $this->queuedCommands[] = ['type' => 'expire', 'key' => $key, 'ttl' => $timeout];

            return $this;
        }

        $this->expireIfNeeded($key);
        if (!isset($this->values[$key]) && !isset($this->sets[$key])) {
            return false;
        }

        $this->expiresAt[$key] = $this->time + $timeout;
        $this->markModified($key);

        return true;
    }

    /** @return list<int|string|bool|false>|false */
    public function exec(): array|false
    {
        if (!$this->inTransaction || $this->transactionFailure) {
            $this->lastError = 'Redis transaction execution failed.';

            throw new \RedisException('Redis transaction execution failed.');
        }

        foreach ($this->watchedVersions as $key => $version) {
            if (($this->versions[$key] ?? 0) !== $version) {
                $this->resetTransaction();

                return false;
            }
        }
        if ($this->forcedConflicts > 0) {
            --$this->forcedConflicts;
            $this->resetTransaction();

            return false;
        }

        $commands = $this->queuedCommands;
        $this->resetTransaction();
        $results = [];
        foreach ($commands as $command) {
            $result = match ($command['type']) {
                'del' => $this->del($command['key']),
                'set' => $this->set($command['key'], $command['value'], ['EX' => $command['ttl']]),
                'sAdd' => $this->sAdd($command['key'], $command['value']),
                'expire' => $this->expire($command['key'], $command['ttl']),
            };
            if ($result instanceof \Redis) {
                $this->lastError = 'Redis transaction returned an invalid result.';

                return false;
            }
            $results[] = $result;
        }

        return $results;
    }

    public function discard(): bool
    {
        $this->resetTransaction();

        return true;
    }

    public function unwatch(): bool
    {
        $this->watchedVersions = [];

        return true;
    }

    public function getLastError(): ?string
    {
        return $this->lastError;
    }

    public function clearLastError(): bool
    {
        $this->lastError = null;

        return true;
    }

    public function create(): \Redis
    {
        return $this;
    }

    public function advanceWindow(int $seconds = 60): void
    {
        $this->time += $seconds;
    }

    public function failReads(): void
    {
        $this->readFailure = true;
    }

    public function failWrites(): void
    {
        $this->writeFailure = true;
    }

    public function failTransactions(): void
    {
        $this->transactionFailure = true;
    }

    public function forceTransactionConflicts(int $conflicts): void
    {
        $this->forcedConflicts = $conflicts;
    }

    /** @return list<string> */
    public function recordedKeys(): array
    {
        return $this->keys;
    }

    /** @param int|null $ttl */
    private function setValue(string $key, string $value, ?int $ttl): void
    {
        $this->values[$key] = $value;
        unset($this->sets[$key]);
        if ($ttl === null) {
            unset($this->expiresAt[$key]);
        } else {
            $this->expiresAt[$key] = $this->time + $ttl;
        }
        $this->markModified($key);
    }

    private function expireIfNeeded(string $key): void
    {
        if (isset($this->expiresAt[$key]) && $this->expiresAt[$key] <= $this->time) {
            unset($this->values[$key], $this->sets[$key], $this->expiresAt[$key]);
            $this->markModified($key);
        }
    }

    private function markModified(string $key): void
    {
        $this->versions[$key] = ($this->versions[$key] ?? 0) + 1;
    }

    private function resetTransaction(): void
    {
        $this->inTransaction = false;
        $this->queuedCommands = [];
        $this->watchedVersions = [];
    }
}
