<?php

declare(strict_types=1);

namespace App\Oidc;

final class InMemoryIntrospectionConcurrencyGate implements IntrospectionConcurrencyGateInterface
{
    public function acquire(): string
    {
        return bin2hex(random_bytes(16));
    }

    public function release(string $lease): void
    {
    }
}
