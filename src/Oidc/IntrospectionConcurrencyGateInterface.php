<?php

declare(strict_types=1);

namespace App\Oidc;

interface IntrospectionConcurrencyGateInterface
{
    public function acquire(): ?string;

    public function release(string $lease): void;
}
