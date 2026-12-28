<?php

declare(strict_types=1);

namespace App\Oidc;

interface OidcRedisConnectionProviderInterface
{
    public function create(): \Redis;
}
