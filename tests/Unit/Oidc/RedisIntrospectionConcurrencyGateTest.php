<?php

declare(strict_types=1);

namespace App\Tests\Unit\Oidc;

use App\Oidc\OidcRedisConnectionFactory;
use App\Oidc\RedisIntrospectionConcurrencyGate;
use PHPUnit\Framework\TestCase;

final class RedisIntrospectionConcurrencyGateTest extends TestCase
{
    public function testRedisConfigurationFailureIsDeferredUntilTheGateIsUsed(): void
    {
        $gate = new RedisIntrospectionConcurrencyGate(new OidcRedisConnectionFactory('', ''));

        $this->expectException(\RedisException::class);

        $gate->acquire();
    }
}
