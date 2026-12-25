<?php

declare(strict_types=1);

namespace App\Tests\Unit\Configuration;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;

final class AuthenticationRateLimiterConfigurationTest extends TestCase
{
    public function testAuthenticationLimitDefaultsToTenAndIsRaisedOnlyForBrowserTests(): void
    {
        $root = dirname(__DIR__, 3);
        $config = Yaml::parseFile($root.'/config/packages/framework.yaml');
        self::assertIsArray($config);

        $framework = $config['framework'] ?? null;
        self::assertIsArray($framework);
        $rateLimiters = $framework['rate_limiter'] ?? null;
        self::assertIsArray($rateLimiters);
        $authenticationLimiter = $rateLimiters['identity_authentication'] ?? null;
        self::assertIsArray($authenticationLimiter);
        self::assertSame(10, $authenticationLimiter['limit'] ?? null);

        $testConfig = $config['when@test'] ?? null;
        self::assertIsArray($testConfig);
        $parameters = $testConfig['parameters'] ?? null;
        self::assertIsArray($parameters);
        self::assertSame(10, $parameters['identity_authentication_limit_default'] ?? null);

        $testFramework = $testConfig['framework'] ?? null;
        self::assertIsArray($testFramework);
        $testRateLimiters = $testFramework['rate_limiter'] ?? null;
        self::assertIsArray($testRateLimiters);
        $testAuthenticationLimiter = $testRateLimiters['identity_authentication'] ?? null;
        self::assertIsArray($testAuthenticationLimiter);
        self::assertSame(
            '%env(int:default:identity_authentication_limit_default:BROWSER_TEST_AUTHENTICATION_LIMIT)%',
            $testAuthenticationLimiter['limit'] ?? null,
        );

        $productionConfig = $config['when@prod'] ?? null;
        self::assertIsArray($productionConfig);
        $productionFramework = $productionConfig['framework'] ?? null;
        self::assertIsArray($productionFramework);
        self::assertArrayNotHasKey('rate_limiter', $productionFramework);

        $compose = Yaml::parseFile($root.'/docker/local/compose.browser-test.yaml');
        self::assertIsArray($compose);
        $services = $compose['services'] ?? null;
        self::assertIsArray($services);
        $app = $services['app'] ?? null;
        self::assertIsArray($app);
        $environment = $app['environment'] ?? null;
        self::assertIsArray($environment);
        self::assertSame('100', $environment['BROWSER_TEST_AUTHENTICATION_LIMIT'] ?? null);
        self::assertSame('100', $environment['BROWSER_TEST_AUTHENTICATION_IP_LIMIT'] ?? null);
    }
}
