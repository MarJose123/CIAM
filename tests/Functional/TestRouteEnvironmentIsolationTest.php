<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use App\Kernel;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Routing\Router;

final class TestRouteEnvironmentIsolationTest extends TestCase
{
    private const TEST_ROUTE_NAMES = [
        'test_error_preview',
        'test_clock_fixture',
        'test_clock_fixture_action',
        'test_identity_verification_token',
    ];

    public function testFixtureRoutesAreRegisteredOnlyInTheTestEnvironment(): void
    {
        foreach (['test', 'dev', 'prod'] as $environment) {
            $kernel = new Kernel($environment, true);

            try {
                $kernel->boot();
                $router = $kernel->getContainer()->get('router');
                self::assertInstanceOf(Router::class, $router);

                foreach (self::TEST_ROUTE_NAMES as $routeName) {
                    if ($environment === 'test') {
                        self::assertNotNull(
                            $router->getRouteCollection()->get($routeName),
                            sprintf('Route "%s" must be registered in the test environment.', $routeName),
                        );

                        continue;
                    }

                    self::assertNull(
                        $router->getRouteCollection()->get($routeName),
                        sprintf('Route "%s" must not be registered in the %s environment.', $routeName, $environment),
                    );
                }
            } finally {
                $kernel->shutdown();
            }
        }
    }
}
