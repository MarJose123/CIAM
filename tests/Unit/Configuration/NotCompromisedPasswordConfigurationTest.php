<?php

declare(strict_types=1);

namespace App\Tests\Unit\Configuration;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;

final class NotCompromisedPasswordConfigurationTest extends TestCase
{
    public function testBreachCheckIsDisabledByDefaultAndEnabledOnlyInProduction(): void
    {
        $config = Yaml::parseFile(dirname(__DIR__, 3).'/config/packages/framework.yaml');
        self::assertIsArray($config);

        $framework = $config['framework'] ?? null;
        self::assertIsArray($framework);
        $validation = $framework['validation'] ?? null;
        self::assertIsArray($validation);
        $notCompromisedPassword = $validation['not_compromised_password'] ?? null;
        self::assertIsArray($notCompromisedPassword);
        self::assertSame(false, $notCompromisedPassword['enabled'] ?? null);

        $production = $config['when@prod'] ?? null;
        self::assertIsArray($production);
        $productionFramework = $production['framework'] ?? null;
        self::assertIsArray($productionFramework);
        $productionValidation = $productionFramework['validation'] ?? null;
        self::assertIsArray($productionValidation);
        $productionNotCompromisedPassword = $productionValidation['not_compromised_password'] ?? null;
        self::assertIsArray($productionNotCompromisedPassword);
        self::assertSame(true, $productionNotCompromisedPassword['enabled'] ?? null);

        foreach (['dev', 'test'] as $environment) {
            $environmentConfig = $config['when@'.$environment] ?? [];
            self::assertIsArray($environmentConfig);
            $environmentFramework = $environmentConfig['framework'] ?? [];
            self::assertIsArray($environmentFramework);
            $environmentValidation = $environmentFramework['validation'] ?? [];
            self::assertIsArray($environmentValidation);
            $environmentNotCompromisedPassword = $environmentValidation['not_compromised_password'] ?? [];
            self::assertIsArray($environmentNotCompromisedPassword);
            self::assertSame(
                false,
                $environmentNotCompromisedPassword['enabled'] ?? false,
            );
        }
    }
}
