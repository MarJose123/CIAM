<?php

declare(strict_types=1);

namespace App\Tests\Unit\Configuration;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;

final class PhpUnitWorkflowTest extends TestCase
{
    public function testPushWorkflowIncludesCurrentDefaultBranch(): void
    {
        $root = dirname(__DIR__, 3);
        $workflow = Yaml::parseFile($root.'/.github/workflows/phpunit.yml');

        self::assertIsArray($workflow);
        $triggers = $workflow['on'] ?? null;
        self::assertIsArray($triggers);
        $push = $triggers['push'] ?? null;
        self::assertIsArray($push);
        $branches = $push['branches'] ?? null;
        self::assertIsArray($branches);

        self::assertContains('main', $branches);
        self::assertContains('master', $branches);
    }
}
