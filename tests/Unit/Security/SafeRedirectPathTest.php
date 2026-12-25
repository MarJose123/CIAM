<?php

declare(strict_types=1);

namespace App\Tests\Unit\Security;

use App\Security\SafeRedirectPath;
use PHPUnit\Framework\TestCase;

final class SafeRedirectPathTest extends TestCase
{
    public function testAbsoluteTargetKeepsOnlyItsLocalPathAndQuery(): void
    {
        self::assertSame(
            '/account?tab=settings',
            SafeRedirectPath::resolve('https://attacker.example/account?tab=settings', '/home'),
        );
    }

    public function testInvalidTargetsFallBackToHome(): void
    {
        foreach ([null, '', 'account', '//attacker.example/account', 'https://attacker.example', '/\\attacker.example', "/account\r\nLocation: https://attacker.example"] as $targetPath) {
            self::assertSame('/home', SafeRedirectPath::resolve($targetPath, '/home'));
        }
    }
}
