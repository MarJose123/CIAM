<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Identity\LegalConsentRetentionPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class LegalConsentRetentionPolicyTest extends TestCase
{
    public function testAcceptsConfiguredRetentionAtItsSupportedBounds(): void
    {
        self::assertSame(365, (new LegalConsentRetentionPolicy('365'))->days());
        self::assertSame(36500, (new LegalConsentRetentionPolicy('36500'))->days());
    }

    #[DataProvider('invalidRetentionDays')]
    public function testRejectsMissingMalformedAndOutOfRangeRetention(string $configuredDays): void
    {
        $policy = new LegalConsentRetentionPolicy($configuredDays);

        self::assertFalse($policy->isConfigured());
        $this->expectException(\LogicException::class);
        $policy->days();
    }

    /** @return iterable<string, array{string}> */
    public static function invalidRetentionDays(): iterable
    {
        yield 'unset' => [''];
        yield 'below minimum' => ['364'];
        yield 'above maximum' => ['36501'];
        yield 'fractional value' => ['365.5'];
    }
}
