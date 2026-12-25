<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Identity\LegalPolicyConfiguration;
use PHPUnit\Framework\TestCase;

final class LegalPolicyConfigurationTest extends TestCase
{
    public function testValidUrlsAloneMakePoliciesAvailable(): void
    {
        $policies = new LegalPolicyConfiguration(
            'https://terms.example.test/policy',
            'https://privacy.example.test/policy',
        );

        self::assertTrue($policies->isAvailable());
        self::assertSame('https://terms.example.test/policy', $policies->termsUrl());
        self::assertSame('https://privacy.example.test/policy', $policies->privacyUrl());
    }

    public function testMalformedAndNonHttpUrlsKeepPoliciesUnavailable(): void
    {
        foreach (['malformed url', '/terms', 'javascript:alert(1)', 'ftp://example.test/terms', 'https://'] as $url) {
            $invalidTerms = new LegalPolicyConfiguration($url, 'https://privacy.example.test/policy');

            self::assertFalse($invalidTerms->isAvailable());
            self::assertNull($invalidTerms->termsUrl());
            self::assertSame('https://privacy.example.test/policy', $invalidTerms->privacyUrl());

            $invalidPrivacy = new LegalPolicyConfiguration('https://terms.example.test/policy', $url);

            self::assertFalse($invalidPrivacy->isAvailable());
            self::assertSame('https://terms.example.test/policy', $invalidPrivacy->termsUrl());
            self::assertNull($invalidPrivacy->privacyUrl());
        }
    }
}
