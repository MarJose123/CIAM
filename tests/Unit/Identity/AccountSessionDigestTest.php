<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Identity\AccountSessionDigest;
use App\Identity\AccountSessionTrackingUnavailable;
use PHPUnit\Framework\TestCase;

final class AccountSessionDigestTest extends TestCase
{
    public function testStoresVersionedHmacDigestsInsteadOfRawSessionIdentifiers(): void
    {
        $key = str_repeat('k', 32);
        $digest = new AccountSessionDigest(
            json_encode(['v1' => base64_encode($key)], JSON_THROW_ON_ERROR),
            'v1',
        );

        $result = $digest->activeDigest('opaque-session-id');

        self::assertSame('v1', $result['key_version']);
        self::assertSame(hash_hmac('sha256', "account-session-id\0v1\0opaque-session-id", $key), $result['session_digest']);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $result['session_digest']);
        self::assertNotSame('opaque-session-id', $result['session_digest']);
    }

    public function testSupportsKeyRotationAndRejectsMissingOrOversizedSessionIds(): void
    {
        $digest = new AccountSessionDigest(json_encode([
            'v1' => base64_encode(str_repeat('a', 32)),
            'v2' => base64_encode(str_repeat('b', 32)),
        ], JSON_THROW_ON_ERROR), 'v2');

        self::assertSame(['v1', 'v2'], $digest->versions());
        self::assertArrayHasKey('v1', $digest->digestsForSession('rotated-session'));

        $unconfigured = new AccountSessionDigest('', 'v1');
        self::assertFalse($unconfigured->isConfigured());

        try {
            $digest->digestsForSession(str_repeat('x', 257));
            self::fail('Oversized session identifiers must be unavailable for tracking.');
        } catch (AccountSessionTrackingUnavailable) {
            self::assertTrue($digest->isConfigured());
        }
    }
}
