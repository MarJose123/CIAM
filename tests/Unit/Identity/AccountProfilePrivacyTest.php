<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Entity\LocalAccount;
use App\Identity\AccountState;
use PHPUnit\Framework\TestCase;

final class AccountProfilePrivacyTest extends TestCase
{
    public function testPendingEmailDoesNotReplacePrimaryEmailAndPreferencesRemainExplicit(): void
    {
        $account = $this->activeAccount('current@example.test');
        $account->setPendingEmail('  New.Address@Example.Test ');
        $account->setAccountPreferences(false, false);

        self::assertSame('current@example.test', $account->getEmail());
        self::assertSame('new.address@example.test', $account->getPendingEmail());
        self::assertFalse($account->shouldShowEmailInMenu());
        self::assertFalse($account->shouldShowProfilePhoto());

        $restored = new LocalAccount('restored@example.test');
        $restored->__unserialize($account->__serialize());

        self::assertSame('new.address@example.test', $restored->getPendingEmail());
        self::assertSame([
            'show_email_in_menu' => false,
            'show_profile_photo' => false,
        ], $restored->getAccountPreferences());
    }

    public function testProfilePhotoKeyOnlyAcceptsOpaqueHexIdentifiers(): void
    {
        $account = $this->activeAccount('photo@example.test');
        $photoKey = str_repeat('a', 64);
        $account->setProfilePhotoKey($photoKey);

        self::assertSame($photoKey, $account->getProfilePhotoKey());

        $this->expectException(\InvalidArgumentException::class);
        $account->setProfilePhotoKey('../private/photo.webp');
    }

    public function testChangingPrimaryEmailClearsVerificationAndSerializedAccountsRetainIt(): void
    {
        $account = $this->activeAccount('verified@example.test');
        $account->markPrimaryEmailVerified(new \DateTimeImmutable('2026-12-23 12:00:00 UTC'));

        $restored = new LocalAccount('restored@example.test');
        $restored->__unserialize($account->__serialize());
        self::assertTrue($restored->hasVerifiedPrimaryEmail());

        $restored->setEmail('changed@example.test');
        self::assertFalse($restored->hasVerifiedPrimaryEmail());
    }

    private function activeAccount(string $email): LocalAccount
    {
        $account = new LocalAccount($email);
        $account->setWorkflowState(AccountState::Active->value);

        return $account;
    }
}
