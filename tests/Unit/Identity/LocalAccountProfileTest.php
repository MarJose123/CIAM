<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Entity\LocalAccount;
use App\Identity\AccountState;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

final class LocalAccountProfileTest extends TestCase
{
    public function testDisplayNameIsOptionalAndTrimmed(): void
    {
        $account = $this->activeAccount();

        self::assertNull($account->getDisplayName());

        $account->setDisplayName('  Ada Lovelace  ');

        self::assertSame('Ada Lovelace', $account->getDisplayName());
    }

    public function testDisplayNameFallsBackToStructuredNamesUnlessExplicitlySet(): void
    {
        $account = new LocalAccount('profile@example.test');
        $account->setRegistrationNames('Ada', 'Lovelace');

        self::assertSame('Ada Lovelace', $account->getDisplayName());

        $account->setWorkflowState(AccountState::Active->value);
        $account->setDisplayName('Lovelace, Ada');

        self::assertSame('Lovelace, Ada', $account->getDisplayName());
    }

    public function testDisplayNameAccepts120UnicodeCharacters(): void
    {
        $account = $this->activeAccount();
        $displayName = str_repeat('é', 120);

        $account->setDisplayName($displayName);

        self::assertSame($displayName, $account->getDisplayName());
    }

    public function testDisplayNameRejectsBlankInput(): void
    {
        $account = $this->activeAccount();

        $this->expectException(InvalidArgumentException::class);

        $account->setDisplayName(" \t\n ");
    }

    public function testDisplayNameRejectsMoreThan120Characters(): void
    {
        $account = $this->activeAccount();

        $this->expectException(InvalidArgumentException::class);

        $account->setDisplayName(str_repeat('a', 121));
    }

    public function testDisplayNameSurvivesAccountSerialization(): void
    {
        $account = $this->activeAccount();
        $account->setDisplayName('Ada Lovelace');
        $restoredAccount = new LocalAccount('restored@example.test');
        $restoredAccount->__unserialize($account->__serialize());

        self::assertSame('Ada Lovelace', $restoredAccount->getDisplayName());
    }

    public function testInactiveAccountCannotSetDisplayNameDirectly(): void
    {
        $account = new LocalAccount('profile@example.test');

        $this->expectException(AccessDeniedException::class);

        $account->setDisplayName('Ada Lovelace');
    }

    private function activeAccount(): LocalAccount
    {
        $account = new LocalAccount('profile@example.test');
        $account->setWorkflowState(AccountState::Active->value);

        return $account;
    }
}