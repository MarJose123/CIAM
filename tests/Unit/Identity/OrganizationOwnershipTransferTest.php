<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Entity\OrganizationOwnershipTransfer;
use PHPUnit\Framework\TestCase;

final class OrganizationOwnershipTransferTest extends TestCase
{
    public function testTransferExpiresAtBoundaryAndLocksAfterFiveFailedConfirmations(): void
    {
        $createdAt = new \DateTimeImmutable('2026-12-23 12:00:00 UTC');
        $owner = new LocalAccount('owner@example.test');
        $target = new LocalAccount('target@example.test');
        $organization = new Organization('Example Organization', $owner);
        $transfer = new OrganizationOwnershipTransfer(
            $organization,
            $owner,
            $target,
            $createdAt,
            $createdAt->modify('+30 minutes'),
        );

        self::assertTrue($transfer->isPendingAt($createdAt->modify('+29 minutes 59 seconds')));
        self::assertFalse($transfer->isPendingAt($createdAt->modify('+30 minutes')));

        $stillPending = new OrganizationOwnershipTransfer(
            $organization,
            $owner,
            $target,
            $createdAt,
            $createdAt->modify('+30 minutes'),
        );
        for ($attempt = 0; $attempt < 5; ++$attempt) {
            $stillPending->failAttempt();
        }

        self::assertFalse($stillPending->isPendingAt($createdAt));
    }
}
