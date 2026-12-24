<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Entity\IdentityAuditEvent;
use App\Identity\IdentityAuditLogger;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final class IdentityAuditAllowlistTest extends TestCase
{
    public function testAllowedActivityAndRecoveryEventsArePersistedAndUnknownEventIsRejected(): void
    {
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->expects(self::exactly(2))
            ->method('persist')
            ->with(self::callback(static fn (object $event): bool => $event instanceof IdentityAuditEvent
                && in_array($event->getEventType(), ['account.preferences_updated', 'account.recovery_completed'], true)
            ));
        $entityManager->expects(self::exactly(2))->method('flush');
        $audit = new IdentityAuditLogger(
            $entityManager,
            new MockClock('2026-12-23 12:00:00 UTC'),
            $this->createStub(RateLimiterFactoryInterface::class),
            $this->createStub(RateLimiterFactoryInterface::class),
            'test-only-reference-key',
        );

        $audit->record('account.preferences_updated');
        $audit->record('account.recovery_completed');

        $this->expectException(\InvalidArgumentException::class);
        $audit->record('account.password_plaintext_logged');
    }
}
