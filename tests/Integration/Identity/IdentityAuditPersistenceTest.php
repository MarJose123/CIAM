<?php

declare(strict_types=1);

namespace App\Tests\Integration\Identity;

use App\Entity\IdentityAuditEvent;
use App\Identity\IdentityAuditLogger;
use App\Tests\Support\PhpErrorLogCapture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final class IdentityAuditPersistenceTest extends KernelTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
    }

    public function testFailureAuditsAreBoundedButSuccessfulEventsRemainPersisted(): void
    {
        self::bootKernel();
        $kernel = self::$kernel;
        self::assertNotNull($kernel);

        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrations->execute(['--no-interaction' => true]));

        $container = static::getContainer();
        $failureLimiter = $container->get('limiter.identity_audit_failures');
        $noticeLimiter = $container->get('limiter.identity_audit_suppression_notice');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $failureLimiter);
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $noticeLimiter);
        $failureLimiter->create('account.authentication_failed')->reset();
        $noticeLimiter->create('account.authentication_failed')->reset();

        $entityManager = $container->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $repository = $entityManager->getRepository(IdentityAuditEvent::class);
        $failureCount = $repository->count(['eventType' => 'account.authentication_failed']);
        $successCount = $repository->count(['eventType' => 'account.authentication_succeeded']);
        $logger = $container->get(IdentityAuditLogger::class);
        self::assertInstanceOf(IdentityAuditLogger::class, $logger);

        $captured = PhpErrorLogCapture::capture(static function () use ($logger): void {
            for ($attempt = 0; $attempt < 61; ++$attempt) {
                $logger->record('account.authentication_failed');
            }
            $logger->record('account.authentication_succeeded');
        });

        self::assertStringContainsString('"event":"identity.audit.persistence_suppressed"', $captured['errorLog']);
        self::assertSame($failureCount + 60, $repository->count(['eventType' => 'account.authentication_failed']));
        self::assertSame($successCount + 1, $repository->count(['eventType' => 'account.authentication_succeeded']));
    }
}
