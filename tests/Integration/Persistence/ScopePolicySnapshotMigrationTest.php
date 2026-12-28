<?php

declare(strict_types=1);

namespace App\Tests\Integration\Persistence;

use App\Migrations\Version20261227143000;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\Exception\IrreversibleMigration;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

final class ScopePolicySnapshotMigrationTest extends KernelTestCase
{
    public function testDownMigrationCannotEraseScopePolicySnapshotTombstones(): void
    {
        self::bootKernel();
        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $connection = $entityManager->getConnection();
        $databaseName = $connection->getParams()['dbname'] ?? null;
        self::assertIsString($databaseName);
        self::assertStringEndsWith('_test', $databaseName, 'The migration test must use the isolated _test database.');

        $migration = new Version20261227143000($connection, new NullLogger());

        $this->expectException(IrreversibleMigration::class);
        $this->expectExceptionMessage('retired scope tombstones');
        $migration->down(new Schema());
    }
}
