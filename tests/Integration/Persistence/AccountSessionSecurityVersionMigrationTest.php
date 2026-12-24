<?php

declare(strict_types=1);

namespace App\Tests\Integration\Persistence;

use App\Migrations\Version20261223130000;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\Query\Query;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

final class AccountSessionSecurityVersionMigrationTest extends KernelTestCase
{
    public function testMigrationBackfillsVersionsAndRollbackRevokesSessionsBeforeDroppingMetadata(): void
    {
        [$connection, $schemaName] = $this->temporarySchema();

        try {
            $connection->executeStatement('INSERT INTO local_accounts (id, security_version) VALUES (1, 2), (2, 5)');
            $connection->executeStatement(
                "INSERT INTO account_sessions (id, account_id, revoked_at) VALUES (1, 1, NULL), (2, 2, '2026-01-01 00:00:00')",
            );

            $this->executeUp($connection, $this->migration($connection));

            self::assertSame(2, $this->databaseInteger($connection->fetchOne(
                'SELECT security_version FROM account_sessions WHERE id = 1',
            )));
            self::assertSame(5, $this->databaseInteger($connection->fetchOne(
                'SELECT security_version FROM account_sessions WHERE id = 2',
            )));

            $this->executeDown($connection, $this->migration($connection));

            self::assertFalse($connection->createSchemaManager()->introspectTable('account_sessions')->hasColumn('security_version'));
            foreach ($connection->fetchFirstColumn('SELECT revoked_at FROM account_sessions ORDER BY id') as $revokedAt) {
                self::assertNotNull($revokedAt);
            }
        } finally {
            $this->dropTemporarySchema($connection, $schemaName);
        }
    }

    /** @return array{Connection, string} */
    private function temporarySchema(): array
    {
        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $connection = DriverManager::getConnection($entityManager->getConnection()->getParams());
        $schemaName = 'account_session_security_version_'.bin2hex(random_bytes(6));
        $connection->executeStatement('CREATE SCHEMA '.$connection->quoteSingleIdentifier($schemaName));
        $connection->executeStatement('SET search_path TO '.$connection->quoteSingleIdentifier($schemaName));
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE local_accounts (
                id INT PRIMARY KEY,
                security_version INT NOT NULL
            )
            SQL);
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE account_sessions (
                id INT PRIMARY KEY,
                account_id INT NOT NULL REFERENCES local_accounts (id),
                revoked_at TIMESTAMP(0) WITHOUT TIME ZONE DEFAULT NULL
            )
            SQL);

        return [$connection, $schemaName];
    }

    private function dropTemporarySchema(Connection $connection, string $schemaName): void
    {
        if ($connection->isTransactionActive()) {
            $connection->rollBack();
        }

        $connection->executeStatement('SET search_path TO public');
        $connection->executeStatement('DROP SCHEMA '.$connection->quoteSingleIdentifier($schemaName).' CASCADE');
        $connection->close();
    }

    private function migration(Connection $connection): Version20261223130000
    {
        return new Version20261223130000($connection, new NullLogger());
    }

    private function executeUp(Connection $connection, Version20261223130000 $migration): void
    {
        $connection->beginTransaction();
        try {
            $migration->up(new Schema());
            $this->executePlannedSql($connection, array_values($migration->getSql()));
            $connection->commit();
        } finally {
            if ($connection->isTransactionActive()) {
                $connection->rollBack();
            }
        }
    }

    private function executeDown(Connection $connection, Version20261223130000 $migration): void
    {
        $connection->beginTransaction();
        try {
            $migration->down(new Schema());
            $this->executePlannedSql($connection, array_values($migration->getSql()));
            $connection->commit();
        } finally {
            if ($connection->isTransactionActive()) {
                $connection->rollBack();
            }
        }
    }

    /** @param list<Query> $queries */
    private function executePlannedSql(Connection $connection, array $queries): void
    {
        foreach ($queries as $query) {
            $connection->executeStatement($query->getStatement(), $query->getParameters());
        }
    }

    /** @param mixed $value PostgreSQL integer columns may be returned as numeric strings. */
    private function databaseInteger(mixed $value): int
    {
        $integer = filter_var($value, FILTER_VALIDATE_INT);
        if (!is_int($integer)) {
            throw new \UnexpectedValueException('PostgreSQL returned an invalid integer value.');
        }

        return $integer;
    }
}
