<?php

declare(strict_types=1);

namespace App\Tests\Integration\Persistence;

use App\Migrations\Version20261223124100;
use App\Migrations\Version20261224094500;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Exception\DriverException;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\Exception\AbortMigration;
use Doctrine\Migrations\Query\Query;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

final class DeferredRetentionMigrationTest extends KernelTestCase
{
    public function testMigrationBackfillsAttributionAndPreservesConsentAfterAccountDeletion(): void
    {
        [$connection, $schemaName] = $this->temporarySchema();

        try {
            $connection->executeStatement('INSERT INTO organizations (id) VALUES (1)');
            $connection->executeStatement('INSERT INTO local_accounts (id, organization_id) VALUES (1, 1), (2, 1)');
            $connection->executeStatement(
                'INSERT INTO identity_audit_events (id, account_id, occurred_at) VALUES (1, 1, :occurredAt)',
                ['occurredAt' => '2025-01-01 00:00:00'],
            );
            $connection->executeStatement('INSERT INTO account_legal_consents (account_id) VALUES (2)');

            $this->executeUp($connection, $this->migration($connection));

            self::assertSame(1, $this->databaseInteger($connection->fetchOne(
                'SELECT organization_id FROM identity_audit_events WHERE id = 1',
            )));
            self::assertSame(1, $this->databaseInteger($connection->fetchOne(
                'SELECT organization_id FROM account_legal_consents WHERE account_id = 2',
            )));
            self::assertSame(365, $this->databaseInteger($connection->fetchOne(
                'SELECT audit_retention_days FROM organizations WHERE id = 1',
            )));

            $connection->executeStatement('DELETE FROM local_accounts WHERE id = 2');
            self::assertNull($connection->fetchOne('SELECT account_id FROM account_legal_consents'));
            self::assertSame(1, $this->databaseInteger($connection->fetchOne(
                'SELECT organization_id FROM account_legal_consents',
            )));

            $this->expectException(AbortMigration::class);
            $this->migration($connection)->down(new Schema());
        } finally {
            $this->dropTemporarySchema($connection, $schemaName);
        }
    }

    public function testMigrationEnforcesRetentionRangeAtTheDatabaseBoundary(): void
    {
        [$connection, $schemaName] = $this->temporarySchema();

        try {
            $connection->executeStatement('INSERT INTO organizations (id) VALUES (1)');
            $this->executeUp($connection, $this->migration($connection));

            $this->expectException(DriverException::class);
            $connection->executeStatement('UPDATE organizations SET audit_retention_days = 29 WHERE id = 1');
        } finally {
            $this->dropTemporarySchema($connection, $schemaName);
        }
    }

    public function testMigrationPreservesConsentWithoutAnOrganizationAttribution(): void
    {
        [$connection, $schemaName] = $this->temporarySchema(allowUnassignedAccounts: true);

        try {
            $connection->executeStatement('INSERT INTO local_accounts (id, organization_id) VALUES (1, NULL)');
            $connection->executeStatement('INSERT INTO account_legal_consents (account_id) VALUES (1)');

            $this->executeUp($connection, $this->migration($connection));

            self::assertNull($connection->fetchOne('SELECT organization_id FROM account_legal_consents WHERE account_id = 1'));
        } finally {
            $this->dropTemporarySchema($connection, $schemaName);
        }
    }

    public function testDowngradeAbortsWhenDeletedAccountLeavesAuditOrganizationAttribution(): void
    {
        [$connection, $schemaName] = $this->temporarySchema();

        try {
            $connection->executeStatement('INSERT INTO organizations (id) VALUES (1)');
            $connection->executeStatement('INSERT INTO local_accounts (id, organization_id) VALUES (1, 1)');
            $connection->executeStatement(
                'INSERT INTO identity_audit_events (id, account_id, occurred_at) VALUES (1, 1, :occurredAt)',
                ['occurredAt' => '2025-01-01 00:00:00'],
            );

            $this->executeUp($connection, $this->migration($connection));
            $connection->executeStatement('DELETE FROM local_accounts WHERE id = 1');

            self::assertNull($connection->fetchOne('SELECT account_id FROM identity_audit_events WHERE id = 1'));
            self::assertSame(1, $this->databaseInteger($connection->fetchOne(
                'SELECT organization_id FROM identity_audit_events WHERE id = 1',
            )));

            $this->expectException(AbortMigration::class);
            $this->migration($connection)->down(new Schema());
        } finally {
            $this->dropTemporarySchema($connection, $schemaName);
        }
    }

    public function testFollowUpMigrationRemovesOrganizationAttributionFromPendingSignupEvidence(): void
    {
        [$connection, $schemaName] = $this->temporarySchema();

        try {
            $connection->executeStatement('INSERT INTO organizations (id) VALUES (1)');
            $connection->executeStatement("INSERT INTO local_accounts (id, organization_id, workflow_state) VALUES (1, 1, 'pending_verification'), (2, 1, 'active')");
            $connection->executeStatement(
                'INSERT INTO identity_audit_events (id, account_id, occurred_at) VALUES (1, 1, :occurredAt), (2, 2, :occurredAt)',
                ['occurredAt' => '2025-01-01 00:00:00'],
            );
            $connection->executeStatement('INSERT INTO account_legal_consents (account_id) VALUES (1), (2)');

            $this->executeUp($connection, $this->migration($connection));
            $this->executePendingSignupUp($connection, $this->pendingSignupMigration($connection));

            self::assertNull($connection->fetchOne('SELECT organization_id FROM identity_audit_events WHERE id = 1'));
            self::assertSame(1, $this->databaseInteger($connection->fetchOne('SELECT organization_id FROM identity_audit_events WHERE id = 2')));
            self::assertNull($connection->fetchOne('SELECT organization_id FROM account_legal_consents WHERE account_id = 1'));
            self::assertSame(1, $this->databaseInteger($connection->fetchOne('SELECT organization_id FROM account_legal_consents WHERE account_id = 2')));
        } finally {
            $this->dropTemporarySchema($connection, $schemaName);
        }
    }

    /** @return array{Connection, string} */
    private function temporarySchema(bool $allowUnassignedAccounts = false): array
    {
        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $connection = DriverManager::getConnection($entityManager->getConnection()->getParams());
        $schemaName = 'deferred_retention_'.bin2hex(random_bytes(6));
        $connection->executeStatement('CREATE SCHEMA '.$connection->quoteSingleIdentifier($schemaName));
        $connection->executeStatement('SET search_path TO '.$connection->quoteSingleIdentifier($schemaName));
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE organizations (
                id INT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY
            )
            SQL);
        $organizationNullability = $allowUnassignedAccounts ? 'NULL' : 'NOT NULL';
        $connection->executeStatement(sprintf(
            'CREATE TABLE local_accounts (id INT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, organization_id INT %s REFERENCES organizations (id), workflow_state VARCHAR(32) NOT NULL DEFAULT \'active\', UNIQUE (organization_id, id))',
            $organizationNullability,
        ));
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE identity_audit_events (
                id INT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                account_id INT,
                occurred_at TIMESTAMP(0) WITHOUT TIME ZONE NOT NULL,
                CONSTRAINT fk_identity_audit_account FOREIGN KEY (account_id)
                    REFERENCES local_accounts (id) ON DELETE SET NULL
            )
            SQL);
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE account_legal_consents (
                account_id INT NOT NULL,
                privacy_accepted_at TIMESTAMP(0) WITH TIME ZONE,
                CONSTRAINT account_legal_consents_pkey PRIMARY KEY (account_id),
                CONSTRAINT fk_account_legal_consents_account FOREIGN KEY (account_id)
                    REFERENCES local_accounts (id) ON DELETE CASCADE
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

    private function migration(Connection $connection): Version20261223124100
    {
        return new Version20261223124100($connection, new NullLogger());
    }

    private function executeUp(Connection $connection, Version20261223124100 $migration): void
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

    private function pendingSignupMigration(Connection $connection): Version20261224094500
    {
        return new Version20261224094500($connection, new NullLogger());
    }

    private function executePendingSignupUp(Connection $connection, Version20261224094500 $migration): void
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
