<?php

declare(strict_types=1);

namespace App\Tests\Integration\Persistence;

use App\Migrations\Version20261222220000;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\Exception\AbortMigration;
use Doctrine\Migrations\Query\Query;
use Doctrine\ORM\EntityManagerInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

final class OrganizationMigrationTest extends KernelTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
        self::bootKernel();
    }

    public function testMigrationBackfillsEveryAccountAndCanBeReversedBeforeNewOrganizationsExist(): void
    {
        [$connection, $schemaName] = $this->temporarySchema();

        try {
            $ownerId = $this->insertAccount($connection, 'owner@example.test', 'active', '  Legacy  ', ['ROLE_SUPER_ADMIN']);
            $memberId = $this->insertAccount($connection, 'member@example.test', 'active', 'Member', ['ROLE_USER']);

            $migration = $this->migration($connection);
            $this->executeUp($connection, $migration);

            $organization = $connection->fetchAssociative('SELECT id, name, owner_account_id, is_default FROM organizations');
            self::assertIsArray($organization);
            self::assertSame('Legacy', $organization['name']);
            self::assertSame($ownerId, $this->databaseInteger($organization['owner_account_id']));
            self::assertTrue((bool) $organization['is_default']);
            self::assertSame(
                [$ownerId, $memberId],
                array_map(
                    fn (mixed $id): int => $this->databaseInteger($id),
                    $connection->fetchFirstColumn('SELECT id FROM local_accounts WHERE organization_id = :organizationId ORDER BY id', [
                        'organizationId' => $organization['id'],
                    ]),
                ),
            );

            $downMigration = $this->migration($connection);
            $connection->beginTransaction();
            try {
                $downMigration->down(new Schema());
                $this->executePlannedSql($connection, array_values($downMigration->getSql()));
                $connection->commit();
            } finally {
                if ($connection->isTransactionActive()) {
                    $connection->rollBack();
                }
            }

            self::assertFalse($connection->createSchemaManager()->tablesExist(['organizations']));
            self::assertFalse($connection->createSchemaManager()->introspectTable('local_accounts')->hasColumn('organization_id'));
            self::assertSame(2, $this->databaseInteger($connection->fetchOne('SELECT COUNT(*) FROM local_accounts')));
        } finally {
            $this->dropTemporarySchema($connection, $schemaName);
        }
    }

    public function testMigrationSupportsAnEmptyDatabaseAndCanBeReversed(): void
    {
        [$connection, $schemaName] = $this->temporarySchema();

        try {
            $migration = $this->migration($connection);
            $this->executeUp($connection, $migration);

            self::assertTrue($connection->createSchemaManager()->tablesExist(['organizations']));
            self::assertSame(0, $this->databaseInteger($connection->fetchOne('SELECT COUNT(*) FROM organizations')));
            self::assertFalse($connection->createSchemaManager()->introspectTable('local_accounts')->getColumn('organization_id')->getNotnull());

            $downMigration = $this->migration($connection);
            $connection->beginTransaction();
            try {
                $downMigration->down(new Schema());
                $this->executePlannedSql($connection, array_values($downMigration->getSql()));
                $connection->commit();
            } finally {
                if ($connection->isTransactionActive()) {
                    $connection->rollBack();
                }
            }

            self::assertFalse($connection->createSchemaManager()->tablesExist(['organizations']));
            self::assertFalse($connection->createSchemaManager()->introspectTable('local_accounts')->hasColumn('organization_id'));
        } finally {
            $this->dropTemporarySchema($connection, $schemaName);
        }
    }

    /** @param list<array{email: string, state: string, family: ?string, roles: list<string>}> $accounts */
    #[DataProvider('invalidBootstrapOwners')]
    public function testMigrationAbortsWithoutExactlyOneActiveNamedBootstrapOwner(array $accounts): void
    {
        [$connection, $schemaName] = $this->temporarySchema();

        try {
            foreach ($accounts as $account) {
                $this->insertAccount($connection, $account['email'], $account['state'], $account['family'], $account['roles']);
            }

            $migration = $this->migration($connection);
            $connection->beginTransaction();
            $aborted = false;
            try {
                $migration->up(new Schema());
            } catch (AbortMigration) {
                $aborted = true;
            } finally {
                if ($connection->isTransactionActive()) {
                    $connection->rollBack();
                }
            }

            self::assertTrue($aborted, 'Migration should reject invalid bootstrap ownership.');
            self::assertFalse($connection->createSchemaManager()->tablesExist(['organizations']));
            self::assertFalse($connection->createSchemaManager()->introspectTable('local_accounts')->hasColumn('organization_id'));
        } finally {
            $this->dropTemporarySchema($connection, $schemaName);
        }
    }

    /** @return iterable<string, array{list<array{email: string, state: string, family: ?string, roles: list<string>}>}> */
    public static function invalidBootstrapOwners(): iterable
    {
        yield 'non-empty database without a bootstrap owner' => [[
            ['email' => 'member@example.test', 'state' => 'active', 'family' => 'Member', 'roles' => ['ROLE_USER']],
        ]];
        yield 'ambiguous bootstrap owners' => [[
            ['email' => 'one@example.test', 'state' => 'active', 'family' => 'One', 'roles' => ['ROLE_SUPER_ADMIN']],
            ['email' => 'two@example.test', 'state' => 'active', 'family' => 'Two', 'roles' => ['ROLE_SUPER_ADMIN']],
        ]];
        yield 'inactive bootstrap owner' => [[
            ['email' => 'inactive@example.test', 'state' => 'disabled', 'family' => 'Inactive', 'roles' => ['ROLE_SUPER_ADMIN']],
        ]];
        yield 'unnamed bootstrap owner' => [[
            ['email' => 'unnamed@example.test', 'state' => 'active', 'family' => '  ', 'roles' => ['ROLE_SUPER_ADMIN']],
        ]];
    }

    /** @return array{Connection, string} */
    private function temporarySchema(): array
    {
        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $connection = DriverManager::getConnection($entityManager->getConnection()->getParams());
        $schemaName = 'organization_migration_'.bin2hex(random_bytes(6));
        $connection->executeStatement('CREATE SCHEMA '.$connection->quoteIdentifier($schemaName));
        $connection->executeStatement('SET search_path TO '.$connection->quoteIdentifier($schemaName));
        $connection->executeStatement(<<<'SQL'
            CREATE TABLE local_accounts (
                id INT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                email VARCHAR(254) NOT NULL,
                family_name VARCHAR(120),
                workflow_state VARCHAR(32) NOT NULL,
                roles JSON NOT NULL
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
        $connection->executeStatement('DROP SCHEMA '.$connection->quoteIdentifier($schemaName).' CASCADE');
        $connection->close();
    }

    /** @param list<string> $roles */
    private function insertAccount(
        Connection $connection,
        string $email,
        string $state,
        ?string $familyName,
        array $roles,
    ): int {
        return $this->databaseInteger($connection->fetchOne(
            'INSERT INTO local_accounts (email, family_name, workflow_state, roles) VALUES (:email, :familyName, :state, :roles) RETURNING id',
            [
                'email' => $email,
                'familyName' => $familyName,
                'state' => $state,
                'roles' => json_encode($roles, JSON_THROW_ON_ERROR),
            ],
        ));
    }

    private function migration(Connection $connection): Version20261222220000
    {
        return new Version20261222220000($connection, new NullLogger());
    }

    private function executeUp(Connection $connection, Version20261222220000 $migration): void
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
