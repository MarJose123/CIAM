<?php

declare(strict_types=1);

namespace App\Tests\Support;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpKernel\KernelInterface;

final class PostgreSqlDatabaseCleaner
{
    private const PRE_ORGANIZATION_MIGRATION = 'App\\Migrations\\Version20261221115800';
    private const ORGANIZATION_MIGRATION = 'App\\Migrations\\Version20261222220000';

    public static function clean(): void
    {
        $connection = self::connection();

        try {
            /** @var list<string> $tables */
            $tables = $connection->fetchFirstColumn(
                "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND tablename NOT IN ('doctrine_migration_versions', 'account_role_bootstrap_lock')",
            );

            if ($tables === []) {
                return;
            }

            $quotedTables = array_map(
                static fn (string $table): string => $connection->quoteIdentifier($table),
                $tables,
            );
            $connection->executeStatement('TRUNCATE TABLE '.implode(', ', $quotedTables).' RESTART IDENTITY CASCADE');

            if (in_array('api_scope_policy_snapshots', $tables, true)) {
                self::seedScopePolicySnapshots($connection);
            }

            if (in_array('organizations', $tables, true)) {
                self::seedDefaultOrganization($connection);
            } elseif (in_array('local_accounts', $tables, true)) {
                self::seedLegacyBootstrapOwner($connection);
            }
        } finally {
            $connection->close();
        }
    }

    public static function migrate(KernelInterface $kernel): void
    {
        $connection = self::connection();

        try {
            $tables = self::tables($connection);
            $organizationMigrationApplied = self::migrationApplied($connection, self::ORGANIZATION_MIGRATION);

            if (!in_array('organizations', $tables, true) && !$organizationMigrationApplied) {
                if (!in_array('local_accounts', $tables, true)) {
                    self::runMigrations($kernel, self::PRE_ORGANIZATION_MIGRATION);
                    $connection->close();
                    $connection = self::connection();
                    $tables = self::tables($connection);
                }

                if (in_array('local_accounts', $tables, true) && !self::hasBootstrapOwner($connection)) {
                    self::seedLegacyBootstrapOwner($connection);
                }
            }
        } finally {
            $connection->close();
        }

        self::runMigrations($kernel);
    }

    /** @return list<string> */
    private static function tables(Connection $connection): array
    {
        /** @var list<string> $tables */
        $tables = $connection->fetchFirstColumn(
            "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND tablename NOT IN ('doctrine_migration_versions', 'account_role_bootstrap_lock')",
        );

        return $tables;
    }

    private static function migrationApplied(Connection $connection, string $version): bool
    {
        if (!$connection->createSchemaManager()->tablesExist(['doctrine_migration_versions'])) {
            return false;
        }

        return $connection->fetchOne(
            'SELECT 1 FROM doctrine_migration_versions WHERE version = :version',
            ['version' => $version],
        ) !== false;
    }

    private static function hasBootstrapOwner(Connection $connection): bool
    {
        return self::databaseInteger($connection->fetchOne(
            "SELECT COUNT(*) FROM local_accounts WHERE roles::jsonb @> '[\"ROLE_SUPER_ADMIN\"]'::jsonb",
        )) > 0;
    }

    private static function runMigrations(KernelInterface $kernel, ?string $version = null): void
    {
        $arguments = ['--no-interaction' => true];
        if ($version !== null) {
            $arguments['version'] = $version;
        }

        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        if ($migrations->execute($arguments) !== Command::SUCCESS) {
            throw new \RuntimeException('Could not migrate the PostgreSQL test database. '.$migrations->getDisplay());
        }
    }

    private static function connection(): Connection
    {
        $databaseUrl = $_SERVER['DATABASE_URL'] ?? $_ENV['DATABASE_URL'] ?? getenv('DATABASE_URL');
        if (!is_string($databaseUrl) || $databaseUrl === '') {
            throw new \RuntimeException('A PostgreSQL test DATABASE_URL is required.');
        }

        $url = parse_url($databaseUrl);
        if (!is_array($url)) {
            throw new \RuntimeException('The PostgreSQL test DATABASE_URL is invalid.');
        }

        return DriverManager::getConnection([
            'driver' => 'pdo_pgsql',
            'host' => $url['host'] ?? '127.0.0.1',
            'port' => $url['port'] ?? 5432,
            'user' => rawurldecode($url['user'] ?? ''),
            'password' => rawurldecode($url['pass'] ?? ''),
            'dbname' => rawurldecode(ltrim($url['path'] ?? '', '/')),
            'serverVersion' => '16',
            'charset' => 'utf8',
        ]);
    }

    private static function seedDefaultOrganization(Connection $connection): void
    {
        $connection->beginTransaction();
        try {
            $organizationId = self::databaseInteger($connection->fetchOne("SELECT nextval(pg_get_serial_sequence('organizations', 'id'))"));
            $accountId = self::databaseInteger($connection->fetchOne(
                <<<'SQL'
                INSERT INTO local_accounts (email, given_name, family_name, subject_id, created_at, workflow_state, roles, organization_id)
                VALUES ('test-organization-owner@example.test', 'Test', 'Organization', 'test-organization-owner-fixture', CURRENT_TIMESTAMP, 'active', '[]', :organizationId)
                RETURNING id
                SQL,
                ['organizationId' => $organizationId],
            ));
            $connection->executeStatement(
                <<<'SQL'
                INSERT INTO organizations (id, name, owner_account_id, is_default)
                VALUES (:organizationId, 'Test Organization', :accountId, TRUE)
                SQL,
                ['organizationId' => $organizationId, 'accountId' => $accountId],
            );
            $connection->commit();
        } finally {
            if ($connection->isTransactionActive()) {
                $connection->rollBack();
            }
        }
    }

    private static function seedLegacyBootstrapOwner(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            INSERT INTO local_accounts (email, given_name, family_name, subject_id, created_at, workflow_state, roles)
            VALUES ('test-bootstrap-owner@example.test', 'Test', 'Bootstrap', 'test-bootstrap-owner-fixture', CURRENT_TIMESTAMP, 'active', '["ROLE_SUPER_ADMIN"]')
            SQL);
    }

    private static function seedScopePolicySnapshots(Connection $connection): void
    {
        $connection->executeStatement(<<<'SQL'
            INSERT INTO api_scope_policy_snapshots
                (scope_id, application_key, scope_namespace, audience, action, enabled, grants, operation_ids, display_name, description, registry_version)
            VALUES
                ('appA.users.ALL', 'app_a', 'appA', 'https://api.app-a.example', 'ALL', TRUE, '["authorization_code", "client_credentials"]', '["users.READ", "users.CREATE"]', 'Application A API', 'Read and create users.', 1),
                ('appA.users.READ', 'app_a', 'appA', 'https://api.app-a.example', 'READ', TRUE, '["authorization_code", "client_credentials"]', '["users.READ"]', 'Application A API', 'Read users.', 1),
                ('appA.users.CREATE', 'app_a', 'appA', 'https://api.app-a.example', 'CREATE', TRUE, '["authorization_code", "client_credentials"]', '["users.CREATE"]', 'Application A API', 'Create users.', 1),
                ('appB.orders.READ', 'app_b', 'appB', 'https://api.app-b.example', 'READ', TRUE, '["authorization_code", "client_credentials"]', '["orders.READ"]', 'Application B API', 'Read orders.', 1)
            SQL);
    }

    /** @param mixed $value PostgreSQL integer columns may be returned as numeric strings. */
    private static function databaseInteger(mixed $value): int
    {
        $integer = filter_var($value, FILTER_VALIDATE_INT);
        if (!is_int($integer)) {
            throw new \UnexpectedValueException('PostgreSQL returned an invalid integer value.');
        }

        return $integer;
    }
}
