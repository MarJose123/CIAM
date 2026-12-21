<?php

declare(strict_types=1);

namespace App\Tests\Support;

use Doctrine\DBAL\DriverManager;

final class PostgreSqlDatabaseCleaner
{
    public static function clean(): void
    {
        $databaseUrl = $_SERVER['DATABASE_URL'] ?? $_ENV['DATABASE_URL'] ?? getenv('DATABASE_URL');
        if (!is_string($databaseUrl) || $databaseUrl === '') {
            throw new \RuntimeException('A PostgreSQL test DATABASE_URL is required.');
        }

        $url = parse_url($databaseUrl);
        if (!is_array($url)) {
            throw new \RuntimeException('The PostgreSQL test DATABASE_URL is invalid.');
        }

        $connection = DriverManager::getConnection([
            'driver' => 'pdo_pgsql',
            'host' => $url['host'] ?? '127.0.0.1',
            'port' => $url['port'] ?? 5432,
            'user' => rawurldecode($url['user'] ?? ''),
            'password' => rawurldecode($url['pass'] ?? ''),
            'dbname' => rawurldecode(ltrim($url['path'] ?? '', '/')),
            'serverVersion' => '16',
            'charset' => 'utf8',
        ]);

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
        } finally {
            $connection->close();
        }
    }
}