<?php

declare(strict_types=1);

namespace App\Tests\Unit\Migrations;

use App\Tests\Migrations\Version20261222215900;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\AbstractSchemaManager;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\Query\Query;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

final class TestBootstrapMigrationTest extends TestCase
{
    public function testSeedsFallbackWhenNoSuperAdministratorExists(): void
    {
        $migration = $this->migrationWithAccountCount('0');
        $migration->up(new Schema());

        $queries = $migration->getSql();
        self::assertCount(1, $queries);
        $query = $queries[0] ?? null;
        self::assertInstanceOf(Query::class, $query);
        self::assertStringContainsString('organization-migration-owner-fixture', $query->getStatement());
    }

    /** @param '1'|'2' $accountCount */
    #[DataProvider('existingSuperAdministrators')]
    public function testSkipsFallbackWhenAnySuperAdministratorExists(string $accountCount): void
    {
        $migration = $this->migrationWithAccountCount($accountCount);
        $migration->up(new Schema());

        self::assertSame([], $migration->getSql());
    }

    /** @return iterable<string, array{'1'|'2'}> */
    public static function existingSuperAdministrators(): iterable
    {
        yield 'inactive role-bearing account' => ['1'];
        yield 'ambiguous role-bearing accounts' => ['2'];
    }

    /** @param '0'|'1'|'2' $accountCount */
    private function migrationWithAccountCount(string $accountCount): Version20261222215900
    {
        $connection = $this->createStub(Connection::class);
        $connection->method('createSchemaManager')->willReturn($this->createStub(AbstractSchemaManager::class));
        $connection->method('getDatabasePlatform')->willReturn(new PostgreSQLPlatform());
        $connection->method('fetchOne')->willReturnCallback(
            static function (string $query) use ($accountCount): string {
                if (!str_contains($query, "roles::jsonb @> '[\"ROLE_SUPER_ADMIN\"]'::jsonb")
                    || str_contains($query, 'workflow_state')
                ) {
                    throw new \UnexpectedValueException('The fallback check must count every role-bearing account.');
                }

                return $accountCount;
            },
        );

        return new Version20261222215900($connection, new NullLogger());
    }
}
