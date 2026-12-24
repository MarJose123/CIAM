<?php

declare(strict_types=1);

namespace App\Tests\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261222215900 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Seed a disposable named active superadministrator before organization migration tests';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This test migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $superAdminCount = filter_var($this->connection->fetchOne(<<<'SQL'
            SELECT COUNT(*)
            FROM local_accounts
            WHERE roles::jsonb @> '["ROLE_SUPER_ADMIN"]'::jsonb
            SQL), FILTER_VALIDATE_INT);

        if (!is_int($superAdminCount)) {
            throw new \UnexpectedValueException('PostgreSQL returned an invalid ROLE_SUPER_ADMIN count.');
        }

        if ($superAdminCount === 0) {
            $this->addSql(<<<'SQL'
                INSERT INTO local_accounts (email, given_name, family_name, subject_id, created_at, workflow_state, roles)
                VALUES ('organization-migration-owner@example.test', 'Migration', 'Fixture', 'organization-migration-owner-fixture', CURRENT_TIMESTAMP, 'active', '["ROLE_SUPER_ADMIN"]')
                SQL);
        }
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This test migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql("DELETE FROM local_accounts WHERE subject_id = 'organization-migration-owner-fixture'");
    }
}
