<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261223150000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Track verification of primary account email addresses';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE local_accounts ADD email_verified_at TIMESTAMP(0) WITHOUT TIME ZONE DEFAULT NULL');
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );
        $this->abortIf(
            $this->countVerifiedAccounts() > 0,
            'Cannot roll back persisted primary-email verification evidence.',
        );

        $this->addSql('ALTER TABLE local_accounts DROP COLUMN email_verified_at');
    }

    private function countVerifiedAccounts(): int
    {
        $count = filter_var(
            $this->connection->fetchOne('SELECT COUNT(*) FROM local_accounts WHERE email_verified_at IS NOT NULL'),
            FILTER_VALIDATE_INT,
        );

        return is_int($count) ? $count : PHP_INT_MAX;
    }
}
