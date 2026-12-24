<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261223130000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Track local account security versions on authenticated sessions';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE account_sessions ADD security_version INT DEFAULT NULL');
        $this->addSql('UPDATE account_sessions tracked SET security_version = account.security_version FROM local_accounts account WHERE tracked.account_id = account.id');
        $this->addSql('ALTER TABLE account_sessions ALTER COLUMN security_version SET NOT NULL');
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('UPDATE account_sessions SET revoked_at = CURRENT_TIMESTAMP WHERE revoked_at IS NULL');
        $this->addSql('ALTER TABLE account_sessions DROP COLUMN security_version');
    }
}
