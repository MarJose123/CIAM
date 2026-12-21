<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261219211000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Track password recovery request order for queued deliveries';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !($this->platform instanceof PostgreSQLPlatform),
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE identity_tokens ADD issued_at BIGINT DEFAULT NULL');
        $this->addSql('CREATE INDEX idx_identity_tokens_account_purpose_issued_at ON identity_tokens (account_id, purpose, issued_at)');
    }

    public function down(Schema $schema): void
    {
        $this->addSql('DROP INDEX idx_identity_tokens_account_purpose_issued_at');
        $this->addSql('ALTER TABLE identity_tokens DROP COLUMN issued_at');
    }
}