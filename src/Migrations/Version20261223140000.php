<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261223140000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Allow pending signups to wait for organization assignment';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE local_accounts ALTER COLUMN organization_id DROP NOT NULL');
        $this->addSql('ALTER TABLE account_legal_consents ALTER COLUMN organization_id DROP NOT NULL');
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->abortIf(
            $this->countRows('SELECT COUNT(*) FROM local_accounts WHERE organization_id IS NULL') > 0
                || $this->countRows('SELECT COUNT(*) FROM account_legal_consents WHERE organization_id IS NULL') > 0,
            'Cannot require organization membership while pending signups have no organization.',
        );

        $this->addSql('ALTER TABLE account_legal_consents ALTER COLUMN organization_id SET NOT NULL');
        $this->addSql('ALTER TABLE local_accounts ALTER COLUMN organization_id SET NOT NULL');
    }

    private function countRows(string $query): int
    {
        $count = filter_var($this->connection->fetchOne($query), FILTER_VALIDATE_INT);

        return is_int($count) ? $count : PHP_INT_MAX;
    }
}
