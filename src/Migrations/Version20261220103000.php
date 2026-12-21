<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261220103000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Add an optional local account display name';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !($this->platform instanceof PostgreSQLPlatform),
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE local_accounts ADD display_name VARCHAR(120) DEFAULT NULL');
    }

    public function down(Schema $schema): void
    {
        $this->addSql('ALTER TABLE local_accounts DROP COLUMN display_name');
    }
}