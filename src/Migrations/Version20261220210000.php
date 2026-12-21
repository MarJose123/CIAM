<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261220210000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Add a singleton row to serialize superadministrator bootstrap';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !($this->platform instanceof PostgreSQLPlatform),
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('CREATE TABLE account_role_bootstrap_lock (id INT NOT NULL, PRIMARY KEY(id), CONSTRAINT chk_account_role_bootstrap_lock_singleton CHECK (id = 1))');
        $this->addSql('INSERT INTO account_role_bootstrap_lock (id) VALUES (1)');
    }

    public function down(Schema $schema): void
    {
        $this->addSql('DROP TABLE account_role_bootstrap_lock');
    }
}