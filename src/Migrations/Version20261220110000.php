<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261220110000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Allow OIDC clients without redirect URIs';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !($this->platform instanceof PostgreSQLPlatform),
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE registered_oidc_clients ALTER COLUMN redirect_uris DROP NOT NULL');
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !($this->platform instanceof PostgreSQLPlatform),
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->abortIf(
            $this->connection->fetchOne('SELECT 1 FROM registered_oidc_clients WHERE redirect_uris IS NULL LIMIT 1') !== false,
            'Cannot restore NOT NULL on registered_oidc_clients.redirect_uris while null redirect lists exist.',
        );
        $this->addSql('ALTER TABLE registered_oidc_clients ALTER COLUMN redirect_uris SET NOT NULL');
    }
}