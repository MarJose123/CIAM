<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261223114900 extends AbstractMigration
{
    private const DEFAULT_PREFERENCES = '{"show_email_in_menu": true, "show_profile_photo": true}';

    public function getDescription(): string
    {
        return 'Add account profile photo, pending email, and portal preferences';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE local_accounts ADD pending_email VARCHAR(254) DEFAULT NULL');
        $this->addSql('ALTER TABLE local_accounts ADD profile_photo_key VARCHAR(64) DEFAULT NULL');
        $this->addSql(sprintf("ALTER TABLE local_accounts ADD preferences JSON NOT NULL DEFAULT '%s'", self::DEFAULT_PREFERENCES));
        $this->addSql('CREATE UNIQUE INDEX uniq_local_accounts_pending_email ON local_accounts (pending_email)');
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $accountDataCount = $this->connection->fetchOne(sprintf(
            "SELECT COUNT(*) FROM local_accounts WHERE pending_email IS NOT NULL OR profile_photo_key IS NOT NULL OR preferences::jsonb <> '%s'::jsonb",
            self::DEFAULT_PREFERENCES,
        ));
        $accountDataCount = filter_var($accountDataCount, FILTER_VALIDATE_INT);

        $this->abortIf(
            !is_int($accountDataCount) || $accountDataCount !== 0,
            'Cannot roll back profile settings while pending contacts, profile photos, or changed preferences exist.',
        );

        $this->addSql('DROP INDEX uniq_local_accounts_pending_email');
        $this->addSql('ALTER TABLE local_accounts DROP COLUMN preferences');
        $this->addSql('ALTER TABLE local_accounts DROP COLUMN profile_photo_key');
        $this->addSql('ALTER TABLE local_accounts DROP COLUMN pending_email');
    }
}
