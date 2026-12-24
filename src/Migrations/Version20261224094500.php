<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261224094500 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Remove organization attribution from legacy pending signup evidence';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql(<<<'SQL'
            UPDATE identity_audit_events AS event
            SET organization_id = NULL
            FROM local_accounts AS account
            WHERE event.account_id = account.id
                AND account.workflow_state = 'pending_verification'
            SQL);
        $this->addSql(<<<'SQL'
            UPDATE account_legal_consents AS consent
            SET organization_id = NULL
            FROM local_accounts AS account
            WHERE consent.account_id = account.id
                AND account.workflow_state = 'pending_verification'
            SQL);
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql(<<<'SQL'
            UPDATE identity_audit_events AS event
            SET organization_id = account.organization_id
            FROM local_accounts AS account
            WHERE event.account_id = account.id
                AND account.workflow_state = 'pending_verification'
                AND account.organization_id IS NOT NULL
                AND event.organization_id IS NULL
            SQL);
        $this->addSql(<<<'SQL'
            UPDATE account_legal_consents AS consent
            SET organization_id = account.organization_id
            FROM local_accounts AS account
            WHERE consent.account_id = account.id
                AND account.workflow_state = 'pending_verification'
                AND account.organization_id IS NOT NULL
                AND consent.organization_id IS NULL
            SQL);
    }
}
