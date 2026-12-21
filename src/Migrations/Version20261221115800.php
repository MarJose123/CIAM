<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261221115800 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Store structured local-account names and versioned legal consent';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !($this->platform instanceof PostgreSQLPlatform),
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE local_accounts ADD given_name VARCHAR(120) DEFAULT NULL');
        $this->addSql('ALTER TABLE local_accounts ADD family_name VARCHAR(120) DEFAULT NULL');
        $this->addSql('ALTER TABLE local_accounts ADD CONSTRAINT chk_local_accounts_given_name_nonblank CHECK (given_name IS NULL OR btrim(given_name) <> \'\')');
        $this->addSql('ALTER TABLE local_accounts ADD CONSTRAINT chk_local_accounts_family_name_nonblank CHECK (family_name IS NULL OR btrim(family_name) <> \'\')');
        $this->addSql('CREATE TABLE account_legal_consents (account_id INT NOT NULL, terms_policy_identifier VARCHAR(120) NOT NULL, terms_policy_version VARCHAR(80) NOT NULL, terms_accepted_at TIMESTAMPTZ NOT NULL, privacy_policy_identifier VARCHAR(120) NOT NULL, privacy_policy_version VARCHAR(80) NOT NULL, privacy_accepted_at TIMESTAMPTZ NOT NULL, PRIMARY KEY(account_id), CONSTRAINT chk_account_legal_consents_terms_nonblank CHECK (btrim(terms_policy_identifier) <> \'\' AND btrim(terms_policy_version) <> \'\'), CONSTRAINT chk_account_legal_consents_privacy_nonblank CHECK (btrim(privacy_policy_identifier) <> \'\' AND btrim(privacy_policy_version) <> \'\'))');
        $this->addSql('ALTER TABLE account_legal_consents ADD CONSTRAINT fk_account_legal_consents_account FOREIGN KEY (account_id) REFERENCES local_accounts (id) ON DELETE CASCADE NOT DEFERRABLE INITIALLY IMMEDIATE');
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !($this->platform instanceof PostgreSQLPlatform),
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('DROP TABLE account_legal_consents');
        $this->addSql('ALTER TABLE local_accounts DROP CONSTRAINT chk_local_accounts_given_name_nonblank');
        $this->addSql('ALTER TABLE local_accounts DROP CONSTRAINT chk_local_accounts_family_name_nonblank');
        $this->addSql('ALTER TABLE local_accounts DROP COLUMN given_name');
        $this->addSql('ALTER TABLE local_accounts DROP COLUMN family_name');
    }
}