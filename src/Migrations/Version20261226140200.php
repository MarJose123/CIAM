<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261226140200 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Separate organization-owned and first-party OIDC clients and register API resources';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE registered_oidc_clients ADD organization_id INT DEFAULT NULL');
        $this->addSql('ALTER TABLE registered_oidc_clients ADD client_purpose VARCHAR(24) DEFAULT NULL');
        $this->addSql('ALTER TABLE registered_oidc_clients ADD client_type VARCHAR(16) DEFAULT NULL');
        $this->addSql('ALTER TABLE registered_oidc_clients ADD pkce_required BOOLEAN DEFAULT FALSE NOT NULL');
        $this->addSql('ALTER TABLE registered_oidc_clients ADD token_endpoint_auth_method VARCHAR(32) DEFAULT NULL');

        $this->addSql('UPDATE oauth2_refresh_token SET revoked = TRUE');
        $this->addSql('UPDATE oauth2_access_token SET revoked = TRUE');
        $this->addSql('UPDATE oauth2_authorization_code SET revoked = TRUE');
        $this->addSql(<<<'SQL'
            UPDATE registered_oidc_clients
            SET organization_id = NULL,
                client_purpose = 'consumer_api',
                client_type = CASE WHEN secret IS NULL OR secret = '' THEN 'public' ELSE 'confidential' END,
                pkce_required = (grants LIKE '%authorization_code%'),
                token_endpoint_auth_method = CASE WHEN secret IS NULL OR secret = '' THEN 'none' ELSE 'client_secret_basic' END,
                secret = CASE WHEN secret = '' THEN NULL ELSE secret END,
                active = FALSE
            SQL);

        $this->addSql('ALTER TABLE registered_oidc_clients ALTER COLUMN client_purpose SET NOT NULL');
        $this->addSql('ALTER TABLE registered_oidc_clients ALTER COLUMN client_type SET NOT NULL');
        $this->addSql('ALTER TABLE registered_oidc_clients ALTER COLUMN token_endpoint_auth_method SET NOT NULL');
        $this->addSql('ALTER TABLE registered_oidc_clients ALTER COLUMN pkce_required DROP DEFAULT');
        $this->addSql('ALTER TABLE registered_oidc_clients ADD CONSTRAINT fk_registered_oidc_client_organization FOREIGN KEY (organization_id) REFERENCES organizations (id) ON DELETE RESTRICT');
        $this->addSql("ALTER TABLE registered_oidc_clients ADD CONSTRAINT chk_registered_oidc_client_purpose CHECK (client_purpose IN ('consumer_api', 'first_party_web'))");
        $this->addSql("ALTER TABLE registered_oidc_clients ADD CONSTRAINT chk_registered_oidc_client_type CHECK (client_type IN ('public', 'confidential'))");
        $this->addSql("ALTER TABLE registered_oidc_clients ADD CONSTRAINT chk_registered_oidc_client_ownership CHECK ((client_purpose = 'consumer_api' AND (organization_id IS NOT NULL OR active = FALSE)) OR (client_purpose = 'first_party_web' AND organization_id IS NULL))");
        $this->addSql("ALTER TABLE registered_oidc_clients ADD CONSTRAINT chk_registered_oidc_client_authentication CHECK ((client_type = 'public' AND secret IS NULL AND token_endpoint_auth_method = 'none') OR (client_type = 'confidential' AND secret IS NOT NULL AND token_endpoint_auth_method = 'client_secret_basic'))");
        $this->addSql('CREATE INDEX idx_registered_oidc_client_org_active ON registered_oidc_clients (organization_id, active)');
        $this->addSql(<<<'SQL'
            CREATE TABLE IF NOT EXISTS oidc_consent_generations (
                account_id INT NOT NULL,
                client_id VARCHAR(255) NOT NULL,
                generation BIGINT NOT NULL,
                updated_at TIMESTAMP(0) WITH TIME ZONE NOT NULL,
                PRIMARY KEY (account_id, client_id),
                CONSTRAINT fk_oidc_consent_generation_account FOREIGN KEY (account_id) REFERENCES local_accounts (id) ON DELETE CASCADE,
                CONSTRAINT chk_oidc_consent_generation_positive CHECK (generation > 0)
            )
            SQL);
        $this->addSql('CREATE INDEX IF NOT EXISTS idx_oidc_consent_generations_client ON oidc_consent_generations (client_id)');
        $this->addSql('ALTER TABLE oidc_consent_generations ADD CONSTRAINT fk_oidc_consent_generation_client FOREIGN KEY (client_id) REFERENCES registered_oidc_clients (identifier) ON DELETE CASCADE');

        $this->addSql(<<<'SQL'
            CREATE TABLE resource_applications (
                app_key VARCHAR(64) NOT NULL,
                enabled BOOLEAN NOT NULL DEFAULT FALSE,
                catalog_version INT NOT NULL,
                created_at TIMESTAMP(0) WITH TIME ZONE NOT NULL,
                updated_at TIMESTAMP(0) WITH TIME ZONE NOT NULL,
                PRIMARY KEY (app_key),
                CONSTRAINT chk_resource_app_catalog_version CHECK (catalog_version > 0)
            )
            SQL);
        $this->addSql('CREATE INDEX idx_resource_applications_enabled ON resource_applications (enabled)');
        $this->addSql(<<<'SQL'
            CREATE TABLE resource_server_credentials (
                id INT GENERATED BY DEFAULT AS IDENTITY NOT NULL,
                app_key VARCHAR(64) NOT NULL,
                identifier VARCHAR(64) NOT NULL,
                secret_hash VARCHAR(255) NOT NULL,
                status VARCHAR(16) NOT NULL,
                rotated_at TIMESTAMP(0) WITH TIME ZONE NOT NULL,
                expires_at TIMESTAMP(0) WITH TIME ZONE DEFAULT NULL,
                revoked_at TIMESTAMP(0) WITH TIME ZONE DEFAULT NULL,
                created_at TIMESTAMP(0) WITH TIME ZONE NOT NULL,
                PRIMARY KEY (id),
                CONSTRAINT fk_resource_server_credential_application FOREIGN KEY (app_key) REFERENCES resource_applications (app_key) ON DELETE RESTRICT,
                CONSTRAINT chk_resource_server_credential_status CHECK (status IN ('active', 'revoked'))
            )
            SQL);
        $this->addSql('CREATE UNIQUE INDEX uniq_resource_server_credential_identifier ON resource_server_credentials (identifier)');
        $this->addSql('CREATE INDEX idx_resource_server_credentials_resource_status ON resource_server_credentials (app_key, status)');
        $this->addSql("CREATE UNIQUE INDEX uniq_resource_server_credential_active_app ON resource_server_credentials (app_key) WHERE status = 'active'");

        $this->addSql('CREATE INDEX idx_oauth2_access_token_client_revoked_expiry ON oauth2_access_token (client, revoked, expiry)');
        $this->addSql('CREATE INDEX idx_oauth2_refresh_token_revoked_expiry ON oauth2_refresh_token (revoked, expiry)');
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql('ALTER TABLE oidc_consent_generations DROP CONSTRAINT fk_oidc_consent_generation_client');
        $this->addSql('DROP INDEX idx_oauth2_refresh_token_revoked_expiry');
        $this->addSql('DROP INDEX idx_oauth2_access_token_client_revoked_expiry');
        $this->addSql('DROP INDEX uniq_resource_server_credential_active_app');
        $this->addSql('DROP INDEX idx_resource_server_credentials_resource_status');
        $this->addSql('DROP INDEX uniq_resource_server_credential_identifier');
        $this->addSql('DROP TABLE resource_server_credentials');
        $this->addSql('DROP INDEX idx_resource_applications_enabled');
        $this->addSql('DROP TABLE resource_applications');
        $this->addSql('DROP INDEX idx_registered_oidc_client_org_active');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP CONSTRAINT chk_registered_oidc_client_authentication');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP CONSTRAINT chk_registered_oidc_client_ownership');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP CONSTRAINT chk_registered_oidc_client_type');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP CONSTRAINT chk_registered_oidc_client_purpose');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP CONSTRAINT fk_registered_oidc_client_organization');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP COLUMN token_endpoint_auth_method');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP COLUMN pkce_required');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP COLUMN client_type');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP COLUMN client_purpose');
        $this->addSql('ALTER TABLE registered_oidc_clients DROP COLUMN organization_id');
        // Keep consent generations as durable revocation epochs across an application rollback.
    }
}
