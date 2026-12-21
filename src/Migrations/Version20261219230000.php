<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;
use UnexpectedValueException;

final class Version20261219230000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Add stable OIDC subjects and extend registered clients for OAuth2 grants and scopes';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !($this->platform instanceof PostgreSQLPlatform),
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->connection->executeStatement("ALTER TABLE local_accounts ADD subject_id VARCHAR(64) DEFAULT '' NOT NULL");
        foreach ($this->connection->fetchFirstColumn('SELECT id FROM local_accounts') as $accountId) {
            $this->connection->update(
                'local_accounts',
                ['subject_id' => bin2hex(random_bytes(32))],
                ['id' => $accountId],
            );
        }
        $this->connection->executeStatement('CREATE UNIQUE INDEX uniq_local_accounts_subject_id ON local_accounts (subject_id)');

        $existingClients = $this->connection->fetchAllAssociative('SELECT client_id, name, redirect_uris, created_at FROM registered_oidc_clients');
        foreach ($existingClients as $client) {
            if (mb_strlen($this->stringValue($client, 'name')) > 128) {
                $this->abortIf(true, 'A registered client name exceeds the 128-character limit required by the OAuth2 provider.');
            }
        }

        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients DROP CONSTRAINT registered_oidc_clients_pkey');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients DROP COLUMN id');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients RENAME COLUMN client_id TO identifier');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ALTER COLUMN name TYPE VARCHAR(128)');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ALTER COLUMN redirect_uris TYPE TEXT USING redirect_uris::text');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ADD secret VARCHAR(128) DEFAULT NULL');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ADD grants TEXT DEFAULT NULL');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ADD scopes TEXT DEFAULT NULL');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ADD active BOOLEAN DEFAULT false NOT NULL');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ALTER COLUMN active DROP DEFAULT');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ADD allow_plain_text_pkce BOOLEAN DEFAULT false NOT NULL');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ADD CONSTRAINT registered_oidc_clients_pkey PRIMARY KEY (identifier)');
        $this->connection->executeStatement('DROP INDEX uniq_registered_oidc_clients_client_id');

        foreach ($existingClients as $client) {
            $this->connection->update(
                'registered_oidc_clients',
                [
                    'redirect_uris' => $this->decodeRedirectUris($this->stringValue($client, 'redirect_uris')),
                    'grants' => 'authorization_code',
                    'scopes' => 'openid email',
                    'active' => false,
                ],
                ['identifier' => $client['client_id']],
            );
        }

        $datetime = 'TIMESTAMP(0) WITHOUT TIME ZONE';
        $text = 'TEXT';

        $this->addSql(sprintf('CREATE TABLE oauth2_authorization_code (identifier CHAR(80) NOT NULL, expiry %s NOT NULL, user_identifier VARCHAR(128) DEFAULT NULL, scopes %s DEFAULT NULL, revoked BOOLEAN NOT NULL, client VARCHAR(255) NOT NULL, PRIMARY KEY (identifier), FOREIGN KEY (client) REFERENCES registered_oidc_clients (identifier) ON DELETE CASCADE)', $datetime, $text));
        $this->addSql('CREATE INDEX IDX_509FEF5FC7440455 ON oauth2_authorization_code (client)');
        $this->addSql(sprintf('CREATE TABLE oauth2_access_token (identifier CHAR(80) NOT NULL, expiry %s NOT NULL, user_identifier VARCHAR(128) DEFAULT NULL, scopes %s DEFAULT NULL, revoked BOOLEAN NOT NULL, client VARCHAR(255) NOT NULL, PRIMARY KEY (identifier), FOREIGN KEY (client) REFERENCES registered_oidc_clients (identifier) ON DELETE CASCADE)', $datetime, $text));
        $this->addSql('CREATE INDEX IDX_454D9673C7440455 ON oauth2_access_token (client)');
        $this->addSql(sprintf('CREATE TABLE oauth2_refresh_token (identifier CHAR(80) NOT NULL, expiry %s NOT NULL, revoked BOOLEAN NOT NULL, access_token CHAR(80) DEFAULT NULL, PRIMARY KEY (identifier), FOREIGN KEY (access_token) REFERENCES oauth2_access_token (identifier) ON DELETE SET NULL)', $datetime));
        $this->addSql('CREATE INDEX IDX_4DD90732B6A2DD68 ON oauth2_refresh_token (access_token)');
        $this->addSql(sprintf('CREATE TABLE openid_connect_relying_party (identifier CHAR(80) NOT NULL, post_logout_redirect_uris %s DEFAULT NULL, client VARCHAR(255) NOT NULL, PRIMARY KEY (identifier), FOREIGN KEY (client) REFERENCES registered_oidc_clients (identifier) ON DELETE CASCADE)', $text));
        $this->addSql('CREATE INDEX IDX_B8DD7972C7440455 ON openid_connect_relying_party (client)');
    }

    public function down(Schema $schema): void
    {
        $this->abortIf(
            $this->connection->fetchOne('SELECT 1 FROM registered_oidc_clients WHERE active = true OR secret IS NOT NULL LIMIT 1') !== false,
            'Deactivate and remove client secrets before reverting the OIDC persistence migration.',
        );
        $this->abortIf(
            $this->connection->fetchOne('SELECT 1 FROM oauth2_access_token LIMIT 1') !== false
                || $this->connection->fetchOne('SELECT 1 FROM oauth2_authorization_code LIMIT 1') !== false
                || $this->connection->fetchOne('SELECT 1 FROM oauth2_refresh_token LIMIT 1') !== false,
            'Revoke and remove OAuth2 credentials before reverting the OIDC persistence migration.',
        );

        foreach (['openid_connect_relying_party', 'oauth2_refresh_token', 'oauth2_access_token', 'oauth2_authorization_code'] as $table) {
            $this->connection->executeStatement(sprintf('DROP TABLE %s', $table));
        }

        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients DROP CONSTRAINT registered_oidc_clients_pkey');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients RENAME COLUMN identifier TO client_id');
        $this->connection->executeStatement("ALTER TABLE registered_oidc_clients ALTER COLUMN redirect_uris TYPE JSON USING CASE WHEN btrim(redirect_uris) = '' THEN '[]'::json ELSE to_jsonb(string_to_array(btrim(redirect_uris), ' '))::json END");
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ALTER COLUMN name TYPE VARCHAR(255)');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ADD id INT GENERATED BY DEFAULT AS IDENTITY');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients ADD CONSTRAINT registered_oidc_clients_pkey PRIMARY KEY (id)');
        $this->connection->executeStatement('CREATE UNIQUE INDEX uniq_registered_oidc_clients_client_id ON registered_oidc_clients (client_id)');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients DROP COLUMN allow_plain_text_pkce');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients DROP COLUMN active');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients DROP COLUMN scopes');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients DROP COLUMN grants');
        $this->connection->executeStatement('ALTER TABLE registered_oidc_clients DROP COLUMN secret');
        $this->connection->executeStatement('DROP INDEX uniq_local_accounts_subject_id');
        $this->connection->executeStatement('ALTER TABLE local_accounts DROP COLUMN subject_id');
    }

    private function decodeRedirectUris(string $json): string
    {
        $redirectUris = json_decode($json, true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($redirectUris) || !array_is_list($redirectUris)) {
            throw new UnexpectedValueException('A registered client has invalid redirect URI data.');
        }

        foreach ($redirectUris as $redirectUri) {
            if (!is_string($redirectUri)) {
                throw new UnexpectedValueException('A registered client has invalid redirect URI data.');
            }
        }

        return implode(' ', $redirectUris);
    }

    /** @param array<string, mixed> $row */
    private function stringValue(array $row, string $column): string
    {
        $value = $row[$column] ?? null;
        if (!is_string($value)) {
            throw new UnexpectedValueException(sprintf('The registered OIDC client %s value is invalid.', $column));
        }

        return $value;
    }
}