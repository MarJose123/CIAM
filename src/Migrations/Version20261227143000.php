<?php

declare(strict_types=1);

namespace App\Migrations;

use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261227143000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Persist immutable API scope policy snapshots and retire removed scope IDs';
    }

    public function up(Schema $schema): void
    {
        $this->abortIf(
            !$this->platform instanceof PostgreSQLPlatform,
            sprintf('This migration only supports PostgreSQL, not %s.', $this->platform::class),
        );

        $this->addSql(<<<'SQL'
            CREATE TABLE api_scope_policy_snapshots (
                scope_id TEXT NOT NULL,
                application_key TEXT NOT NULL,
                scope_namespace TEXT NOT NULL,
                audience TEXT NOT NULL,
                action VARCHAR(16) NOT NULL,
                enabled BOOLEAN NOT NULL,
                grants JSON NOT NULL,
                operation_ids JSON NOT NULL,
                display_name TEXT NOT NULL,
                description TEXT NOT NULL,
                registry_version INT NOT NULL,
                retired_at TIMESTAMP(0) WITH TIME ZONE DEFAULT NULL,
                PRIMARY KEY (scope_id),
                CONSTRAINT chk_api_scope_policy_snapshot_version CHECK (registry_version > 0),
                CONSTRAINT chk_api_scope_policy_snapshot_grants CHECK (json_typeof(grants) = 'array'),
                CONSTRAINT chk_api_scope_policy_snapshot_operations CHECK (json_typeof(operation_ids) = 'array')
            )
            SQL);

        $this->addSql(<<<'SQL'
            INSERT INTO api_scope_policy_snapshots
                (scope_id, application_key, scope_namespace, audience, action, enabled, grants, operation_ids, display_name, description, registry_version)
            VALUES
                ('appA.users.ALL', 'app_a', 'appA', 'https://api.app-a.example', 'ALL', TRUE, '["authorization_code", "client_credentials"]', '["users.READ", "users.CREATE"]', 'Application A API', 'Read and create users.', 1),
                ('appA.users.READ', 'app_a', 'appA', 'https://api.app-a.example', 'READ', TRUE, '["authorization_code", "client_credentials"]', '["users.READ"]', 'Application A API', 'Read users.', 1),
                ('appA.users.CREATE', 'app_a', 'appA', 'https://api.app-a.example', 'CREATE', TRUE, '["authorization_code", "client_credentials"]', '["users.CREATE"]', 'Application A API', 'Create users.', 1),
                ('appB.orders.READ', 'app_b', 'appB', 'https://api.app-b.example', 'READ', TRUE, '["authorization_code", "client_credentials"]', '["orders.READ"]', 'Application B API', 'Read orders.', 1)
            SQL);
    }

    public function down(Schema $schema): void
    {
        $this->throwIrreversibleMigrationException(
            'Scope policy snapshots are immutable authorization history; dropping them would erase retired scope tombstones and permit scope ID reuse.',
        );
    }
}
