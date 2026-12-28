<?php

declare(strict_types=1);

namespace App\Tests\Integration\Persistence;

use App\Migrations\Version20261226140200;
use App\Oidc\OidcConsentGenerationStore;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

final class RegisteredOidcClientMigrationTest extends KernelTestCase
{
    public function testLegacyUnknownOwnerClientsAndTheirTokensStayRevokedAfterRollback(): void
    {
        self::bootKernel();
        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $parameters = $entityManager->getConnection()->getParams();
        $databaseName = $parameters['dbname'] ?? null;
        self::assertIsString($databaseName);
        self::assertStringEndsWith('_test', $databaseName, 'The migration test must use the isolated _test database.');

        $connection = DriverManager::getConnection($parameters);
        self::assertInstanceOf(Connection::class, $connection);
        $schema = 'ciam_migration_'.bin2hex(random_bytes(6));
        $connection->executeStatement(sprintf('CREATE SCHEMA "%s"', $schema));
        $connection->executeStatement(sprintf('SET search_path TO "%s"', $schema));

        try {
            $this->createLegacySchema($connection);
            $this->insertLegacyRecords($connection);

            $migration = new Version20261226140200($connection, new NullLogger());
            $migration->up($connection->createSchemaManager()->introspectSchema());
            foreach ($migration->getSql() as $query) {
                $connection->executeStatement($query->getStatement());
            }

            $generations = new OidcConsentGenerationStore($connection);
            self::assertSame(0, $generations->currentGeneration(1, 'unknown-public'));
            self::assertSame(1, $generations->increment(1, 'unknown-public'));
            self::assertSame(2, $generations->increment(1, 'unknown-public'));
            self::assertSame(0, $generations->currentGeneration(1, 'unknown-confidential'));
            self::assertSame(1, $generations->increment(1, 'unknown-confidential'));
            self::assertSame(0, $generations->currentGeneration(2, 'unknown-public'));
            self::assertSame(1, $generations->increment(2, 'unknown-public'));

            self::assertSame('consumer_api', $connection->fetchOne("SELECT client_purpose FROM registered_oidc_clients WHERE identifier = 'unknown-public'"));
            self::assertSame('public', $connection->fetchOne("SELECT client_type FROM registered_oidc_clients WHERE identifier = 'unknown-public'"));
            self::assertSame(false, $connection->fetchOne("SELECT active FROM registered_oidc_clients WHERE identifier = 'unknown-public'"));
            self::assertSame('confidential', $connection->fetchOne("SELECT client_type FROM registered_oidc_clients WHERE identifier = 'unknown-confidential'"));
            self::assertSame(null, $connection->fetchOne("SELECT organization_id FROM registered_oidc_clients WHERE identifier = 'unknown-confidential'"));
            self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_access_token WHERE identifier = :identifier', ['identifier' => 'legacy-access']));
            self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_refresh_token WHERE identifier = :identifier', ['identifier' => 'legacy-refresh']));
            self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_refresh_token WHERE identifier = :identifier', ['identifier' => 'orphan-refresh']));
            self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_authorization_code WHERE identifier = :identifier', ['identifier' => 'legacy-code']));

            $rollback = new Version20261226140200($connection, new NullLogger());
            $rollback->down($connection->createSchemaManager()->introspectSchema());
            foreach ($rollback->getSql() as $query) {
                $connection->executeStatement($query->getStatement());
            }

            self::assertSame(false, $connection->fetchOne("SELECT active FROM registered_oidc_clients WHERE identifier = 'unknown-public'"));
            self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_access_token WHERE identifier = :identifier', ['identifier' => 'legacy-access']));
            self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_refresh_token WHERE identifier = :identifier', ['identifier' => 'legacy-refresh']));
            self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_refresh_token WHERE identifier = :identifier', ['identifier' => 'orphan-refresh']));
            self::assertTrue((bool) $connection->fetchOne('SELECT revoked FROM oauth2_authorization_code WHERE identifier = :identifier', ['identifier' => 'legacy-code']));
            self::assertFalse($connection->createSchemaManager()->tablesExist(['resource_applications', 'resource_server_credentials']));
            self::assertTrue($connection->createSchemaManager()->tablesExist(['oidc_consent_generations']));
            self::assertSame(2, $generations->currentGeneration(1, 'unknown-public'));
            self::assertSame(1, $generations->currentGeneration(1, 'unknown-confidential'));
            self::assertSame(1, $generations->currentGeneration(2, 'unknown-public'));
        } finally {
            $connection->executeStatement(sprintf('DROP SCHEMA "%s" CASCADE', $schema));
            $connection->close();
        }
    }

    private function createLegacySchema(Connection $connection): void
    {
        $connection->executeStatement('CREATE TABLE organizations (id INT PRIMARY KEY)');
        $connection->executeStatement('CREATE TABLE local_accounts (id INT PRIMARY KEY)');
        $connection->executeStatement('CREATE TABLE registered_oidc_clients (identifier VARCHAR(255) PRIMARY KEY, secret VARCHAR(128), active BOOLEAN NOT NULL, grants TEXT NOT NULL)');
        $connection->executeStatement('CREATE TABLE oauth2_access_token (identifier VARCHAR(80) PRIMARY KEY, expiry TIMESTAMP NOT NULL, user_identifier VARCHAR(255), client VARCHAR(255) NOT NULL, scopes TEXT NOT NULL, revoked BOOLEAN NOT NULL)');
        $connection->executeStatement('CREATE TABLE oauth2_refresh_token (identifier VARCHAR(80) PRIMARY KEY, expiry TIMESTAMP NOT NULL, revoked BOOLEAN NOT NULL, access_token VARCHAR(80) DEFAULT NULL)');
        $connection->executeStatement('CREATE TABLE oauth2_authorization_code (identifier VARCHAR(80) PRIMARY KEY, expiry TIMESTAMP NOT NULL, user_identifier VARCHAR(255) NOT NULL, client VARCHAR(255) NOT NULL, scopes TEXT NOT NULL, revoked BOOLEAN NOT NULL)');
    }

    private function insertLegacyRecords(Connection $connection): void
    {
        $expiry = (new \DateTimeImmutable('+1 day'))->format('Y-m-d H:i:s');
        $connection->insert('local_accounts', ['id' => 1]);
        $connection->insert('local_accounts', ['id' => 2]);
        $connection->insert('registered_oidc_clients', [
            'identifier' => 'unknown-public',
            'secret' => null,
            'active' => 'true',
            'grants' => 'authorization_code',
        ]);
        $connection->insert('registered_oidc_clients', [
            'identifier' => 'unknown-confidential',
            'secret' => '$2y$12$hash-only',
            'active' => 'true',
            'grants' => 'client_credentials',
        ]);
        $connection->insert('oauth2_access_token', [
            'identifier' => 'legacy-access',
            'expiry' => $expiry,
            'user_identifier' => 'legacy-subject',
            'client' => 'unknown-public',
            'scopes' => 'openid',
            'revoked' => 'false',
        ]);
        $connection->insert('oauth2_refresh_token', [
            'identifier' => 'legacy-refresh',
            'expiry' => $expiry,
            'revoked' => 'false',
            'access_token' => 'legacy-access',
        ]);
        $connection->insert('oauth2_refresh_token', [
            'identifier' => 'orphan-refresh',
            'expiry' => $expiry,
            'revoked' => 'false',
            'access_token' => null,
        ]);
        $connection->insert('oauth2_authorization_code', [
            'identifier' => 'legacy-code',
            'expiry' => $expiry,
            'user_identifier' => 'legacy-subject',
            'client' => 'unknown-public',
            'scopes' => 'openid',
            'revoked' => 'false',
        ]);
    }
}
