<?php

declare(strict_types=1);

namespace App\Tests\Integration\Persistence;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Entity\RegisteredOidcClient;
use App\Entity\RegisteredOidcClientPurpose;
use App\Migrations\Version20261219230000;
use App\Migrations\Version20261220104000;
use App\Migrations\Version20261220110000;
use App\Migrations\Version20261226140200;
use App\Repository\LocalAccountRepository;
use App\Repository\RegisteredOidcClientRepository;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\Migrations\Exception\AbortMigration;
use Doctrine\ORM\EntityManagerInterface;
use League\Bundle\OAuth2ServerBundle\ValueObject\Grant;
use League\Bundle\OAuth2ServerBundle\ValueObject\RedirectUri;
use League\Bundle\OAuth2ServerBundle\ValueObject\Scope;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

final class IdentityPersistenceTest extends KernelTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
    }

    public function testBootsAndPersistsIdentityRecords(): void
    {
        self::bootKernel();
        $kernel = self::$kernel;
        self::assertNotNull($kernel);

        $application = new Application($kernel);
        $migrationCommand = new CommandTester($application->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrationCommand->execute(['--no-interaction' => true]));

        $container = static::getContainer();
        $entityManager = $container->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $accountRepository = $container->get(LocalAccountRepository::class);
        self::assertInstanceOf(LocalAccountRepository::class, $accountRepository);
        $clientRepository = $container->get(RegisteredOidcClientRepository::class);
        self::assertInstanceOf(RegisteredOidcClientRepository::class, $clientRepository);

        try {
            $account = new LocalAccount('alice@example.test');
            OrganizationAccountFixture::assignToDefault($entityManager, $account);
            $account->setRegistrationNames('Alice', 'Example');
            $client = new RegisteredOidcClient(
                name: 'Test client',
                identifier: 'test-client',
                secret: null,
            );
            $client->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $account->getOrganization());
            $client->setRedirectUris(new RedirectUri('https://client.example.test/callback'));
            $client->setGrants(new Grant('authorization_code'));
            $client->setScopes(new Scope('openid'), new Scope('email'));
            $client->setActive(true);

            $entityManager->persist($account);
            $entityManager->persist($client);
            $entityManager->flush();
            $entityManager->clear();

            $persistedAccount = $accountRepository->findByEmail('alice@example.test');
            $persistedClient = $clientRepository->findByClientId('test-client');

            self::assertNotNull($persistedAccount);
            self::assertSame('alice@example.test', $persistedAccount->getEmail());
            self::assertNotSame('alice@example.test', $persistedAccount->getSubjectId());
            self::assertSame('Alice', $persistedAccount->getGivenName());
            self::assertSame('Example', $persistedAccount->getFamilyName());
            self::assertSame('Alice Example', $persistedAccount->getDisplayName());
            self::assertNotNull($persistedClient);
            self::assertSame('test-client', $persistedClient->getClientId());
            self::assertSame(
                ['https://client.example.test/callback'],
                array_map(static fn (RedirectUri $uri): string => (string) $uri, $persistedClient->getRedirectUris()),
            );
            self::assertTrue($persistedClient->isActive());
        } finally {
            $entityManager->getConnection()->delete('registered_oidc_clients', ['identifier' => 'test-client']);
            $entityManager->getConnection()->delete('local_accounts', ['email' => 'alice@example.test']);
            $entityManager->close();
        }
    }

    public function testCanonicalizedEmailAddressesCannotBePersistedTwice(): void
    {
        self::bootKernel();
        $kernel = self::$kernel;
        self::assertNotNull($kernel);

        $migrationCommand = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrationCommand->execute(['--no-interaction' => true]));

        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);

        $email = 'duplicate-'.bin2hex(random_bytes(8)).'@example.test';
        $variant = " \t".strtoupper($email)." \t";

        try {
            $firstAccount = new LocalAccount($variant);
            $secondAccount = new LocalAccount($email);
            OrganizationAccountFixture::assignToDefault($entityManager, $firstAccount);

            self::assertSame($email, $firstAccount->getEmail());
            self::assertSame($firstAccount->getEmail(), $secondAccount->getEmail());

            $entityManager->persist($firstAccount);
            $entityManager->flush();
            $entityManager->clear();

            OrganizationAccountFixture::assignToDefault($entityManager, $secondAccount);
            $entityManager->persist($secondAccount);
            $this->expectException(UniqueConstraintViolationException::class);
            $entityManager->flush();
        } finally {
            $entityManager->getConnection()->delete('local_accounts', ['email' => $email]);
            $entityManager->close();
        }
    }

    public function testPersistsClientCredentialsClientWithoutRedirectUris(): void
    {
        self::bootKernel();
        $kernel = self::$kernel;
        self::assertNotNull($kernel);

        $application = new Application($kernel);
        $migrationCommand = new CommandTester($application->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrationCommand->execute(['--no-interaction' => true]));

        $container = static::getContainer();
        $entityManager = $container->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $clientRepository = $container->get(RegisteredOidcClientRepository::class);
        self::assertInstanceOf(RegisteredOidcClientRepository::class, $clientRepository);

        $clientId = 'client-credentials-'.bin2hex(random_bytes(6));
        try {
            $client = new RegisteredOidcClient(name: 'Service client', identifier: $clientId, secret: null);
            $organization = $entityManager->getRepository(Organization::class)->findOneBy(['default' => true]);
            self::assertInstanceOf(Organization::class, $organization);
            $client->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $organization);
            $client->setGrants(new Grant('client_credentials'));

            $entityManager->persist($client);
            $entityManager->flush();
            $entityManager->clear();

            $persistedClient = $clientRepository->findByClientId($clientId);

            self::assertNotNull($persistedClient);
            self::assertSame([], $persistedClient->getRedirectUris());
            self::assertSame('client_credentials', (string) $persistedClient->getGrants()[0]);
        } finally {
            $entityManager->getConnection()->delete('registered_oidc_clients', ['identifier' => $clientId]);
            $entityManager->close();
        }
    }

    public function testRedirectUrisMigrationRefusesRollbackWhenNullValuesExist(): void
    {
        self::bootKernel();
        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrations->execute(['--no-interaction' => true]));

        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $connection = $entityManager->getConnection();

        $clientId = 'rollback-guard-'.bin2hex(random_bytes(6));
        try {
            $client = new RegisteredOidcClient(name: 'Service client', identifier: $clientId, secret: null);
            $organization = $entityManager->getRepository(Organization::class)->findOneBy(['default' => true]);
            self::assertInstanceOf(Organization::class, $organization);
            $client->setPurpose(RegisteredOidcClientPurpose::ConsumerApi, $organization);
            $client->setGrants(new Grant('client_credentials'));
            $entityManager->persist($client);
            $entityManager->flush();

            $migration = new Version20261220110000($connection, new NullLogger());
            try {
                $migration->down($connection->createSchemaManager()->introspectSchema());
                self::fail('Expected rollback to abort while null redirect lists exist.');
            } catch (AbortMigration $exception) {
                self::assertSame(
                    'Cannot restore NOT NULL on registered_oidc_clients.redirect_uris while null redirect lists exist.',
                    $exception->getMessage(),
                );
            }
        } finally {
            $connection->delete('registered_oidc_clients', ['identifier' => $clientId]);
            $entityManager->close();
        }
    }

    public function testOidcPersistenceMigrationCanBeRevertedWithoutTokens(): void
    {
        self::bootKernel();
        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrations->execute(['--no-interaction' => true]));

        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $connection = $entityManager->getConnection();
        $connection->beginTransaction();

        try {
            $schema = $connection->createSchemaManager()->introspectSchema();
            $clientSecurityMigration = new Version20261226140200($connection, new NullLogger());
            $clientSecurityMigration->down($schema);
            foreach ($clientSecurityMigration->getSql() as $query) {
                $connection->executeStatement($query->getStatement());
            }

            $redirectUrisMigration = new Version20261220110000($connection, new NullLogger());
            $redirectUrisMigration->down($schema);
            foreach ($redirectUrisMigration->getSql() as $query) {
                $connection->executeStatement($query->getStatement());
            }

            $consentMigration = new Version20261220104000($connection, new NullLogger());
            $consentMigration->down($schema);
            foreach ($consentMigration->getSql() as $query) {
                $connection->executeStatement($query->getStatement());
            }

            $oidcMigration = new Version20261219230000($connection, new NullLogger());
            $oidcMigration->down($schema);

            $schemaManager = $connection->createSchemaManager();
            $tables = $schemaManager->listTableNames();
            self::assertNotContains('oidc_consent_grants', $tables);
            self::assertNotContains('oauth2_access_token', $tables);
            self::assertNotContains('openid_connect_relying_party', $tables);
            $indexNames = array_map(
                static fn ($index): string => $index->getName(),
                $schemaManager->listTableIndexes('local_accounts'),
            );
            self::assertNotContains('uniq_local_accounts_subject_id', $indexNames);
        } finally {
            if ($connection->isTransactionActive()) {
                $connection->rollBack();
            }
            $entityManager->close();
        }
    }
}
