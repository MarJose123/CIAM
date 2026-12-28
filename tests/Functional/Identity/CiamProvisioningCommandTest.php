<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Command\ActivateResourceApplicationCommand;
use App\Command\OperatorTerminalInterface;
use App\Command\ProvisionPerformanceSandboxCommand;
use App\Command\RotateResourceServerCredentialCommand;
use App\Command\SyncFirstPartyClientsCommand;
use App\DependencyInjection\CiamScopeRegistryConfiguration;
use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use App\Entity\OidcConsentGrant;
use App\Entity\RegisteredOidcClientPurpose;
use App\Entity\RegisteredOidcClientType;
use App\Entity\ResourceApplication;
use App\Entity\ResourceServerCredential;
use App\Entity\ResourceServerCredentialStatus;
use App\Entity\ScopePolicySnapshot;
use App\Identity\AccountState;
use App\Identity\FirstPartyClientSyncService;
use App\Identity\IdentityAuditLogger;
use App\Identity\NativePerformanceSandboxOutputWriter;
use App\Identity\PerformanceSandboxOutputWriterInterface;
use App\Identity\PerformanceSandboxProvisioningGuard;
use App\Identity\RegisteredOidcClientManagementService;
use App\Identity\ResourceApplicationActivationService;
use App\Identity\ResourceApplicationSyncService;
use App\Identity\ResourceServerCredentialRotationService;
use App\Identity\ScopePolicySnapshotSyncService;
use App\Oidc\CiamScopeRegistry;
use App\Oidc\OidcConsentGenerationStore;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\RegisteredOidcClientRepository;
use App\Repository\ResourceApplicationRepository;
use App\Repository\ResourceServerCredentialRepository;
use App\Repository\ScopePolicySnapshotRepository;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Component\Workflow\Registry;
use Symfony\Component\Yaml\Yaml;

final class CiamProvisioningCommandTest extends KernelTestCase
{
    private EntityManagerInterface $entityManager;

    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
        self::bootKernel();
        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        $migrations = new CommandTester((new Application($kernel))->find('doctrine:migrations:migrate'));
        self::assertSame(Command::SUCCESS, $migrations->execute(['--no-interaction' => true]));

        $entityManager = static::getContainer()->get(EntityManagerInterface::class);
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;

        $scopePolicies = static::getContainer()->get(ScopePolicySnapshotSyncService::class);
        self::assertInstanceOf(ScopePolicySnapshotSyncService::class, $scopePolicies);
        $scopePolicies->synchronize();
        $this->entityManager->flush();
    }

    public function testFirstPartyClientSyncIsIdempotentAndShowsHashedSecretOnlyOnCreate(): void
    {
        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        $synchronizer = static::getContainer()->get(FirstPartyClientSyncService::class);
        self::assertInstanceOf(FirstPartyClientSyncService::class, $synchronizer);
        $configuredClients = static::getContainer()->getParameter('app.ciam.first_party_clients');
        self::assertIsArray($configuredClients);
        $command = new SyncFirstPartyClientsCommand($synchronizer, $kernel, $configuredClients, $this->operatorTerminal(true));

        $withoutTty = new CommandTester(new SyncFirstPartyClientsCommand(
            $synchronizer,
            $kernel,
            $configuredClients,
            $this->operatorTerminal(false),
        ));
        self::assertSame(Command::FAILURE, $withoutTty->execute([], ['interactive' => true]));
        self::assertStringNotContainsString('Client secret — shown once:', $withoutTty->getDisplay());

        $firstRun = new CommandTester($command);
        self::assertSame(Command::SUCCESS, $firstRun->execute([], ['interactive' => true]));
        self::assertSame(1, preg_match('/Client secret — shown once: ([a-f0-9]{64})/', $firstRun->getDisplay(), $matches));
        $secret = $matches[1] ?? throw new \LogicException('The first-party client secret was not captured.');

        $clientRepository = static::getContainer()->get(RegisteredOidcClientRepository::class);
        self::assertInstanceOf(RegisteredOidcClientRepository::class, $clientRepository);
        $client = $clientRepository->findByClientId('app_a_web');
        self::assertNotNull($client);
        self::assertSame(RegisteredOidcClientPurpose::FirstPartyWeb, $client->getClientPurpose());
        self::assertSame(RegisteredOidcClientType::Confidential, $client->getClientType());
        self::assertSame(['authorization_code'], array_map(strval(...), $client->getGrants()));
        self::assertSame(['openid', 'profile', 'email'], array_map(strval(...), $client->getScopes()));
        self::assertSame(['https://app-a.example.test/oidc/callback'], array_map(strval(...), $client->getRedirectUris()));
        self::assertTrue($client->isPkceRequired());
        self::assertFalse($client->isPlainTextPkceAllowed());
        self::assertSame('client_secret_basic', $client->getTokenEndpointAuthMethod());
        self::assertNotSame($secret, $client->getSecret());

        $hasher = static::getContainer()->get('league.oauth2_server.password_hasher');
        self::assertInstanceOf(PasswordHasherInterface::class, $hasher);
        self::assertTrue($hasher->verify((string) $client->getSecret(), $secret));

        $secondRun = new CommandTester($command);
        self::assertSame(Command::SUCCESS, $secondRun->execute([], ['interactive' => true]));
        self::assertStringNotContainsString('Client secret — shown once:', $secondRun->getDisplay());
    }

    public function testFirstPartySyncInvalidatesChangedClientConsentAndPreservesFreshConsentOnNoop(): void
    {
        $synchronizer = static::getContainer()->get(FirstPartyClientSyncService::class);
        self::assertInstanceOf(FirstPartyClientSyncService::class, $synchronizer);
        $callback = 'https://first-party.example.test/oidc/callback';
        $configuredClients = [
            'first_party_consent_test' => [
                'name' => 'First-party consent test',
                'client_type' => 'public',
                'grant_types' => ['authorization_code'],
                'scopes' => ['openid', 'profile', 'email'],
                'require_pkce' => true,
                'token_endpoint_auth_method' => 'none',
                'redirect_uris' => [$callback],
            ],
        ];
        $synchronizer->synchronize($configuredClients, false, true);

        $clientRepository = static::getContainer()->get(RegisteredOidcClientRepository::class);
        self::assertInstanceOf(RegisteredOidcClientRepository::class, $clientRepository);
        $client = $clientRepository->findByClientId('first_party_consent_test');
        self::assertNotNull($client);
        self::assertSame(RegisteredOidcClientPurpose::FirstPartyWeb, $client->getClientPurpose());

        $account = new LocalAccount('first-party-consent@example.test');
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        $this->entityManager->persist($account);
        $this->entityManager->persist(new OidcConsentGrant($account, $client, ['openid', 'profile', 'email']));
        $this->entityManager->flush();

        $accessTokenId = str_pad('first-party-sync-access', 80, 'a');
        $connection = $this->entityManager->getConnection();
        $connection->insert('oauth2_access_token', [
            'identifier' => $accessTokenId,
            'expiry' => (new \DateTimeImmutable('+1 day'))->format('Y-m-d H:i:s'),
            'user_identifier' => $account->getSubjectId(),
            'client' => 'first_party_consent_test',
            'scopes' => 'openid profile email',
            'revoked' => 'false',
        ]);
        $client->setActive(false);
        $this->entityManager->flush();

        $synchronizer->synchronize($configuredClients, false, true);
        self::assertTrue($client->isActive());
        self::assertTrue((bool) $connection->fetchOne(
            'SELECT revoked FROM oauth2_access_token WHERE identifier = :identifier',
            ['identifier' => $accessTokenId],
        ));

        $consents = static::getContainer()->get(OidcConsentGrantRepository::class);
        self::assertInstanceOf(OidcConsentGrantRepository::class, $consents);
        self::assertNull($consents->findForAccountAndClient($account, $client));
        $generations = static::getContainer()->get(OidcConsentGenerationStore::class);
        self::assertInstanceOf(OidcConsentGenerationStore::class, $generations);
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        self::assertSame(1, $generations->currentGeneration($accountId, $client->getClientId()));
        $this->entityManager->persist(new OidcConsentGrant($account, $client, ['openid', 'profile', 'email']));
        $this->entityManager->flush();

        $configuredClients['first_party_consent_test']['scopes'] = ['openid', 'email'];
        $synchronizer->synchronize($configuredClients, false, true);
        $this->entityManager->refresh($client);
        self::assertSame(['openid', 'email'], array_map(strval(...), $client->getScopes()));
        self::assertSame(2, $generations->currentGeneration($accountId, $client->getClientId()));

        self::assertNull($consents->findForAccountAndClient($account, $client));

        $this->entityManager->persist(new OidcConsentGrant($account, $client, ['openid', 'email']));
        $this->entityManager->flush();
        $synchronizer->synchronize($configuredClients, false, true);
        $freshConsent = $consents->findForAccountAndClient($account, $client);
        self::assertInstanceOf(OidcConsentGrant::class, $freshConsent);
        self::assertSame(['openid', 'email'], $freshConsent->getScopes());
        self::assertSame(2, $generations->currentGeneration($accountId, $client->getClientId()));
    }

    public function testResourceSyncPreservesEnabledResourcesAndRetainsRemovedTombstones(): void
    {
        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        $application = new Application($kernel);
        $syncCommand = new CommandTester($application->find('app:ciam:sync-resource-applications'));
        self::assertSame(Command::SUCCESS, $syncCommand->execute([], ['interactive' => false]));

        $catalog = static::getContainer()->getParameter('app.oidc.scope_registry');
        self::assertIsArray($catalog);
        /** @var list<string> $configuredKeys */
        $configuredKeys = array_keys($catalog['applications']);
        self::assertNotSame([], $configuredKeys);
        $firstKey = $configuredKeys[0];
        $removedKeys = array_values(array_diff($configuredKeys, [$firstKey]));
        $removedKey = $removedKeys[0] ?? throw new \LogicException('The test catalog must contain multiple applications.');
        $repository = static::getContainer()->get(ResourceApplicationRepository::class);
        self::assertInstanceOf(ResourceApplicationRepository::class, $repository);
        $scopePolicies = static::getContainer()->get(ScopePolicySnapshotSyncService::class);
        self::assertInstanceOf(ScopePolicySnapshotSyncService::class, $scopePolicies);
        $existing = $repository->find($firstKey);
        self::assertInstanceOf(ResourceApplication::class, $existing);
        self::assertFalse($existing->isEnabled());
        $clock = static::getContainer()->get(ClockInterface::class);
        self::assertInstanceOf(ClockInterface::class, $clock);
        $existing->setEnabled(true, $clock->now());
        $this->entityManager->flush();

        $version = $existing->getCatalogVersion();
        /** @var array<string, array<string, mixed>> $applicationCatalogV2 */
        $applicationCatalogV2 = [$firstKey => [], 'managed_api_test' => []];
        $catalogV2 = [
            'version' => $version + 1,
            'applications' => $applicationCatalogV2,
            'identity_scopes' => [],
            'legacy_scopes' => [],
        ];
        $synchronizer = new ResourceApplicationSyncService(
            $this->entityManager,
            $repository,
            $scopePolicies,
            $clock,
            $catalogV2,
        );
        $result = $synchronizer->synchronize();
        self::assertSame(1, $result['created']);
        self::assertSame(2, $result['version_updated']);
        $this->entityManager->refresh($existing);
        self::assertTrue($existing->isEnabled());
        self::assertSame($version + 1, $existing->getCatalogVersion());
        $removedResource = $repository->find($removedKey);
        self::assertInstanceOf(ResourceApplication::class, $removedResource);
        self::assertFalse($removedResource->isEnabled());
        self::assertSame($version + 1, $removedResource->getCatalogVersion());
        $newResource = $repository->find('managed_api_test');
        self::assertInstanceOf(ResourceApplication::class, $newResource);
        self::assertFalse($newResource->isEnabled());

        /** @var array<string, array<string, mixed>> $applicationCatalogV3 */
        $applicationCatalogV3 = ['managed_api_test' => []];
        $removed = (new ResourceApplicationSyncService(
            $this->entityManager,
            $repository,
            $scopePolicies,
            $clock,
            [
                'version' => $version + 2,
                'applications' => $applicationCatalogV3,
                'identity_scopes' => [],
                'legacy_scopes' => [],
            ],
        ))->synchronize();
        self::assertSame(1, $removed['disabled']);
        self::assertSame(3, $removed['version_updated']);
        $this->entityManager->refresh($existing);
        $this->entityManager->refresh($removedResource);
        self::assertFalse($existing->isEnabled());
        self::assertSame($version + 2, $existing->getCatalogVersion());
        self::assertFalse($removedResource->isEnabled());
        self::assertSame($version + 2, $removedResource->getCatalogVersion());
        self::assertInstanceOf(ResourceApplication::class, $repository->find($firstKey));
    }

    public function testChangedExistingScopePolicyIsRejectedEvenWithRegistryVersionIncrease(): void
    {
        $catalog = $this->yamlScopeCatalog();
        $catalog['version'] = 2;
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['operation_ids'] = ['users.READ', 'users.DELETE'];

        $synchronizer = $this->scopePolicySynchronizer($this->processScopeCatalog($catalog));

        try {
            $synchronizer->synchronize();
            self::fail('A changed immutable scope policy was accepted.');
        } catch (\DomainException $exception) {
            self::assertStringContainsString('appA.users.READ', $exception->getMessage());
        }

        $snapshot = $this->scopePolicyRepository()->find('appA.users.READ');
        self::assertInstanceOf(ScopePolicySnapshot::class, $snapshot);
        self::assertSame(['users.READ'], $snapshot->getOperationIds());
        self::assertSame(1, $snapshot->getRegistryVersion());
    }

    public function testChangedExistingScopeGrantsAreRejectedEvenWithRegistryVersionIncrease(): void
    {
        $catalog = $this->yamlScopeCatalog();
        $catalog['version'] = 2;
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['grants'] = ['authorization_code'];

        $synchronizer = $this->scopePolicySynchronizer($this->processScopeCatalog($catalog));

        try {
            $synchronizer->synchronize();
            self::fail('Changed scope grants were accepted.');
        } catch (\DomainException $exception) {
            self::assertStringContainsString('appA.users.READ', $exception->getMessage());
        }

        $snapshot = $this->scopePolicyRepository()->find('appA.users.READ');
        self::assertInstanceOf(ScopePolicySnapshot::class, $snapshot);
        self::assertSame(['authorization_code', 'client_credentials'], $snapshot->getGrants());
        self::assertSame(1, $snapshot->getRegistryVersion());
    }

    public function testReorderedImmutableScopeListsAreAcceptedWithoutChangingStoredOrder(): void
    {
        $catalog = $this->yamlScopeCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.ALL']['grants'] = ['client_credentials', 'authorization_code'];
        $catalog['applications']['app_a']['scopes']['appA.users.ALL']['operation_ids'] = ['users.CREATE', 'users.READ'];
        $synchronizer = $this->scopePolicySynchronizer($this->processScopeCatalog($catalog));

        $synchronizer->synchronize();
        $this->entityManager->flush();
        $synchronizer->assertCurrentCatalogIsSynchronized();

        $snapshot = $this->scopePolicyRepository()->find('appA.users.ALL');
        self::assertInstanceOf(ScopePolicySnapshot::class, $snapshot);
        self::assertSame(['authorization_code', 'client_credentials'], $snapshot->getGrants());
        self::assertSame(['users.READ', 'users.CREATE'], $snapshot->getOperationIds());
    }

    public function testChangedExistingScopeGrantsAreRejectedWithoutRegistryVersionIncrease(): void
    {
        $catalog = $this->yamlScopeCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['grants'] = ['authorization_code'];
        $synchronizer = $this->scopePolicySynchronizer($this->processScopeCatalog($catalog));

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage('appA.users.READ');
        $synchronizer->synchronize();
    }

    public function testPresentationChangesAreAcceptedAfterRegistryVersionIncrease(): void
    {
        $catalog = $this->yamlScopeCatalog();
        $catalog['version'] = 2;
        $catalog['applications']['app_a']['display_name'] = 'Application A Public API';
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['description'] = 'Read user records.';
        $synchronizer = $this->scopePolicySynchronizer($this->processScopeCatalog($catalog));

        $synchronizer->synchronize();
        $this->entityManager->flush();
        $synchronizer->assertCurrentCatalogIsSynchronized();

        $snapshot = $this->scopePolicyRepository()->find('appA.users.READ');
        self::assertInstanceOf(ScopePolicySnapshot::class, $snapshot);
        self::assertSame(2, $snapshot->getRegistryVersion());
        self::assertSame('Application A Public API', $snapshot->getDisplayName());
        self::assertSame('Read user records.', $snapshot->getDescription());
    }

    public function testNewScopeCanBeOnboardedFromYamlThroughCatalogSync(): void
    {
        $catalog = $this->yamlScopeCatalog();
        $catalog['version'] = 2;
        $catalog['applications']['app_a']['scopes']['appA.users.DELETE'] = [
            'enabled' => true,
            'action' => 'DELETE',
            'operation_ids' => ['users.DELETE'],
            'grants' => ['authorization_code', 'client_credentials'],
            'description' => 'Delete users.',
        ];
        $processedCatalog = $this->processScopeCatalog($catalog);
        $synchronizer = $this->scopePolicySynchronizer($processedCatalog);

        try {
            new CiamScopeRegistry($processedCatalog, null, $synchronizer);
            self::fail('A new scope was available before its policy snapshot was synchronized.');
        } catch (\DomainException $exception) {
            self::assertStringContainsString('not synchronized', $exception->getMessage());
        }

        $synchronizer->synchronize();
        $this->entityManager->flush();
        $synchronizer->assertCurrentCatalogIsSynchronized();

        $snapshot = $this->scopePolicyRepository()->find('appA.users.DELETE');
        self::assertInstanceOf(ScopePolicySnapshot::class, $snapshot);
        self::assertSame(2, $snapshot->getRegistryVersion());
        self::assertSame('Delete users.', $snapshot->getDescription());
    }

    public function testRetiredScopeIdCannotBeReused(): void
    {
        $catalog = $this->yamlScopeCatalog();
        unset($catalog['applications']['app_a']['scopes']['appA.users.CREATE']);
        $catalog['version'] = 2;
        $retirement = $this->scopePolicySynchronizer($this->processScopeCatalog($catalog));
        $retirement->synchronize();
        $this->entityManager->flush();

        $retired = $this->scopePolicyRepository()->find('appA.users.CREATE');
        self::assertInstanceOf(ScopePolicySnapshot::class, $retired);
        self::assertNotNull($retired->getRetiredAt());

        $catalog['applications']['app_a']['scopes']['appA.users.CREATE'] = [
            'enabled' => true,
            'action' => 'CREATE',
            'operation_ids' => ['users.CREATE'],
            'grants' => ['authorization_code', 'client_credentials'],
            'description' => 'Create users.',
        ];
        $catalog['version'] = 3;
        $reuse = $this->scopePolicySynchronizer($this->processScopeCatalog($catalog));

        $this->expectException(\DomainException::class);
        $this->expectExceptionMessage('cannot be reused');
        $reuse->synchronize();
    }

    public function testDisabledScopeRetiresOutstandingTokenScopeAndCannotBeReactivated(): void
    {
        $scopeId = 'appA.users.READ';
        $outstandingTokenScopes = [$scopeId];
        $catalog = $this->yamlScopeCatalog();
        $catalog['version'] = 2;
        $catalog['applications']['app_a']['scopes'][$scopeId]['enabled'] = false;
        $disabledCatalog = $this->processScopeCatalog($catalog);
        $retirement = $this->scopePolicySynchronizer($disabledCatalog);

        $retirement->synchronize();
        $this->entityManager->flush();

        $snapshot = $this->scopePolicyRepository()->find($scopeId);
        self::assertInstanceOf(ScopePolicySnapshot::class, $snapshot);
        self::assertFalse($snapshot->isEnabled());
        self::assertSame(['authorization_code', 'client_credentials'], $snapshot->getGrants());
        self::assertNotNull($snapshot->getRetiredAt());

        $disabledRegistry = new CiamScopeRegistry($disabledCatalog, null, $retirement);
        self::assertFalse($disabledRegistry->isEnabled($scopeId));
        self::assertFalse($disabledRegistry->allowsGrant($scopeId, 'authorization_code'));
        self::assertNull($disabledRegistry->audiencesForScopes($outstandingTokenScopes));

        $catalog['applications']['app_a']['scopes'][$scopeId]['enabled'] = true;
        $catalog['version'] = 3;
        $reusedCatalog = $this->processScopeCatalog($catalog);
        $reuse = $this->scopePolicySynchronizer($reusedCatalog);
        try {
            $reuse->synchronize();
            self::fail('A disabled scope ID was re-enabled.');
        } catch (\DomainException $exception) {
            self::assertStringContainsString('cannot be reused', $exception->getMessage());
        }

        $runtimeCatalog = $reusedCatalog;
        $runtimeCatalog['version'] = 2;
        $runtimeRegistry = $this->scopePolicySynchronizer($runtimeCatalog);
        try {
            new CiamScopeRegistry($runtimeCatalog, null, $runtimeRegistry);
            self::fail('The runtime registry accepted a retired scope ID.');
        } catch (\DomainException $exception) {
            self::assertStringContainsString('cannot be reused', $exception->getMessage());
        }
    }

    public function testDisablingScopeRequiresRegistryVersionIncrease(): void
    {
        $catalog = $this->yamlScopeCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['enabled'] = false;
        $synchronizer = $this->scopePolicySynchronizer($this->processScopeCatalog($catalog));

        try {
            $synchronizer->synchronize();
            self::fail('A scope was disabled without increasing the registry version.');
        } catch (\DomainException $exception) {
            self::assertStringContainsString('increased scope registry version', $exception->getMessage());
        }

        $snapshot = $this->scopePolicyRepository()->find('appA.users.READ');
        self::assertInstanceOf(ScopePolicySnapshot::class, $snapshot);
        self::assertTrue($snapshot->isEnabled());
        self::assertNull($snapshot->getRetiredAt());
        self::assertSame(1, $snapshot->getRegistryVersion());
    }

    /**
     * @return array{
     *     version: int,
     *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
     *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
     *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
     * }
     */
    private function yamlScopeCatalog(): array
    {
        $configuration = Yaml::parseFile(dirname(__DIR__, 3).'/config/packages/ciam_scope_registry.yaml');
        self::assertIsArray($configuration);
        $catalog = $configuration['app_oidc_protocol'] ?? null;
        self::assertIsArray($catalog);

        return $this->processScopeCatalog($catalog);
    }

    /**
     * @param array<string, mixed> $catalog
     *
     * @return array{
     *     version: int,
     *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
     *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
     *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
     * }
     */
    private function processScopeCatalog(array $catalog): array
    {
        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $processedCatalog */
        $processedCatalog = (new Processor())->processConfiguration(new CiamScopeRegistryConfiguration(), [$catalog]);

        return $processedCatalog;
    }

    /**
     * @param array{
     *     version: int,
     *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
     *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
     *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
     * } $catalog
     */
    private function scopePolicySynchronizer(array $catalog): ScopePolicySnapshotSyncService
    {
        $snapshots = static::getContainer()->get(ScopePolicySnapshotRepository::class);
        self::assertInstanceOf(ScopePolicySnapshotRepository::class, $snapshots);

        return new ScopePolicySnapshotSyncService($this->entityManager, $snapshots, $this->clock(), $catalog);
    }

    private function scopePolicyRepository(): ScopePolicySnapshotRepository
    {
        $repository = static::getContainer()->get(ScopePolicySnapshotRepository::class);
        self::assertInstanceOf(ScopePolicySnapshotRepository::class, $repository);

        return $repository;
    }

    public function testResourceCredentialRotationIsInteractiveHashedAndSingleActive(): void
    {
        $application = new ResourceApplication('rotation_test_api', 1, new \DateTimeImmutable());
        $this->entityManager->persist($application);
        $this->entityManager->flush();

        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        $applications = static::getContainer()->get(ResourceApplicationRepository::class);
        $rotation = static::getContainer()->get(ResourceServerCredentialRotationService::class);
        self::assertInstanceOf(ResourceApplicationRepository::class, $applications);
        self::assertInstanceOf(ResourceServerCredentialRotationService::class, $rotation);
        $command = new RotateResourceServerCredentialCommand($applications, $rotation, $this->operatorTerminal(true));
        $nonInteractive = new CommandTester($command);
        self::assertSame(Command::FAILURE, $nonInteractive->execute(['appKey' => 'rotation_test_api'], ['interactive' => false]));

        $withoutTty = new CommandTester(new RotateResourceServerCredentialCommand(
            $applications,
            $rotation,
            $this->operatorTerminal(false),
        ));
        self::assertSame(Command::FAILURE, $withoutTty->execute(['appKey' => 'rotation_test_api'], ['interactive' => true]));
        self::assertStringNotContainsString('shown once:', $withoutTty->getDisplay());

        $firstRun = new CommandTester($command);
        self::assertSame(Command::SUCCESS, $firstRun->execute(['appKey' => 'rotation_test_api'], ['interactive' => true]));
        self::assertSame(1, preg_match('/shown once:\s*([a-f0-9]{64})/', $firstRun->getDisplay(), $firstMatches));
        $firstSecret = $firstMatches[1] ?? throw new \LogicException('The initial credential was not captured.');

        $repository = static::getContainer()->get(ResourceServerCredentialRepository::class);
        self::assertInstanceOf(ResourceServerCredentialRepository::class, $repository);
        $credentials = $repository->findActiveForApplication($application);
        self::assertCount(1, $credentials);
        self::assertSame(ResourceServerCredentialStatus::Active, $credentials[0]->getStatus());
        self::assertNotSame($firstSecret, $credentials[0]->getSecretHash());
        $hasher = static::getContainer()->get('league.oauth2_server.password_hasher');
        self::assertInstanceOf(PasswordHasherInterface::class, $hasher);
        self::assertTrue($hasher->verify($credentials[0]->getSecretHash(), $firstSecret));

        $secondRun = new CommandTester($command);
        self::assertSame(Command::SUCCESS, $secondRun->execute(['appKey' => 'rotation_test_api'], ['interactive' => true]));
        self::assertSame(1, preg_match('/shown once:\s*([a-f0-9]{64})/', $secondRun->getDisplay(), $secondMatches));
        $secondSecret = $secondMatches[1] ?? throw new \LogicException('The rotated credential was not captured.');
        self::assertNotSame($firstSecret, $secondSecret);
        self::assertCount(1, $repository->findActiveForApplication($application));
        self::assertCount(2, $repository->findBy(['application' => $application]));
        $this->entityManager->refresh($credentials[0]);
        self::assertSame(ResourceServerCredentialStatus::Revoked, $credentials[0]->getStatus());
    }

    public function testResourceApplicationActivationIsInteractiveAndAuditedOnlyOnce(): void
    {
        $resource = $this->synchronizeResourceApplication();
        $this->persistResourceCredential($resource, $this->clock()->now()->modify('+1 day'));
        $catalogVersion = $resource->getCatalogVersion();

        self::assertSame(Command::SUCCESS, $this->runActivation('app_a', true)->getStatusCode());
        $this->entityManager->refresh($resource);
        self::assertTrue($resource->isEnabled());
        self::assertSame($catalogVersion, $resource->getCatalogVersion());

        $events = $this->entityManager->getRepository(IdentityAuditEvent::class);
        self::assertSame(1, $events->count(['eventType' => 'resource_application.activated']));
        $event = $events->findOneBy(['eventType' => 'resource_application.activated']);
        self::assertInstanceOf(IdentityAuditEvent::class, $event);
        $actorReference = $event->getActorReference();
        $targetReference = $event->getTargetReference();
        self::assertNotNull($actorReference);
        self::assertNotNull($targetReference);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $actorReference);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{64}\z/', $targetReference);
        self::assertNotSame('app_a', $targetReference);

        self::assertSame(Command::SUCCESS, $this->runActivation('app_a', true)->getStatusCode());
        self::assertSame(1, $events->count(['eventType' => 'resource_application.activated']));
    }

    public function testResourceApplicationActivationRejectsEnabledResourceWithoutActiveCredential(): void
    {
        $resource = $this->synchronizeResourceApplication();
        $this->persistResourceCredential($resource, $this->clock()->now()->modify('+1 day'));
        self::assertSame(Command::SUCCESS, $this->runActivation('app_a', true)->getStatusCode());

        $credentials = static::getContainer()->get(ResourceServerCredentialRepository::class);
        self::assertInstanceOf(ResourceServerCredentialRepository::class, $credentials);
        $credential = $credentials->findActiveForApplication($resource)[0] ?? null;
        self::assertInstanceOf(ResourceServerCredential::class, $credential);
        $credential->revoke($this->clock()->now());
        $this->entityManager->flush();

        $events = $this->entityManager->getRepository(IdentityAuditEvent::class);
        self::assertSame(1, $events->count(['eventType' => 'resource_application.activated']));
        self::assertSame(Command::FAILURE, $this->runActivation('app_a', true)->getStatusCode());
        $this->entityManager->refresh($resource);
        self::assertTrue($resource->isEnabled());
        self::assertSame(1, $events->count(['eventType' => 'resource_application.activated']));
    }

    public function testResourceApplicationActivationRejectsUnknownAndUnsynchronizedResources(): void
    {
        self::assertSame(Command::FAILURE, $this->runActivation('not_configured', true)->getStatusCode());
        self::assertSame(Command::FAILURE, $this->runActivation('app_a', true)->getStatusCode());
        self::assertSame(0, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([]));
    }

    public function testResourceApplicationActivationRejectsStaleCatalogVersion(): void
    {
        $registry = static::getContainer()->get(CiamScopeRegistry::class);
        self::assertInstanceOf(CiamScopeRegistry::class, $registry);
        $resource = new ResourceApplication('app_a', $registry->version() + 1, $this->clock()->now());
        $this->entityManager->persist($resource);
        $this->persistResourceCredential($resource, $this->clock()->now()->modify('+1 day'));

        self::assertSame(Command::FAILURE, $this->runActivation('app_a', true)->getStatusCode());
        self::assertFalse($resource->isEnabled());
        self::assertSame(0, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([]));
    }

    public function testResourceApplicationActivationRejectsMissingAndExpiredCredentials(): void
    {
        $resource = $this->synchronizeResourceApplication();
        self::assertSame(Command::FAILURE, $this->runActivation('app_a', true)->getStatusCode());

        $this->persistResourceCredential($resource, $this->clock()->now()->modify('-1 second'));
        self::assertSame(Command::FAILURE, $this->runActivation('app_a', true)->getStatusCode());
        self::assertFalse($resource->isEnabled());
        self::assertSame(0, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([]));
    }

    public function testResourceApplicationActivationRejectsNonInteractiveUse(): void
    {
        $resource = $this->synchronizeResourceApplication();
        $this->persistResourceCredential($resource, $this->clock()->now()->modify('+1 day'));

        self::assertSame(Command::FAILURE, $this->runActivation('app_a', false)->getStatusCode());
        self::assertFalse($resource->isEnabled());
        self::assertSame(0, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([]));
    }

    public function testResourceApplicationActivationRejectsInteractiveInputWithoutTty(): void
    {
        $resource = $this->synchronizeResourceApplication();
        $this->persistResourceCredential($resource, $this->clock()->now()->modify('+1 day'));

        self::assertSame(Command::FAILURE, $this->runActivation('app_a', true, false)->getStatusCode());
        self::assertFalse($resource->isEnabled());
        self::assertSame(0, $this->entityManager->getRepository(IdentityAuditEvent::class)->count([]));
    }

    public function testSandboxOutputFailureRollsBackProvisionedCredentialsAndRetrySucceeds(): void
    {
        $workspace = sys_get_temp_dir().'/ciam-sandbox-write-failure-'.bin2hex(random_bytes(8));
        $projectDirectory = $workspace.'/project';
        $demoDirectory = $workspace.'/ciam-demo';
        $filesystem = new Filesystem();
        $filesystem->mkdir([$projectDirectory, $demoDirectory.'/config']);
        self::assertNotFalse(file_put_contents($demoDirectory.'/.gitignore', ".env\n.env.performance\n"));
        $profileConfiguration = json_decode(
            (string) file_get_contents(dirname(__DIR__, 3).'/tests/Performance/resource-profiles.mock.json'),
            true,
            flags: JSON_THROW_ON_ERROR,
        );
        self::assertIsArray($profileConfiguration);
        $profiles = $profileConfiguration['resources'] ?? null;
        self::assertIsArray($profiles);
        $catalog = $this->scopeRegistryCatalog();
        $applications = $catalog['applications'];
        $catalogKeys = array_fill_keys(array_keys($applications), true);
        $profileConfiguration['resources'] = array_values(array_filter(
            $profiles,
            static fn (mixed $profile): bool => is_array($profile)
                && is_string($profile['key'] ?? null)
                && isset($catalogKeys[$profile['key']]),
        ));
        self::assertSame(array_keys($applications), array_column($profileConfiguration['resources'], 'key'));
        $profileContents = json_encode($profileConfiguration, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT);
        self::assertNotFalse(file_put_contents($demoDirectory.'/config/resources.json', $profileContents));

        $clientRepository = static::getContainer()->get(RegisteredOidcClientRepository::class);
        $credentialRepository = static::getContainer()->get(ResourceServerCredentialRepository::class);
        self::assertInstanceOf(RegisteredOidcClientRepository::class, $clientRepository);
        self::assertInstanceOf(ResourceServerCredentialRepository::class, $credentialRepository);
        $initialClientCount = $clientRepository->count([]);
        $initialCredentialCount = $credentialRepository->count([]);
        $this->entityManager->getConnection()->executeStatement(
            'UPDATE organizations SET is_default = FALSE WHERE is_default = TRUE',
        );

        $writer = new class implements PerformanceSandboxOutputWriterInterface {
            private readonly NativePerformanceSandboxOutputWriter $nativeWriter;
            private int $writeCount = 0;

            public function __construct()
            {
                $this->nativeWriter = new NativePerformanceSandboxOutputWriter();
            }

            /** @param resource $handle */
            public function write($handle, string $contents): void
            {
                if ($this->writeCount++ === 0) {
                    $this->nativeWriter->write($handle, $contents);

                    return;
                }

                throw new \RuntimeException('Injected sandbox output failure.');
            }
        };

        try {
            $tester = new CommandTester($this->performanceSandboxCommand($projectDirectory, $writer));
            $exception = null;
            try {
                $tester->execute([], ['interactive' => true]);
            } catch (\RuntimeException $caughtException) {
                $exception = $caughtException;
            }
            self::assertInstanceOf(\RuntimeException::class, $exception);
            self::assertSame('Injected sandbox output failure.', $exception->getMessage());

            self::assertFileDoesNotExist($demoDirectory.'/.env');
            self::assertFileDoesNotExist($demoDirectory.'/.env.performance');

            self::ensureKernelShutdown();
            self::bootKernel();
            $entityManager = static::getContainer()->get(EntityManagerInterface::class);
            self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
            $this->entityManager = $entityManager;

            $clientRepository = static::getContainer()->get(RegisteredOidcClientRepository::class);
            $credentialRepository = static::getContainer()->get(ResourceServerCredentialRepository::class);
            self::assertInstanceOf(RegisteredOidcClientRepository::class, $clientRepository);
            self::assertInstanceOf(ResourceServerCredentialRepository::class, $credentialRepository);
            self::assertSame($initialClientCount, $clientRepository->count([]));
            self::assertSame($initialCredentialCount, $credentialRepository->count([]));
            self::assertNull($clientRepository->findByClientId('app_a_web'));

            $retry = new CommandTester($this->performanceSandboxCommand(
                $projectDirectory,
                new NativePerformanceSandboxOutputWriter(),
            ));
            self::assertSame(Command::SUCCESS, $retry->execute([], ['interactive' => true]));
            self::assertFileExists($demoDirectory.'/.env');
            self::assertFileExists($demoDirectory.'/.env.performance');
            self::assertSame(0600, fileperms($demoDirectory.'/.env') & 0777);
            self::assertSame(0600, fileperms($demoDirectory.'/.env.performance') & 0777);
            self::assertGreaterThan(0, $clientRepository->count([]) - $initialClientCount);
            self::assertGreaterThan(0, $credentialRepository->count([]) - $initialCredentialCount);
            self::assertNotNull($clientRepository->findByClientId('app_a_web'));
        } finally {
            $filesystem->remove($workspace);
        }
    }

    private function synchronizeResourceApplication(): ResourceApplication
    {
        $synchronizer = static::getContainer()->get(ResourceApplicationSyncService::class);
        self::assertInstanceOf(ResourceApplicationSyncService::class, $synchronizer);
        $synchronizer->synchronize();

        $applications = static::getContainer()->get(ResourceApplicationRepository::class);
        self::assertInstanceOf(ResourceApplicationRepository::class, $applications);
        $resource = $applications->find('app_a');
        self::assertInstanceOf(ResourceApplication::class, $resource);

        return $resource;
    }

    /** @return array{version: int, applications: array<string, array<string, mixed>>} */
    private function scopeRegistryCatalog(): array
    {
        $catalog = static::getContainer()->getParameter('app.oidc.scope_registry');
        self::assertIsArray($catalog);
        $version = $catalog['version'] ?? null;
        self::assertIsInt($version);
        $applications = $catalog['applications'] ?? null;
        self::assertIsArray($applications);

        $validatedApplications = [];
        foreach ($applications as $applicationKey => $application) {
            self::assertIsString($applicationKey);
            self::assertIsArray($application);
            $validatedApplication = [];
            foreach ($application as $key => $value) {
                self::assertIsString($key);
                $validatedApplication[$key] = $value;
            }
            $validatedApplications[$applicationKey] = $validatedApplication;
        }

        return ['version' => $version, 'applications' => $validatedApplications];
    }

    private function performanceSandboxCommand(
        string $projectDirectory,
        PerformanceSandboxOutputWriterInterface $writer,
    ): ProvisionPerformanceSandboxCommand {
        $container = static::getContainer();
        $kernel = $this->createStub(KernelInterface::class);
        $kernel->method('getEnvironment')->willReturn('performance');
        $kernel->method('getProjectDir')->willReturn($projectDirectory);
        $workflows = $container->get(Registry::class);
        $passwordHasher = $container->get(UserPasswordHasherInterface::class);
        $audit = $container->get(IdentityAuditLogger::class);
        $clients = $container->get(RegisteredOidcClientManagementService::class);
        $firstPartyClients = $container->get(FirstPartyClientSyncService::class);
        $resourceApplications = $container->get(ResourceApplicationSyncService::class);
        $resourceApplicationRepository = $container->get(ResourceApplicationRepository::class);
        $resourceCredentialRotation = $container->get(ResourceServerCredentialRotationService::class);
        $resourceActivation = $container->get(ResourceApplicationActivationService::class);
        $scopeRegistry = $container->get(CiamScopeRegistry::class);
        $catalog = $this->scopeRegistryCatalog();

        self::assertInstanceOf(Registry::class, $workflows);
        self::assertInstanceOf(UserPasswordHasherInterface::class, $passwordHasher);
        self::assertInstanceOf(IdentityAuditLogger::class, $audit);
        self::assertInstanceOf(RegisteredOidcClientManagementService::class, $clients);
        self::assertInstanceOf(FirstPartyClientSyncService::class, $firstPartyClients);
        self::assertInstanceOf(ResourceApplicationSyncService::class, $resourceApplications);
        self::assertInstanceOf(ResourceApplicationRepository::class, $resourceApplicationRepository);
        self::assertInstanceOf(ResourceServerCredentialRotationService::class, $resourceCredentialRotation);
        self::assertInstanceOf(ResourceApplicationActivationService::class, $resourceActivation);
        self::assertInstanceOf(CiamScopeRegistry::class, $scopeRegistry);

        return new ProvisionPerformanceSandboxCommand(
            entityManager: $this->entityManager,
            kernel: $kernel,
            workflows: $workflows,
            passwordHasher: $passwordHasher,
            audit: $audit,
            clients: $clients,
            firstPartyClients: $firstPartyClients,
            resourceApplications: $resourceApplications,
            resourceApplicationRepository: $resourceApplicationRepository,
            resourceCredentialRotation: $resourceCredentialRotation,
            resourceActivation: $resourceActivation,
            scopeRegistry: $scopeRegistry,
            guard: new PerformanceSandboxProvisioningGuard($projectDirectory, $writer),
            sandboxFlag: '1',
            defaultUri: 'https://idp.test:9443',
            identityPublicBaseUrl: 'https://idp.test:9443',
            databaseUrl: 'postgresql://test:test@database:5432/identity',
            configuredFirstPartyClients: [
                'app_a_web' => [
                    'name' => 'Application A web',
                    'client_type' => 'confidential',
                    'grant_types' => ['authorization_code'],
                    'scopes' => ['openid', 'profile', 'email'],
                    'require_pkce' => true,
                    'token_endpoint_auth_method' => 'client_secret_basic',
                    'redirect_uris' => ['http://localhost:3000/auth/callback'],
                ],
            ],
            catalog: $catalog,
        );
    }

    private function persistResourceCredential(ResourceApplication $resource, \DateTimeImmutable $expiresAt): void
    {
        $now = $this->clock()->now();
        $this->entityManager->persist(new ResourceServerCredential(
            $resource,
            'rsc_'.bin2hex(random_bytes(8)),
            'test-only-secret-hash',
            $now,
            $expiresAt,
        ));
        $this->entityManager->flush();
    }

    private function runActivation(string $appKey, bool $interactive, bool $terminalAttached = true): CommandTester
    {
        $activation = static::getContainer()->get(ResourceApplicationActivationService::class);
        self::assertInstanceOf(ResourceApplicationActivationService::class, $activation);
        $command = new ActivateResourceApplicationCommand($activation, $this->operatorTerminal($terminalAttached));
        $tester = new CommandTester($command);
        $tester->execute(['appKey' => $appKey], ['interactive' => $interactive]);

        return $tester;
    }

    private function operatorTerminal(bool $attached): OperatorTerminalInterface
    {
        return new class($attached) implements OperatorTerminalInterface {
            public function __construct(private readonly bool $attached)
            {
            }

            public function isAttached(): bool
            {
                return $this->attached;
            }
        };
    }

    private function clock(): ClockInterface
    {
        $clock = static::getContainer()->get(ClockInterface::class);
        self::assertInstanceOf(ClockInterface::class, $clock);

        return $clock;
    }
}
