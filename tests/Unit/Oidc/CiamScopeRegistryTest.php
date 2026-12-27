<?php

declare(strict_types=1);

namespace App\Tests\Unit\Oidc;

use App\DependencyInjection\CiamScopeRegistryConfiguration;
use App\Oidc\CiamScopeRegistry;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Yaml\Yaml;

final class CiamScopeRegistryTest extends TestCase
{
    public function testAvailableScopesAndGrantChecksUseExactEnabledCatalogEntries(): void
    {
        $registry = $this->registry();
        $availableScopes = $registry->availableScopes();

        self::assertContains('openid', $availableScopes);
        self::assertContains('appA.users.READ', $availableScopes);
        self::assertContains('appB.orders.READ', $availableScopes);
        self::assertNotContains('api:read', $availableScopes);
        self::assertNotContains('api:write', $availableScopes);
        self::assertNotContains('appA.users.UNKNOWN', $availableScopes);
        self::assertTrue($registry->allowsGrant('appA.users.READ', 'authorization_code'));
        self::assertTrue($registry->allowsGrant('appA.users.READ', 'client_credentials'));
        self::assertFalse($registry->allowsGrant('openid', 'client_credentials'));
        self::assertTrue($registry->allowsGrant('appA.users.READ', 'refresh_token'));
        self::assertFalse($registry->allowsGrant('api:read', 'authorization_code'));
        self::assertFalse($registry->allowsGrant('api:read', 'refresh_token'));
    }

    public function testConfiguredIdentityClaimsRemainMappedToTheirScopes(): void
    {
        $configuration = $this->registryConfiguration();
        $configuration['identity_scopes']['profile']['claims'] = ['given_name'];
        $configuration['identity_scopes']['email']['claims'] = ['family_name'];

        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = (new Processor())->processConfiguration(
            new CiamScopeRegistryConfiguration(),
            [$configuration],
        );
        $registry = new CiamScopeRegistry($catalog);

        self::assertSame(
            ['sub', 'given_name', 'family_name'],
            $registry->claimsForIdentityScopes(['openid', 'profile', 'email']),
        );
        self::assertSame(['openid', 'profile', 'email', 'offline_access'], $registry->identityScopeIdentifiers());
    }

    public function testDisabledApiMappingCannotBeUsedByRefreshGrant(): void
    {
        $configuration = $this->registryConfiguration();
        $configuration['applications']['app_a']['scopes']['appA.users.READ']['enabled'] = false;

        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = (new Processor())->processConfiguration(
            new CiamScopeRegistryConfiguration(),
            [$configuration],
        );
        $registry = new CiamScopeRegistry($catalog);

        self::assertFalse($registry->isEnabled('appA.users.READ'));
        self::assertFalse($registry->allowsGrant('appA.users.READ', 'refresh_token'));
    }

    public function testOperationDecisionsAreExactIncludingTheEnumeratedAllOperations(): void
    {
        $registry = $this->registry();

        self::assertTrue($registry->permitsOperation('appA.users.ALL', 'users.READ'));
        self::assertTrue($registry->permitsOperation('appA.users.ALL', 'users.CREATE'));
        self::assertFalse($registry->permitsOperation('appA.users.ALL', 'users.DELETE'));
        self::assertFalse($registry->permitsOperation('appA.users.ALL', 'users.read'));
        self::assertFalse($registry->permitsOperation('appA.users.READ', 'users.CREATE'));
        self::assertFalse($registry->permitsOperation('unknown.users.ALL', 'users.READ'));
    }

    public function testConsentAndOpenApiMetadataComeFromTheCatalog(): void
    {
        $registry = $this->registry();

        self::assertSame([
            'id' => 'appB.orders.READ',
            'description' => 'Read orders.',
            'resource_key' => 'app_b',
            'resource_name' => 'Application B API',
        ], $registry->consentMetadata('appB.orders.READ'));
        self::assertSame(
            'Authenticate the end user and share a stable subject identifier.',
            $registry->consentMetadata('openid')['description'] ?? null,
        );
        self::assertNull($registry->consentMetadata('removed.scope.READ'));
        self::assertSame('Read users.', $registry->openApiScopes()['appA.users.READ'] ?? null);
        self::assertArrayNotHasKey('api:read', $registry->openApiScopes());
        self::assertSame(['appA.users.ALL', 'appA.users.READ', 'appA.users.CREATE', 'appB.orders.READ'], array_keys($registry->openApiApiScopes()));
    }

    public function testApiAudienceCannotMatchTheCanonicalUserInfoUri(): void
    {
        $configuration = $this->registryConfiguration();

        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = (new Processor())->processConfiguration(
            new CiamScopeRegistryConfiguration(),
            [$configuration],
        );
        $catalog['applications']['app_a'] = [
            ...$catalog['applications']['app_a'],
            'audience' => 'https://identity.example.test/userinfo',
        ];

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('An API audience must not match the canonical UserInfo URI.');

        new CiamScopeRegistry($catalog, 'https://identity.example.test');
    }

    public function testVersionIncrementAllowsPresentationOnlyCatalogChanges(): void
    {
        $configuration = $this->registryConfiguration();
        $configuration['version'] = 2;
        $configuration['applications']['app_a']['display_name'] = 'Application A Public API';
        $configuration['applications']['app_a']['scopes']['appA.users.READ']['description'] = 'Read user records.';

        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = (new Processor())->processConfiguration(
            new CiamScopeRegistryConfiguration(),
            [$configuration],
        );
        $projection = (new CiamScopeRegistry($catalog))->publicProjection();

        self::assertSame(2, $projection['version']);
        self::assertSame('Application A Public API', $projection['applications'][0]['display_name']);
        self::assertSame('Read user records.', $projection['applications'][0]['scopes']['appA.users.READ']['description']);
    }

    /**
     * @return array{
     *     version: int,
     *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
     *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
     *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
     * }
     */
    private function registryConfiguration(): array
    {
        $configuration = Yaml::parseFile(dirname(__DIR__, 3).'/config/packages/ciam_scope_registry.yaml');
        self::assertIsArray($configuration);

        $catalogValue = $configuration['app_oidc_protocol'] ?? null;
        self::assertIsArray($catalogValue);

        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = $catalogValue;

        return $catalog;
    }

    private function registry(): CiamScopeRegistry
    {
        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = (new Processor())->processConfiguration(
            new CiamScopeRegistryConfiguration(),
            [$this->registryConfiguration()],
        );

        return new CiamScopeRegistry($catalog);
    }
}
