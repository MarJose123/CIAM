<?php

declare(strict_types=1);

namespace App\Tests\Unit\Configuration;

use App\DependencyInjection\CiamScopeRegistryConfiguration;
use App\Entity\ResourceApplication;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Yaml\Yaml;

final class CiamScopeRegistryConfigurationTest extends TestCase
{
    public function testConfiguredCatalogPassesTreeValidation(): void
    {
        $catalog = $this->process($this->configuredCatalog());

        self::assertSame(1, $catalog['version']);
        self::assertSame('Authenticate the end user and share a stable subject identifier.', $catalog['identity_scopes']['openid']['description']);
        self::assertSame('Application A API', $catalog['applications']['app_a']['display_name']);
    }

    public function testRegistryVersionMustBePositive(): void
    {
        $catalog = $this->configuredCatalog();
        $catalog['version'] = 0;
        $this->assertInvalidCatalog($catalog);

        $catalog['version'] = -1;
        $this->assertInvalidCatalog($catalog);
    }

    public function testApplicationKeyCannotExceedResourceApplicationLengthLimit(): void
    {
        $catalog = $this->configuredCatalog();
        $application = $catalog['applications']['app_a'];
        unset($catalog['applications']['app_a']);
        $catalog['applications'][str_repeat('a', 65)] = $application;

        $this->assertInvalidCatalog($catalog);
    }

    public function testApplicationKeyAtResourceApplicationLengthLimitIsAccepted(): void
    {
        $catalog = $this->configuredCatalog();
        $application = $catalog['applications']['app_a'];
        unset($catalog['applications']['app_a']);
        $appKey = str_repeat('a', 64);
        $catalog['applications'][$appKey] = $application;

        self::assertArrayHasKey($appKey, $this->process($catalog)['applications']);

        $resourceApplication = new ResourceApplication($appKey, 1, new \DateTimeImmutable('2026-01-01T00:00:00+00:00'));
        self::assertSame($appKey, $resourceApplication->getAppKey());
    }

    public function testPolicyHistoryIsNotHardCodedInTheConfigurationTree(): void
    {
        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['operation_ids'] = ['users.READ', 'users.DELETE'];

        self::assertSame(
            ['users.READ', 'users.DELETE'],
            $this->process($catalog)['applications']['app_a']['scopes']['appA.users.READ']['operation_ids'],
        );
    }

    public function testNewApiScopeCanBeConfiguredWithoutPhpPolicySnapshot(): void
    {
        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.DELETE'] = [
            'enabled' => true,
            'action' => 'DELETE',
            'operation_ids' => ['users.DELETE'],
            'grants' => ['authorization_code', 'client_credentials'],
            'description' => 'Delete users.',
        ];

        self::assertSame(
            ['users.DELETE'],
            $this->process($catalog)['applications']['app_a']['scopes']['appA.users.DELETE']['operation_ids'],
        );
    }

    public function testInvalidCatalogMappingsAreRejected(): void
    {
        $invalidCatalogs = [];

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['audience'] = 'http://api.app-a.example';
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_b']['audience'] = $catalog['applications']['app_a']['audience'];
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['audience'] = 'https://user:password@api.app-a.example';
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['audience'] = 'https://api.app-a.example/#fragment';
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_b']['scope_namespace'] = 'appA';
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['action'] = 'CREATE';
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['operation_ids'] = ['users.READ', 'users.READ'];
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['operation_ids'] = ['users.*'];
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['description'] = '<strong>Read users</strong>';
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['scopes']['appA.users.READ']['description'] = str_repeat('x', 241);
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['applications']['app_a']['unexpected'] = 'not allowed';
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        $catalog['legacy_scopes']['api:read']['enabled'] = true;
        $invalidCatalogs[] = $catalog;

        $catalog = $this->configuredCatalog();
        unset($catalog['identity_scopes']['offline_access']);
        $invalidCatalogs[] = $catalog;

        foreach ($invalidCatalogs as $invalidCatalog) {
            $this->assertInvalidCatalog($invalidCatalog);
        }
    }

    public function testIdentityClaimsMustBeMappedAndOpenidMustIncludeSubject(): void
    {
        $catalog = $this->configuredCatalog();
        $catalog['identity_scopes']['profile']['claims'] = ['password_hash'];
        $this->assertInvalidCatalog($catalog);

        $catalog = $this->configuredCatalog();
        $catalog['identity_scopes']['email']['claims'] = ['unmapped_claim'];
        $this->assertInvalidCatalog($catalog);

        $catalog = $this->configuredCatalog();
        $catalog['identity_scopes']['openid']['claims'] = [];
        $this->assertInvalidCatalog($catalog);
    }

    /**
     * @return array{
     *     version: int,
     *     identity_scopes: array<string, array<string, mixed>>,
     *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array<string, mixed>>}>,
     *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
     * }
     */
    private function configuredCatalog(): array
    {
        $configuration = Yaml::parseFile(dirname(__DIR__, 3).'/config/packages/ciam_scope_registry.yaml');
        self::assertIsArray($configuration);

        $catalogValue = $configuration['app_oidc_protocol'] ?? null;
        self::assertIsArray($catalogValue);

        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array<string, mixed>>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array<string, mixed>>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = $catalogValue;

        return $catalog;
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
    private function process(array $catalog): array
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

    /** @param array<string, mixed> $catalog */
    private function assertInvalidCatalog(array $catalog): void
    {
        try {
            $this->process($catalog);
        } catch (InvalidConfigurationException) {
            return;
        }

        self::fail('The invalid scope catalog was accepted.');
    }
}
