<?php

declare(strict_types=1);

namespace App\Tests\Unit\Contract;

use App\DependencyInjection\CiamScopeRegistryConfiguration;
use App\Oidc\CiamScopeRegistry;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\Yaml\Yaml;

final class CiamConformanceVectorsTest extends TestCase
{
    public function testLanguageNeutralVectorsCoverThePublishedDecisionContract(): void
    {
        $document = $this->loadVectors();
        self::assertSame(1, $document['contract_version']);
        self::assertSame(1, $document['scope_registry_version']);

        $vectorIds = array_column($document['vectors'], 'id');
        self::assertSame([
            'app-a-web-identity-only-login',
            'consumer-machine-app-a',
            'consumer-delegated-app-b',
            'delegated-refresh-rechecks-current-permissions',
            'mixed-app-a-app-b-token',
            'app-a-token-at-app-b',
            'revoked-token-before-expiry',
            'unknown-scope-rejected',
            'active-token-wrong-operation',
            'routine-key-rotation-overlap',
            'app-c-safe-onboarding',
            'introspection-outage-fails-closed',
        ], $vectorIds);
    }

    public function testScopePolicyVectorsExecuteAgainstTheRuntimeRegistry(): void
    {
        $document = $this->loadVectors();
        /** @var array<string, array{id: string, input: array<string, mixed>, expected: array<string, mixed>}> $vectorsById */
        $vectorsById = array_column($document['vectors'], null, 'id');
        $registry = $this->registry($document['issuer']);

        $identity = $vectorsById['app-a-web-identity-only-login']['input'];
        $identityScopes = $this->stringList($identity['requested_scopes'] ?? null);
        $this->assertVectorValues($vectorsById, 'app-a-web-identity-only-login', [
            'access_token_audiences' => $registry->audiencesForScopes($identityScopes),
            'api_authorization' => $registry->resourceKeysForScopes($identityScopes) === [] ? 'deny' : 'allow',
        ]);

        $machine = $vectorsById['consumer-machine-app-a']['input'];
        $machineScopes = $this->stringList($machine['requested_scopes'] ?? null);
        $this->assertVectorValues($vectorsById, 'consumer-machine-app-a', [
            'token_audiences' => $registry->audiencesForScopes($machineScopes),
            'resource_scope' => implode(' ', $registry->scopesForResource('app_a', $machineScopes)),
            'api_status' => $this->resourceStatus($registry, $machineScopes, 'app_a', $this->stringValue($machine['operation_id'] ?? null)),
        ]);

        $delegated = $vectorsById['consumer-delegated-app-b']['input'];
        $delegatedScopes = $this->stringList($delegated['user_consent'] ?? null);
        $metadata = $registry->consentMetadata($delegatedScopes[0]);
        self::assertIsArray($metadata);
        $this->assertVectorValues($vectorsById, 'consumer-delegated-app-b', [
            'consent_rows' => [[
                'scope_id' => $metadata['id'],
                'api' => $metadata['resource_name'],
                'description' => $metadata['description'],
            ]],
            'resource_scope' => implode(' ', $registry->scopesForResource('app_b', $delegatedScopes)),
            'api_status' => $this->resourceStatus($registry, $delegatedScopes, 'app_b', $this->stringValue($delegated['operation_id'] ?? null)),
        ]);

        $refresh = $vectorsById['delegated-refresh-rechecks-current-permissions']['input'];
        $originalScopes = $this->stringList($refresh['original_scopes'] ?? null);
        $renewalAllowed = ($refresh['client_grants_still_allow_original_scopes'] ?? false)
            && ($refresh['catalog_mappings_still_enabled'] ?? false)
            && ($refresh['delegated_consent_still_current'] ?? false)
            && array_all($originalScopes, fn (string $scope): bool => $registry->isEnabled($scope) && $registry->allowsGrant($scope, 'refresh_token'));
        $this->assertVectorValues($vectorsById, 'delegated-refresh-rechecks-current-permissions', [
            'renewal_allowed' => $renewalAllowed,
            'renewed_scopes' => $renewalAllowed ? $originalScopes : [],
            'new_scope_added' => in_array($refresh['new_scope_requested'] ?? null, $originalScopes, true),
        ]);

        $mixed = $vectorsById['mixed-app-a-app-b-token']['input'];
        $mixedScopes = $this->stringList($mixed['granted_scopes'] ?? null);
        $this->assertVectorValues($vectorsById, 'mixed-app-a-app-b-token', [
            'token_audiences' => $registry->audiencesForScopes($mixedScopes),
            'app_a_scopes' => implode(' ', $registry->scopesForResource('app_a', $mixedScopes)),
            'app_b_scopes' => implode(' ', $registry->scopesForResource('app_b', $mixedScopes)),
            'app_a_operation_users_read' => $this->resourceStatus($registry, $mixedScopes, 'app_a', 'users.READ'),
            'app_b_operation_orders_read' => $this->resourceStatus($registry, $mixedScopes, 'app_b', 'orders.READ'),
        ]);

        $crossResource = $vectorsById['app-a-token-at-app-b']['input'];
        $crossScopes = $this->stringList($crossResource['token_scopes'] ?? null);
        $this->assertVectorValues($vectorsById, 'app-a-token-at-app-b', [
            'token_audiences' => $registry->audiencesForScopes($crossScopes),
            'introspection_resource_scope' => implode(' ', $registry->scopesForResource('app_b', $crossScopes)),
            'app_b_status' => $this->resourceStatus($registry, $crossScopes, 'app_b', $this->stringValue($crossResource['operation_id'] ?? null)),
        ]);

        $unknownScope = $this->stringValue($vectorsById['unknown-scope-rejected']['input']['scope'] ?? null);
        $this->assertVectorValues($vectorsById, 'unknown-scope-rejected', [
            'token_endpoint_error' => $registry->isEnabled($unknownScope) ? null : 'invalid_scope',
            'introspection_active_for_inconsistent_existing_token' => $registry->audiencesForScopes([$unknownScope]) !== null,
            'api_status_for_inactive_token' => $registry->isEnabled($unknownScope) ? 403 : 401,
        ]);

        $wrongOperation = $vectorsById['active-token-wrong-operation']['input'];
        $wrongScopes = $this->stringList($wrongOperation['token_scopes'] ?? null);
        $this->assertVectorValues($vectorsById, 'active-token-wrong-operation', [
            'api_status' => $this->resourceStatus($registry, $wrongScopes, 'app_a', $this->stringValue($wrongOperation['operation_id'] ?? null)),
        ]);
    }

    /** @return array{contract_version: 1, issuer: non-empty-string, scope_registry_version: 1, vectors: list<array{id: string, input: array<string, mixed>, expected: array<string, mixed>}>} */
    private function loadVectors(): array
    {
        $contents = file_get_contents(dirname(__DIR__, 3).'/wiki/ciam-conformance-vectors.json');
        self::assertIsString($contents);
        $decoded = json_decode($contents, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertSame(1, $decoded['contract_version'] ?? null);
        self::assertSame(1, $decoded['scope_registry_version'] ?? null);
        self::assertIsString($decoded['issuer'] ?? null);
        self::assertNotSame('', $decoded['issuer']);
        self::assertIsArray($decoded['vectors'] ?? null);
        self::assertTrue(array_is_list($decoded['vectors']));

        $vectors = [];
        foreach ($decoded['vectors'] as $vector) {
            self::assertIsArray($vector);
            self::assertIsString($vector['id'] ?? null);
            self::assertIsArray($vector['input'] ?? null);
            self::assertIsArray($vector['expected'] ?? null);
            /* @var array{id: string, input: array<string, mixed>, expected: array<string, mixed>} $vector */
            $vectors[] = $vector;
        }

        /** @var non-empty-string $issuer */
        $issuer = $decoded['issuer'];

        return [
            'contract_version' => 1,
            'issuer' => $issuer,
            'scope_registry_version' => 1,
            'vectors' => $vectors,
        ];
    }

    private function registry(string $issuer): CiamScopeRegistry
    {
        $configuration = Yaml::parseFile(dirname(__DIR__, 3).'/config/packages/ciam_scope_registry.yaml');
        self::assertIsArray($configuration);
        self::assertIsArray($configuration['app_oidc_protocol'] ?? null);

        /** @var array{
         *     version: int,
         *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
         *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
         *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
         * } $catalog */
        $catalog = (new Processor())->processConfiguration(
            new CiamScopeRegistryConfiguration(),
            [$configuration['app_oidc_protocol']],
        );

        return new CiamScopeRegistry($catalog, $issuer);
    }

    /** @param list<string> $scopes */
    private function resourceStatus(CiamScopeRegistry $registry, array $scopes, string $resourceKey, string $operationId): int
    {
        $audiences = $registry->audiencesForScopes($scopes);
        if ($audiences === null) {
            return 401;
        }

        if (!in_array($registry->resourceAudience($resourceKey), $audiences, true)) {
            return 403;
        }

        foreach ($registry->scopesForResource($resourceKey, $scopes) as $scope) {
            if ($registry->permitsOperation($scope, $operationId)) {
                return 200;
            }
        }

        return 403;
    }

    /** @return list<string> */
    private function stringList(mixed $value): array
    {
        self::assertIsArray($value);
        self::assertTrue(array_is_list($value));

        $strings = [];
        foreach ($value as $item) {
            $strings[] = $this->stringValue($item);
        }

        return $strings;
    }

    private function stringValue(mixed $value): string
    {
        self::assertIsString($value);

        return $value;
    }

    /** @param array<string, array{id: string, input: array<string, mixed>, expected: array<string, mixed>}> $vectors
     * @param array<string, mixed> $actual
     */
    private function assertVectorValues(array $vectors, string $id, array $actual): void
    {
        foreach ($actual as $key => $value) {
            self::assertArrayHasKey($key, $vectors[$id]['expected'], sprintf('Vector "%s" omits computed field "%s".', $id, $key));
            self::assertSame($vectors[$id]['expected'][$key], $value, sprintf('CIAM scope-policy vector "%s" field "%s" did not match.', $id, $key));
        }
    }
}
