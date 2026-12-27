<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Identity\ScopePolicySnapshotSyncService;

final readonly class CiamScopeRegistry
{
    /**
     * @var array<string, array{
     *     description: string,
     *     grants: list<string>,
     *     operation_ids: list<string>,
     *     resource_key: ?string,
     *     resource_name: ?string
     * }>
     */
    private array $scopes;

    /** @var array<string, list<string>> */
    private array $identityScopeClaims;

    /**
     * @var array{
     *     applications: list<array{
     *         app_key: string,
     *         audience: string,
     *         display_name: string,
     *         scopes: array<string, array{action: string, description: string, operation_ids: list<string>}>
     *     }>,
     *     version: int
     * }
     */
    private array $publicProjection;

    /** @var array<string, non-empty-string> */
    private array $resourceAudiences;

    /** @var non-empty-string|null */
    private ?string $userInfoAudience;

    private int $version;

    /**
     * @param array{
     *     version: int,
     *     identity_scopes: array<string, array{grants: list<string>, claims: list<string>, consent_required: bool, description: string}>,
     *     applications: array<string, array{display_name: string, scope_namespace: string, audience: string, scopes: array<string, array{enabled: bool, action: string, operation_ids: list<string>, grants: list<string>, description: string}>}>,
     *     legacy_scopes: array<string, array{enabled: bool, audience: string}>
     * } $catalog
     */
    public function __construct(
        array $catalog,
        ?string $identityPublicBaseUrl = null,
        ?ScopePolicySnapshotSyncService $scopePolicySnapshotSync = null,
    ) {
        $scopePolicySnapshotSync?->assertCurrentCatalogIsSynchronized();
        $this->version = $catalog['version'];
        $userInfoAudience = $identityPublicBaseUrl === null
            ? null
            : rtrim($identityPublicBaseUrl, '/').'/userinfo';
        $this->userInfoAudience = $userInfoAudience;
        $resourceAudiences = [];
        if ($identityPublicBaseUrl !== null) {
            foreach ($catalog['applications'] as $application) {
                if ($application['audience'] === $this->userInfoAudience) {
                    throw new \InvalidArgumentException('An API audience must not match the canonical UserInfo URI.');
                }
            }
        }

        $scopes = [];
        $identityScopeClaims = [];
        $publicApplications = [];
        foreach ($catalog['identity_scopes'] as $identifier => $scope) {
            $identityScopeClaims[$identifier] = $scope['claims'];
            $scopes[$identifier] = [
                'description' => $scope['description'],
                'grants' => $scope['grants'],
                'operation_ids' => [],
                'resource_key' => null,
                'resource_name' => null,
            ];
        }

        foreach ($catalog['applications'] as $appKey => $application) {
            if ($application['audience'] === '') {
                throw new \InvalidArgumentException('A resource audience must not be empty.');
            }
            $resourceAudiences[$appKey] = $application['audience'];
            $publicScopes = [];
            foreach ($application['scopes'] as $identifier => $scope) {
                if (!$scope['enabled']) {
                    continue;
                }

                $publicScopes[$identifier] = [
                    'action' => $scope['action'],
                    'description' => $scope['description'],
                    'operation_ids' => $scope['operation_ids'],
                ];
                $scopes[$identifier] = [
                    'description' => $scope['description'],
                    'grants' => $scope['grants'],
                    'operation_ids' => $scope['operation_ids'],
                    'resource_key' => $appKey,
                    'resource_name' => $application['display_name'],
                ];
            }

            ksort($publicScopes, SORT_STRING);
            $publicApplications[$appKey] = [
                'app_key' => $appKey,
                'audience' => $application['audience'],
                'display_name' => $application['display_name'],
                'scopes' => $publicScopes,
            ];
        }

        ksort($publicApplications, SORT_STRING);
        $this->publicProjection = [
            'applications' => array_values($publicApplications),
            'version' => $catalog['version'],
        ];
        $this->scopes = $scopes;
        $this->identityScopeClaims = $identityScopeClaims;
        $this->resourceAudiences = $resourceAudiences;
    }

    /**
     * @return array{
     *     applications: list<array{
     *         app_key: string,
     *         audience: string,
     *         display_name: string,
     *         scopes: array<string, array{action: string, description: string, operation_ids: list<string>}>
     *     }>,
     *     version: int
     * }
     */
    public function publicProjection(): array
    {
        return $this->publicProjection;
    }

    /**
     * @return list<string>
     */
    public function availableScopes(): array
    {
        /** @var list<string> $identifiers */
        $identifiers = array_keys($this->scopes);

        return $identifiers;
    }

    public function isEnabled(string $identifier): bool
    {
        return isset($this->scopes[$identifier]);
    }

    /** @return list<string> */
    public function identityScopeIdentifiers(): array
    {
        return array_keys($this->identityScopeClaims);
    }

    /**
     * @param list<string> $identifiers
     *
     * @return list<string>
     */
    public function claimsForIdentityScopes(array $identifiers): array
    {
        $claims = [];
        foreach ($identifiers as $identifier) {
            foreach ($this->identityScopeClaims[$identifier] ?? [] as $claim) {
                $claims[$claim] = true;
            }
        }

        return array_keys($claims);
    }

    /**
     * @param list<string> $identifiers
     *
     * @return list<non-empty-string>|null
     */
    public function audiencesForScopes(array $identifiers): ?array
    {
        $audiences = [];
        foreach ($identifiers as $identifier) {
            $scope = $this->scopes[$identifier] ?? null;
            if ($scope === null) {
                return null;
            }

            $resourceKey = $scope['resource_key'];
            if ($resourceKey === null) {
                continue;
            }

            $audience = $this->resourceAudiences[$resourceKey] ?? null;
            if ($audience === null) {
                return null;
            }
            $audiences[] = $audience;
        }

        if (in_array('openid', $identifiers, true)) {
            if ($this->userInfoAudience === null) {
                return null;
            }
            $audiences[] = $this->userInfoAudience;
        }

        return array_values(array_unique($audiences));
    }

    /** @return non-empty-string|null */
    public function userInfoAudience(): ?string
    {
        return $this->userInfoAudience;
    }

    public function resourceAudience(string $resourceKey): ?string
    {
        return $this->resourceAudiences[$resourceKey] ?? null;
    }

    public function resourceKeyForScope(string $identifier): ?string
    {
        return $this->scopes[$identifier]['resource_key'] ?? null;
    }

    /**
     * @param list<string> $identifiers
     *
     * @return list<string>|null
     */
    public function resourceKeysForScopes(array $identifiers): ?array
    {
        $resourceKeys = [];
        foreach ($identifiers as $identifier) {
            $scope = $this->scopes[$identifier] ?? null;
            if ($scope === null) {
                return null;
            }
            if ($scope['resource_key'] !== null) {
                $resourceKeys[] = $scope['resource_key'];
            }
        }

        return array_values(array_unique($resourceKeys));
    }

    /** @param list<string> $identifiers
     * @return list<string>
     */
    public function scopesForResource(string $resourceKey, array $identifiers): array
    {
        $scopes = [];
        foreach ($identifiers as $identifier) {
            if (($this->scopes[$identifier]['resource_key'] ?? null) === $resourceKey) {
                $scopes[] = $identifier;
            }
        }

        return $scopes;
    }

    public function version(): int
    {
        return $this->version;
    }

    public function allowsGrant(string $identifier, string $grantType): bool
    {
        $scope = $this->scopes[$identifier] ?? null;
        if ($scope === null) {
            return false;
        }

        if ($grantType === 'refresh_token') {
            return true;
        }

        return in_array($grantType, $scope['grants'], true);
    }

    public function permitsOperation(string $identifier, string $operationId): bool
    {
        $scope = $this->scopes[$identifier] ?? null;

        return $scope !== null
            && $scope['resource_key'] !== null
            && in_array($operationId, $scope['operation_ids'], true);
    }

    /**
     * @return array{id: string, description: string, resource_key: ?string, resource_name: ?string}|null
     */
    public function consentMetadata(string $identifier): ?array
    {
        $scope = $this->scopes[$identifier] ?? null;
        if ($scope === null) {
            return null;
        }

        return [
            'id' => $identifier,
            'description' => $scope['description'],
            'resource_key' => $scope['resource_key'],
            'resource_name' => $scope['resource_name'],
        ];
    }

    /**
     * @return array<string, string>
     */
    public function openApiScopes(): array
    {
        $scopes = [];
        foreach ($this->scopes as $identifier => $scope) {
            $scopes[$identifier] = $scope['description'];
        }

        return $scopes;
    }

    /**
     * @return array<string, string>
     */
    public function openApiApiScopes(): array
    {
        $scopes = [];
        foreach ($this->scopes as $identifier => $scope) {
            if ($scope['resource_key'] !== null) {
                $scopes[$identifier] = $scope['description'];
            }
        }

        return $scopes;
    }
}
