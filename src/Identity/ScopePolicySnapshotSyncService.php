<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\ScopePolicySnapshot;
use App\Repository\ScopePolicySnapshotRepository;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

final readonly class ScopePolicySnapshotSyncService
{
    /**
     * @param array{
     *     version: int,
     *     identity_scopes: array<string, array<string, mixed>>,
     *     applications: array<string, array{
     *         display_name: string,
     *         scope_namespace: string,
     *         audience: string,
     *         scopes: array<string, array{
     *             enabled: bool,
     *             action: string,
     *             operation_ids: list<string>,
     *             grants: list<string>,
     *             description: string
     *         }>
     *     }>,
     *     legacy_scopes: array<string, array<string, mixed>>
     * } $catalog
     */
    public function __construct(
        private EntityManagerInterface $entityManager,
        private ScopePolicySnapshotRepository $snapshots,
        private ClockInterface $clock,
        #[Autowire('%app.oidc.scope_registry%')]
        private array $catalog,
    ) {
    }

    public function synchronize(): void
    {
        $configuredPolicies = $this->configuredPolicies();
        $snapshots = $this->snapshots->findAll();
        $snapshotsById = [];
        $highestVersion = 0;
        $versionIncreaseRequired = false;
        $version = $this->catalog['version'];

        foreach ($snapshots as $snapshot) {
            $snapshotsById[$snapshot->getScopeId()] = $snapshot;
            $highestVersion = max($highestVersion, $snapshot->getRegistryVersion());

            if ($version < $snapshot->getRegistryVersion()) {
                throw new \DomainException('The CIAM scope registry version cannot decrease.');
            }

            $policy = $configuredPolicies[$snapshot->getScopeId()] ?? null;
            if ($policy === null) {
                if ($snapshot->getRetiredAt() === null) {
                    $versionIncreaseRequired = true;
                }

                continue;
            }

            if ($snapshot->getRetiredAt() !== null) {
                if ($policy['enabled']) {
                    throw new \DomainException(sprintf('Retired API scope ID "%s" cannot be reused.', $snapshot->getScopeId()));
                }

                if (!$snapshot->matchesImmutablePolicy(
                    $policy['application_key'],
                    $policy['scope_namespace'],
                    $policy['audience'],
                    $policy['action'],
                    $policy['enabled'],
                    $policy['grants'],
                    $policy['operation_ids'],
                )) {
                    throw new \DomainException(sprintf('The policy for retired API scope ID "%s" cannot be changed.', $snapshot->getScopeId()));
                }

                continue;
            }

            if (!$policy['enabled'] && $snapshot->isEnabled()) {
                if (!$snapshot->matchesImmutablePolicy(
                    $policy['application_key'],
                    $policy['scope_namespace'],
                    $policy['audience'],
                    $policy['action'],
                    true,
                    $policy['grants'],
                    $policy['operation_ids'],
                )) {
                    throw new \DomainException(sprintf('The policy for API scope ID "%s" is immutable; register a new scope ID and retire the old one.', $snapshot->getScopeId()));
                }

                $versionIncreaseRequired = true;

                continue;
            }

            if ($policy['enabled'] && !$snapshot->isEnabled()) {
                throw new \DomainException(sprintf('Disabled API scope ID "%s" cannot be re-enabled.', $snapshot->getScopeId()));
            }

            if (!$snapshot->matchesImmutablePolicy(
                $policy['application_key'],
                $policy['scope_namespace'],
                $policy['audience'],
                $policy['action'],
                $policy['enabled'],
                $policy['grants'],
                $policy['operation_ids'],
            )) {
                throw new \DomainException(sprintf('The policy for API scope ID "%s" is immutable; register a new scope ID and retire the old one.', $snapshot->getScopeId()));
            }

            if (!$policy['enabled']) {
                $versionIncreaseRequired = true;

                continue;
            }

            if (!$snapshot->hasSamePresentation($policy['display_name'], $policy['description'])) {
                if ($version <= $snapshot->getRegistryVersion()) {
                    throw new \DomainException(sprintf('Presentation changes for API scope ID "%s" require an increased scope registry version.', $snapshot->getScopeId()));
                }

                $versionIncreaseRequired = true;
            }
        }

        foreach ($configuredPolicies as $scopeId => $policy) {
            if (!isset($snapshotsById[$scopeId])) {
                $versionIncreaseRequired = true;
            }
        }

        if ($versionIncreaseRequired && $version <= $highestVersion) {
            throw new \DomainException('Adding, retiring, or changing API scope presentation requires an increased scope registry version.');
        }

        $now = $this->clock->now();
        foreach ($configuredPolicies as $scopeId => $policy) {
            $snapshot = $snapshotsById[$scopeId] ?? null;
            if (!$snapshot instanceof ScopePolicySnapshot) {
                $snapshot = new ScopePolicySnapshot(
                    scopeId: $scopeId,
                    applicationKey: $policy['application_key'],
                    scopeNamespace: $policy['scope_namespace'],
                    audience: $policy['audience'],
                    action: $policy['action'],
                    enabled: $policy['enabled'],
                    grants: $policy['grants'],
                    operationIds: $policy['operation_ids'],
                    displayName: $policy['display_name'],
                    description: $policy['description'],
                    registryVersion: $version,
                );
                if (!$policy['enabled']) {
                    $snapshot->retire($now);
                }
                $this->entityManager->persist($snapshot);

                continue;
            }

            if ($snapshot->getRetiredAt() !== null) {
                $snapshot->advanceRegistryVersion($version);

                continue;
            }

            $snapshot->synchronizePresentation($policy['display_name'], $policy['description'], $version);
            if (!$policy['enabled']) {
                $snapshot->retire($now);
            }
        }

        foreach ($snapshots as $snapshot) {
            if (!isset($configuredPolicies[$snapshot->getScopeId()])) {
                $snapshot->retire($now);
                $snapshot->advanceRegistryVersion($version);
            }
        }
    }

    public function assertCurrentCatalogIsSynchronized(): void
    {
        $configuredPolicies = $this->configuredPolicies();
        $snapshotsById = [];

        foreach ($this->snapshots->findAll() as $snapshot) {
            $scopeId = $snapshot->getScopeId();
            $snapshotsById[$scopeId] = $snapshot;

            if ($snapshot->getRegistryVersion() !== $this->catalog['version']) {
                throw new \DomainException('The CIAM scope registry is not synchronized; run app:ciam:sync-resource-applications before using it.');
            }

            $policy = $configuredPolicies[$scopeId] ?? null;
            if ($snapshot->getRetiredAt() !== null) {
                if ($policy !== null && $policy['enabled']) {
                    throw new \DomainException(sprintf('Retired API scope ID "%s" cannot be reused.', $scopeId));
                }

                if ($policy !== null && !$snapshot->matchesImmutablePolicy(
                    $policy['application_key'],
                    $policy['scope_namespace'],
                    $policy['audience'],
                    $policy['action'],
                    $policy['enabled'],
                    $policy['grants'],
                    $policy['operation_ids'],
                )) {
                    throw new \DomainException(sprintf('The policy for retired API scope ID "%s" cannot be changed.', $scopeId));
                }

                continue;
            }

            if ($policy === null) {
                throw new \DomainException('The CIAM scope registry is not synchronized; run app:ciam:sync-resource-applications before using it.');
            }

            if ($snapshot->isEnabled() !== $policy['enabled']) {
                if ($policy['enabled']) {
                    throw new \DomainException(sprintf('Disabled API scope ID "%s" cannot be re-enabled.', $scopeId));
                }

                throw new \DomainException('The CIAM scope registry is not synchronized; run app:ciam:sync-resource-applications before using it.');
            }

            if (!$snapshot->matchesImmutablePolicy(
                $policy['application_key'],
                $policy['scope_namespace'],
                $policy['audience'],
                $policy['action'],
                $policy['enabled'],
                $policy['grants'],
                $policy['operation_ids'],
            )) {
                throw new \DomainException(sprintf('The policy for API scope ID "%s" is immutable; register a new scope ID and retire the old one.', $scopeId));
            }

            if (!$policy['enabled'] || !$snapshot->hasSamePresentation($policy['display_name'], $policy['description'])) {
                throw new \DomainException(sprintf('The policy for API scope ID "%s" is immutable; register a new scope ID and retire the old one.', $scopeId));
            }
        }

        foreach ($configuredPolicies as $scopeId => $policy) {
            if (!isset($snapshotsById[$scopeId])) {
                throw new \DomainException('The CIAM scope registry is not synchronized; run app:ciam:sync-resource-applications before using it.');
            }
        }
    }

    /**
     * @return array<string, array{
     *     application_key: string,
     *     scope_namespace: string,
     *     audience: string,
     *     action: string,
     *     enabled: bool,
     *     grants: list<string>,
     *     operation_ids: list<string>,
     *     display_name: string,
     *     description: string
     * }>
     */
    private function configuredPolicies(): array
    {
        $policies = [];
        foreach ($this->catalog['applications'] as $applicationKey => $application) {
            foreach ($application['scopes'] as $scopeId => $scope) {
                $policies[$scopeId] = [
                    'application_key' => $applicationKey,
                    'scope_namespace' => $application['scope_namespace'],
                    'audience' => $application['audience'],
                    'action' => $scope['action'],
                    'enabled' => $scope['enabled'],
                    'grants' => $scope['grants'],
                    'operation_ids' => $scope['operation_ids'],
                    'display_name' => $application['display_name'],
                    'description' => $scope['description'],
                ];
            }
        }

        return $policies;
    }
}
