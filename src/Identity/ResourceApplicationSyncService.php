<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\ResourceApplication;
use App\Repository\ResourceApplicationRepository;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;

final readonly class ResourceApplicationSyncService
{
    /**
     * @param array{
     *     version: int,
     *     applications: array<string, array<string, mixed>>,
     *     identity_scopes: array<string, mixed>,
     *     legacy_scopes: array<string, mixed>
     * } $catalog
     */
    public function __construct(
        private EntityManagerInterface $entityManager,
        private ResourceApplicationRepository $applications,
        private ScopePolicySnapshotSyncService $scopePolicies,
        private ClockInterface $clock,
        #[\Symfony\Component\DependencyInjection\Attribute\Autowire('%app.oidc.scope_registry%')]
        private array $catalog,
    ) {
    }

    /** @return array{created: int, version_updated: int, disabled: int, version: int} */
    public function synchronize(): array
    {
        $now = $this->clock->now();
        $this->scopePolicies->synchronize();
        $configuredKeys = array_fill_keys(array_keys($this->catalog['applications']), true);
        $created = 0;
        $versionUpdated = 0;
        $disabled = 0;

        foreach (array_keys($this->catalog['applications']) as $appKey) {
            $application = $this->applications->find($appKey);
            if (!$application instanceof ResourceApplication) {
                $this->entityManager->persist(new ResourceApplication($appKey, $this->catalog['version'], $now));
                ++$created;
                continue;
            }

            if ($application->getCatalogVersion() !== $this->catalog['version']) {
                $application->loadCatalogVersion($this->catalog['version'], $now);
                ++$versionUpdated;
            }
        }

        foreach ($this->applications->findAll() as $application) {
            if (!isset($configuredKeys[$application->getAppKey()])) {
                if ($application->isEnabled()) {
                    $application->setEnabled(false, $now);
                    ++$disabled;
                }

                if ($application->getCatalogVersion() !== $this->catalog['version']) {
                    $application->loadCatalogVersion($this->catalog['version'], $now);
                    ++$versionUpdated;
                }
            }
        }

        $this->entityManager->flush();

        return [
            'created' => $created,
            'version_updated' => $versionUpdated,
            'disabled' => $disabled,
            'version' => $this->catalog['version'],
        ];
    }
}
