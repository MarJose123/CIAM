<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\ResourceApplication;
use App\Oidc\CiamScopeRegistry;
use App\Repository\ResourceApplicationRepository;
use App\Repository\ResourceServerCredentialRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;

final readonly class ResourceApplicationActivationService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private ResourceApplicationRepository $applications,
        private ResourceServerCredentialRepository $credentials,
        private CiamScopeRegistry $scopeRegistry,
        private IdentityAuditLogger $auditLogger,
        private ClockInterface $clock,
    ) {
    }

    public function activate(string $appKey): bool
    {
        if (preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $appKey) !== 1
            || $this->scopeRegistry->resourceAudience($appKey) === null
        ) {
            return false;
        }

        $application = $this->applications->find($appKey);
        if (!$application instanceof ResourceApplication) {
            return false;
        }

        return $this->entityManager->wrapInTransaction(function () use ($application, $appKey): bool {
            $this->entityManager->lock($application, LockMode::PESSIMISTIC_WRITE);
            $this->entityManager->refresh($application);

            if ($application->getCatalogVersion() !== $this->scopeRegistry->version()) {
                return false;
            }

            $now = $this->clock->now();
            foreach ($this->credentials->findActiveForApplication($application) as $credential) {
                if ($credential->isActiveAt($now)) {
                    if (!$application->isEnabled()) {
                        $application->setEnabled(true, $now);
                        $this->auditLogger->recordResourceApplicationActivation($appKey);
                    }

                    return true;
                }
            }

            return false;
        });
    }
}
