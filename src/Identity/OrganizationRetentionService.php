<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Repository\IdentityAuditEventRepository;
use App\Repository\OrganizationRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

final readonly class OrganizationRetentionService
{
    private const PREVIEW_SESSION_KEY = '_organization_audit_retention_preview';
    private const PREVIEW_TTL_SECONDS = 300;
    private const SWEEP_BATCH_SIZE = 500;
    private const MAX_BATCHES_PER_ORGANIZATION = 20;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private OrganizationAuthorizationService $authorization,
        private OrganizationRepository $organizations,
        private IdentityAuditEventRepository $auditEvents,
        private IdentityAuditLogger $audit,
        private LegalConsentRetentionPolicy $consentRetention,
        private AccountReauthenticationService $reauthentication,
        private ClockInterface $clock,
        private int $unattributedAuditRetentionDays,
    ) {
        if ($unattributedAuditRetentionDays < 30 || $unattributedAuditRetentionDays > 3650) {
            throw new \InvalidArgumentException('Unattributed audit retention must be between 30 and 3650 days.');
        }
    }

    public function preview(
        LocalAccount $owner,
        int $requestedDays,
        SessionInterface $session,
    ): OrganizationRetentionPreview {
        $organization = $this->requireFreshOwner($owner, $session);
        self::assertDays($requestedDays);
        $cutoff = $this->clock->now()->sub(new \DateInterval('P'.$requestedDays.'D'));
        $count = $this->auditEvents->countExpiredForOrganization($organization, $cutoff);
        $organizationId = $organization->getId();
        $ownerId = $owner->getId();

        if ($organizationId === null || $ownerId === null) {
            throw new AccessDeniedException();
        }

        $session->set(self::PREVIEW_SESSION_KEY, [
            'organization_id' => $organizationId,
            'owner_id' => $ownerId,
            'days' => $requestedDays,
            'event_count' => $count,
            'created_at' => $this->clock->now()->getTimestamp(),
        ]);

        return new OrganizationRetentionPreview(
            $organization->getAuditRetentionDays(),
            $requestedDays,
            $count,
            $cutoff,
        );
    }

    public function pendingPreview(LocalAccount $owner, SessionInterface $session): ?OrganizationRetentionPreview
    {
        $organization = $this->authorization->requireOwner($owner);
        $preview = $session->get(self::PREVIEW_SESSION_KEY);
        $ownerId = $owner->getId();
        $organizationId = $organization->getId();
        $now = $this->clock->now();

        if (!is_array($preview)) {
            $session->remove(self::PREVIEW_SESSION_KEY);

            return null;
        }

        $days = $preview['days'] ?? null;
        $eventCount = $preview['event_count'] ?? null;
        $createdAt = $preview['created_at'] ?? null;

        if ($ownerId === null
            || $organizationId === null
            || ($preview['organization_id'] ?? null) !== $organizationId
            || ($preview['owner_id'] ?? null) !== $ownerId
            || !is_int($days)
            || $days < 30
            || $days > 3650
            || !is_int($eventCount)
            || $eventCount < 0
            || !is_int($createdAt)
        ) {
            $session->remove(self::PREVIEW_SESSION_KEY);

            return null;
        }

        $elapsed = $now->getTimestamp() - $createdAt;
        if ($elapsed < 0 || $elapsed > self::PREVIEW_TTL_SECONDS) {
            $session->remove(self::PREVIEW_SESSION_KEY);

            return null;
        }

        return new OrganizationRetentionPreview(
            $organization->getAuditRetentionDays(),
            $days,
            $eventCount,
            $now->setTimestamp($createdAt)->sub(new \DateInterval('P'.$days.'D')),
        );
    }

    public function confirm(
        LocalAccount $owner,
        int $requestedDays,
        string $confirmation,
        SessionInterface $session,
    ): int {
        $organization = $this->requireFreshOwner($owner, $session);
        self::assertDays($requestedDays);
        $preview = $session->get(self::PREVIEW_SESSION_KEY);
        $now = $this->clock->now();
        $ownerId = $owner->getId();
        $organizationId = $organization->getId();

        if ($ownerId === null
            || $organizationId === null
            || $confirmation !== 'DELETE EXPIRED AUDIT EVENTS'
            || !is_array($preview)
            || ($preview['organization_id'] ?? null) !== $organizationId
            || ($preview['owner_id'] ?? null) !== $ownerId
            || ($preview['days'] ?? null) !== $requestedDays
            || !is_int($preview['event_count'] ?? null)
            || !is_int($preview['created_at'] ?? null)
            || $now->getTimestamp() - $preview['created_at'] < 0
            || $now->getTimestamp() - $preview['created_at'] > self::PREVIEW_TTL_SECONDS
        ) {
            throw new AccessDeniedException();
        }

        $expectedCount = $preview['event_count'];
        $deletedCount = $this->entityManager->wrapInTransaction(function () use (
            $owner,
            $organization,
            $requestedDays,
            $expectedCount,
            $session,
        ): ?int {
            $this->entityManager->refresh($organization, LockMode::PESSIMISTIC_WRITE);
            $this->entityManager->refresh($owner, LockMode::PESSIMISTIC_WRITE);
            $currentOrganization = $this->requireFreshOwner($owner, $session);
            if ($currentOrganization->getId() !== $organization->getId()) {
                throw new AccessDeniedException();
            }

            $cutoff = $this->clock->now()->sub(new \DateInterval('P'.$requestedDays.'D'));
            $actualCount = $this->auditEvents->countExpiredForOrganization($currentOrganization, $cutoff);

            if ($actualCount !== $expectedCount) {
                return null;
            }

            $deletedCount = $this->auditEvents->deleteExpiredForOrganization($currentOrganization, $cutoff);
            $remainingCount = $this->auditEvents->countExpiredForOrganization($currentOrganization, $cutoff);

            if ($deletedCount !== $expectedCount || $remainingCount !== 0) {
                throw new OrganizationRetentionCleanupFailed();
            }

            $currentOrganization->setAuditRetentionDays($requestedDays);
            $this->entityManager->flush();
            $this->audit->recordOrganizationEvent(
                'organization.audit_retention_updated',
                $currentOrganization,
                $owner,
                null,
            );

            return $deletedCount;
        });

        if ($deletedCount === null) {
            throw new OrganizationRetentionPreviewChanged();
        }

        $session->remove(self::PREVIEW_SESSION_KEY);

        return $deletedCount;
    }

    /** @return array{audit_events_deleted: int, consent_evidence_deleted: int, consent_retention_configured: bool} */
    public function sweepExpired(): array
    {
        /** @var list<Organization> $organizations */
        $organizations = $this->organizations->findAll();
        $auditEventsDeleted = 0;

        foreach ($organizations as $organization) {
            $cutoff = $this->clock->now()->sub(new \DateInterval('P'.$organization->getAuditRetentionDays().'D'));
            for ($batch = 0; $batch < self::MAX_BATCHES_PER_ORGANIZATION; ++$batch) {
                $deleted = $this->auditEvents->deleteExpiredBatchForOrganization(
                    $organization,
                    $cutoff,
                    self::SWEEP_BATCH_SIZE,
                );
                $auditEventsDeleted += $deleted;
                if ($deleted < self::SWEEP_BATCH_SIZE) {
                    break;
                }
            }
        }

        $cutoff = $this->clock->now()->sub(new \DateInterval('P'.$this->unattributedAuditRetentionDays.'D'));
        for ($batch = 0; $batch < self::MAX_BATCHES_PER_ORGANIZATION; ++$batch) {
            $deleted = $this->auditEvents->deleteExpiredBatchUnattributed($cutoff, self::SWEEP_BATCH_SIZE);
            $auditEventsDeleted += $deleted;
            if ($deleted < self::SWEEP_BATCH_SIZE) {
                break;
            }
        }

        $consentEvidenceDeleted = 0;
        if ($this->consentRetention->isConfigured()) {
            $cutoff = $this->clock->now()->sub(new \DateInterval('P'.$this->consentRetention->days().'D'));
            $connection = $this->entityManager->getConnection();
            for ($batch = 0; $batch < self::MAX_BATCHES_PER_ORGANIZATION; ++$batch) {
                $deleted = filter_var($connection->executeStatement(
                    'DELETE FROM account_legal_consents WHERE id IN (SELECT id FROM account_legal_consents WHERE account_id IS NULL AND privacy_accepted_at < :cutoff ORDER BY privacy_accepted_at ASC LIMIT :batch_size)',
                    ['cutoff' => $cutoff, 'batch_size' => self::SWEEP_BATCH_SIZE],
                    ['cutoff' => Types::DATETIMETZ_IMMUTABLE],
                ), FILTER_VALIDATE_INT);
                if (!is_int($deleted)) {
                    throw new \UnexpectedValueException('The consent retention sweep received an invalid affected-row count.');
                }

                $consentEvidenceDeleted += $deleted;
                if ($deleted < self::SWEEP_BATCH_SIZE) {
                    break;
                }
            }
        }

        return [
            'audit_events_deleted' => $auditEventsDeleted,
            'consent_evidence_deleted' => $consentEvidenceDeleted,
            'consent_retention_configured' => $this->consentRetention->isConfigured(),
        ];
    }

    private function requireFreshOwner(LocalAccount $owner, SessionInterface $session): Organization
    {
        $organization = $this->authorization->requireOwner($owner);
        if (!$this->reauthentication->hasFreshSensitiveStepUp($owner, $session)) {
            throw new AccessDeniedException();
        }

        return $organization;
    }

    private static function assertDays(int $days): void
    {
        if ($days < 30 || $days > 3650) {
            throw new \InvalidArgumentException('Audit retention must be between 30 and 3650 days.');
        }
    }
}
