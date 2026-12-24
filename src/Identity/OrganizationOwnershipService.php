<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Entity\OrganizationOwnershipTransfer;
use App\Repository\LocalAccountRepository;
use App\Repository\OrganizationOwnershipTransferRepository;
use App\Repository\OrganizationRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

final readonly class OrganizationOwnershipService
{
    public const CHALLENGE_TTL_SECONDS = 1800;
    public const TARGET_STEP_UP_TTL_SECONDS = AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private OrganizationAuthorizationService $authorization,
        private OrganizationRepository $organizations,
        private LocalAccountRepository $accounts,
        private OrganizationOwnershipTransferRepository $transfers,
        private AccountReauthenticationService $reauthentication,
        private IdentityAuditLogger $audit,
        private IdentityMailer $mailer,
        private ClockInterface $clock,
    ) {
    }

    /** @return list<OrganizationOwnershipTransfer> */
    public function pendingForTarget(LocalAccount $target): array
    {
        if (!$target->isActive()) {
            throw new AccessDeniedException();
        }

        return $this->transfers->findPendingForTarget($target, $this->clock->now());
    }

    /** @return list<OrganizationOwnershipTransfer> */
    public function pendingForOwner(LocalAccount $owner): array
    {
        $organization = $this->authorization->requireOwner($owner);

        return $this->transfers->findPendingForOrganization($organization, $this->clock->now());
    }

    public function requestTransfer(
        LocalAccount $owner,
        int $targetAccountId,
        SessionInterface $session,
    ): OrganizationOwnershipTransfer {
        $organization = $this->requireFreshOwner($owner, $session);
        $target = $this->accounts->findMemberOfOwnerById($owner, $targetAccountId);
        if ($target === null
            || !$target->isActive()
            || !$target->hasVerifiedPrimaryEmail()
            || $target->getId() === $owner->getId()
        ) {
            throw new AccessDeniedException();
        }

        return $this->entityManager->wrapInTransaction(function () use ($owner, $organization, $target, $session): OrganizationOwnershipTransfer {
            $this->entityManager->refresh($organization, LockMode::PESSIMISTIC_WRITE);
            $this->entityManager->refresh($owner, LockMode::PESSIMISTIC_WRITE);
            $currentOrganization = $this->requireFreshOwner($owner, $session);
            if ($currentOrganization->getId() !== $organization->getId()) {
                throw new AccessDeniedException();
            }

            $targetId = $target->getId();
            if ($targetId === null) {
                throw new AccessDeniedException();
            }
            $target = $this->accounts->findMemberOfOwnerById($owner, $targetId);
            if ($target === null
                || !$target->isActive()
                || !$target->hasVerifiedPrimaryEmail()
                || $target->getId() === $owner->getId()
            ) {
                throw new AccessDeniedException();
            }

            $now = $this->clock->now();
            foreach ($this->transfers->findPendingForOrganization($organization, $now) as $pending) {
                $pending->cancel($now);
            }

            $transfer = new OrganizationOwnershipTransfer(
                $organization,
                $owner,
                $target,
                $now,
                $now->add(new \DateInterval('PT'.self::CHALLENGE_TTL_SECONDS.'S')),
            );
            $this->entityManager->persist($transfer);
            $this->audit->recordOrganizationEvent(
                'organization.ownership_transfer_requested',
                $organization,
                $owner,
                $target,
            );
            $this->mailer->sendOwnershipTransferNotification($target);

            return $transfer;
        });
    }

    public function recordTargetConfirmationFailure(LocalAccount $target, int $transferId): void
    {
        $transfer = $this->transfers->findPendingForTargetById($target, $transferId, $this->clock->now());
        if ($transfer === null || !$transfer->isPendingAt($this->clock->now())) {
            return;
        }

        $transfer->failAttempt();
        $this->entityManager->flush();
    }

    public function confirmAsTarget(
        LocalAccount $target,
        int $transferId,
        SessionInterface $session,
    ): void {
        if (!$this->reauthentication->hasFreshSensitiveStepUp($target, $session)) {
            throw new AccessDeniedException();
        }

        $this->entityManager->wrapInTransaction(function () use ($target, $transferId, $session): void {
            $transfer = $this->transfers->findPendingForTargetById($target, $transferId, $this->clock->now());
            if ($transfer === null) {
                throw new AccessDeniedException();
            }

            $this->entityManager->refresh($transfer, LockMode::PESSIMISTIC_WRITE);
            $this->entityManager->refresh($target, LockMode::PESSIMISTIC_WRITE);
            $now = $this->clock->now();
            if (!$transfer->isPendingAt($now)
                || $transfer->getTargetAccount()->getId() !== $target->getId()
                || !$target->isActive()
                || !$target->hasVerifiedPrimaryEmail()
                || !$this->reauthentication->hasFreshSensitiveStepUp($target, $session)
                || $target->getOrganization()->getId() !== $transfer->getOrganization()->getId()
            ) {
                throw new AccessDeniedException();
            }

            $transfer->confirmTarget($now);
            $this->audit->recordOrganizationEvent(
                'organization.ownership_transfer_confirmed',
                $transfer->getOrganization(),
                $target,
                $target,
            );
        });
    }

    public function completeAsOwner(
        LocalAccount $owner,
        int $transferId,
        SessionInterface $session,
    ): void {
        $organization = $this->requireFreshOwner($owner, $session);

        $this->entityManager->wrapInTransaction(function () use ($owner, $organization, $transferId, $session): void {
            $this->entityManager->refresh($organization, LockMode::PESSIMISTIC_WRITE);
            $transfer = $this->transfers->findPendingForOwner($organization, $transferId, $this->clock->now());
            if ($transfer === null) {
                throw new AccessDeniedException();
            }

            $this->entityManager->refresh($transfer, LockMode::PESSIMISTIC_WRITE);
            $this->entityManager->refresh($owner, LockMode::PESSIMISTIC_WRITE);
            $currentOrganization = $this->requireFreshOwner($owner, $session);
            $target = $transfer->getTargetAccount();
            $confirmedAt = $transfer->getTargetConfirmedAt();
            $now = $this->clock->now();

            if ($currentOrganization->getId() !== $organization->getId()
                || !$transfer->isPendingAt($now)
                || $confirmedAt === null
                || $now->getTimestamp() - $confirmedAt->getTimestamp() < 0
                || $now->getTimestamp() - $confirmedAt->getTimestamp() >= self::TARGET_STEP_UP_TTL_SECONDS
                || !$target->isActive()
                || !$target->hasVerifiedPrimaryEmail()
                || $target->getOrganization()->getId() !== $organization->getId()
            ) {
                throw new AccessDeniedException();
            }

            $organization->transferOwnershipTo($target);
            $transfer->complete($now);
            $this->entityManager->flush();
            $this->audit->recordOrganizationEvent(
                'organization.ownership_transferred',
                $organization,
                $owner,
                $target,
            );
        });
    }

    public function cancelAsOwner(
        LocalAccount $owner,
        int $transferId,
        SessionInterface $session,
    ): void {
        $organization = $this->requireFreshOwner($owner, $session);

        $this->entityManager->wrapInTransaction(function () use ($owner, $organization, $transferId, $session): void {
            $this->entityManager->refresh($organization, LockMode::PESSIMISTIC_WRITE);
            $this->entityManager->refresh($owner, LockMode::PESSIMISTIC_WRITE);
            $currentOrganization = $this->requireFreshOwner($owner, $session);
            $transfer = $this->transfers->findPendingForOwner($organization, $transferId, $this->clock->now());

            if ($currentOrganization->getId() !== $organization->getId() || $transfer === null) {
                throw new AccessDeniedException();
            }

            $this->entityManager->refresh($transfer, LockMode::PESSIMISTIC_WRITE);
            $now = $this->clock->now();
            if (!$transfer->isPendingAt($now)) {
                throw new AccessDeniedException();
            }

            $transfer->cancel($now);
            $this->audit->recordOrganizationEvent(
                'organization.ownership_transfer_cancelled',
                $organization,
                $owner,
                $transfer->getTargetAccount(),
            );
        });
    }

    public function recoverOwnership(int $organizationId, int $targetAccountId, string $operator): void
    {
        $this->entityManager->wrapInTransaction(function () use ($organizationId, $targetAccountId, $operator): void {
            $organization = $this->organizations->find($organizationId);
            if (!$organization instanceof Organization) {
                throw new AccessDeniedException();
            }

            $this->entityManager->refresh($organization, LockMode::PESSIMISTIC_WRITE);
            $target = $this->accounts->findMemberOfOrganizationById($organization, $targetAccountId);
            if ($target === null) {
                throw new AccessDeniedException();
            }

            $this->entityManager->refresh($target, LockMode::PESSIMISTIC_WRITE);
            if (!$target->isActive()
                || !$target->hasVerifiedPrimaryEmail()
                || $target->getId() === $organization->getOwnerAccount()->getId()
                || $target->getOrganization()->getId() !== $organization->getId()
            ) {
                throw new AccessDeniedException();
            }

            $organization->transferOwnershipTo($target);
            $this->entityManager->flush();
            $this->audit->recordOrganizationEvent(
                'organization.ownership_recovered',
                $organization,
                null,
                $target,
                $operator,
            );
            foreach ($this->transfers->findPendingForOrganization($organization, $this->clock->now()) as $pending) {
                $pending->cancel($this->clock->now());
            }
            $this->entityManager->flush();
        });
    }

    private function requireFreshOwner(LocalAccount $owner, SessionInterface $session): Organization
    {
        $organization = $this->authorization->requireOwner($owner);
        if (!$this->reauthentication->hasFreshSensitiveStepUp($owner, $session)) {
            throw new AccessDeniedException();
        }

        return $organization;
    }
}
