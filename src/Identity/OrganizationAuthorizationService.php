<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Repository\LocalAccountRepository;
use App\Repository\OrganizationRepository;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

final readonly class OrganizationAuthorizationService
{
    public function __construct(
        private OrganizationRepository $organizations,
        private LocalAccountRepository $accounts,
        private Security $security,
    ) {
    }

    public function currentOwner(): LocalAccount
    {
        $actor = $this->security->getUser();

        if (!$actor instanceof LocalAccount) {
            throw new AccessDeniedException();
        }

        $this->requireOwner($actor);

        return $actor;
    }

    public function isOrganizationOwner(LocalAccount $account): bool
    {
        return $account->isActive() && $this->organizations->findOwnedBy($account) !== null;
    }

    public function requireOwner(LocalAccount $actor): Organization
    {
        $organization = $this->organizations->findOwnedBy($actor);

        if (!$actor->isActive()
            || $organization === null
        ) {
            throw new AccessDeniedException();
        }

        return $organization;
    }

    public function requireVerifiedOwner(LocalAccount $actor): Organization
    {
        $organization = $this->requireOwner($actor);
        if (!$actor->hasVerifiedPrimaryEmail()) {
            throw new AccessDeniedException();
        }

        return $organization;
    }

    public function requireMemberManagement(LocalAccount $actor, LocalAccount $target): Organization
    {
        $organization = $this->requireOwner($actor);
        $actorId = $actor->getId();
        $targetId = $target->getId();

        if ($actorId === null
            || $targetId === null
            || $actorId === $targetId
            || $this->accounts->findMemberOfOwnerById($actor, $targetId) === null
        ) {
            throw new AccessDeniedException();
        }

        return $organization;
    }

    public function verifiedOwnerEmailForMember(LocalAccount $member): ?string
    {
        if (!$member->isActive()) {
            throw new AccessDeniedException();
        }

        $organization = $member->getOrganization();
        $owner = $organization->getOwnerAccount();
        $organizationId = $organization->getId();

        if ($organizationId === null
            || $owner->getId() === $member->getId()
            || !$owner->isActive()
            || !$owner->hasVerifiedPrimaryEmail()
            || $owner->getOrganization()->getId() !== $organizationId
        ) {
            return null;
        }

        return $owner->getEmail();
    }
}
