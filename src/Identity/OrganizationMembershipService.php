<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Repository\OrganizationRepository;
use Doctrine\ORM\EntityManagerInterface;

final readonly class OrganizationMembershipService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private OrganizationRepository $organizations,
    ) {
    }

    public function defaultOrganization(): Organization
    {
        return $this->organizations->findDefault()
            ?? throw new \LogicException('The required default organization is unavailable.');
    }

    public function promoteVerifiedSignupToOwner(LocalAccount $account): void
    {
        $this->entityManager->wrapInTransaction(function () use ($account): void {
            $currentOrganization = $account->getOrganizationOrNull();
            if (!$account->isActive() || ($currentOrganization !== null && !$currentOrganization->isDefault())) {
                throw new \LogicException('Only a verified signup without a non-default organization may create an organization.');
            }

            if ($this->organizations->findOwnedBy($account) !== null) {
                throw new \LogicException('An organization owner cannot create another organization.');
            }

            $familyName = $account->getFamilyName();
            if ($familyName === null || trim($familyName) === '') {
                throw new \LogicException('A verified signup requires a family name to create its organization.');
            }

            $organization = new Organization($familyName, $account);
            $account->assignOrganization($organization);
            $this->entityManager->persist($organization);
        });
    }
}
