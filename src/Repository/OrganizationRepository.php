<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<Organization> */
final class OrganizationRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, Organization::class);
    }

    public function findDefault(): ?Organization
    {
        /** @var Organization|null $organization */
        $organization = $this->findOneBy(['default' => true]);

        return $organization;
    }

    public function findOwnedBy(LocalAccount $account): ?Organization
    {
        /** @var Organization|null $organization */
        $organization = $this->findOneBy(['ownerAccount' => $account]);

        return $organization;
    }
}
