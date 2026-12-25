<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Entity\OrganizationOwnershipTransfer;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<OrganizationOwnershipTransfer> */
final class OrganizationOwnershipTransferRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, OrganizationOwnershipTransfer::class);
    }

    /** @return list<OrganizationOwnershipTransfer> */
    public function findPendingForOrganization(Organization $organization, \DateTimeImmutable $now): array
    {
        /** @var list<OrganizationOwnershipTransfer> $transfers */
        $transfers = $this->createQueryBuilder('transfer')
            ->where('transfer.organization = :organization')
            ->andWhere('transfer.completedAt IS NULL')
            ->andWhere('transfer.cancelledAt IS NULL')
            ->andWhere('transfer.failedAttempts < 5')
            ->andWhere('transfer.expiresAt > :now')
            ->setParameter('organization', $organization)
            ->setParameter('now', $now)
            ->orderBy('transfer.createdAt', 'DESC')
            ->getQuery()
            ->getResult();

        return $transfers;
    }

    /** @return list<OrganizationOwnershipTransfer> */
    public function findPendingForTarget(LocalAccount $target, \DateTimeImmutable $now): array
    {
        /** @var list<OrganizationOwnershipTransfer> $transfers */
        $transfers = $this->createQueryBuilder('transfer')
            ->where('transfer.targetAccount = :target')
            ->andWhere('transfer.completedAt IS NULL')
            ->andWhere('transfer.cancelledAt IS NULL')
            ->andWhere('transfer.failedAttempts < 5')
            ->andWhere('transfer.expiresAt > :now')
            ->setParameter('target', $target)
            ->setParameter('now', $now)
            ->orderBy('transfer.createdAt', 'DESC')
            ->getQuery()
            ->getResult();

        return $transfers;
    }

    public function findPendingForTargetById(
        LocalAccount $target,
        int $transferId,
        \DateTimeImmutable $now,
    ): ?OrganizationOwnershipTransfer {
        /** @var OrganizationOwnershipTransfer|null $transfer */
        $transfer = $this->createQueryBuilder('transfer')
            ->where('transfer.targetAccount = :target')
            ->andWhere('transfer.id = :transferId')
            ->andWhere('transfer.completedAt IS NULL')
            ->andWhere('transfer.cancelledAt IS NULL')
            ->andWhere('transfer.failedAttempts < 5')
            ->andWhere('transfer.expiresAt > :now')
            ->setParameter('target', $target)
            ->setParameter('transferId', $transferId)
            ->setParameter('now', $now)
            ->getQuery()
            ->getOneOrNullResult();

        return $transfer;
    }

    public function findPendingForOwner(
        Organization $organization,
        int $transferId,
        \DateTimeImmutable $now,
    ): ?OrganizationOwnershipTransfer {
        /** @var OrganizationOwnershipTransfer|null $transfer */
        $transfer = $this->createQueryBuilder('transfer')
            ->where('transfer.organization = :organization')
            ->andWhere('transfer.id = :transferId')
            ->andWhere('transfer.completedAt IS NULL')
            ->andWhere('transfer.cancelledAt IS NULL')
            ->andWhere('transfer.failedAttempts < 5')
            ->andWhere('transfer.expiresAt > :now')
            ->setParameter('organization', $organization)
            ->setParameter('transferId', $transferId)
            ->setParameter('now', $now)
            ->getQuery()
            ->getOneOrNullResult();

        return $transfer;
    }
}
