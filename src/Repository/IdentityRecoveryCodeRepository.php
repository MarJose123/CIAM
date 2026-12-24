<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\IdentityRecoveryCode;
use App\Entity\LocalAccount;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<IdentityRecoveryCode> */
final class IdentityRecoveryCodeRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, IdentityRecoveryCode::class);
    }

    public function consume(LocalAccount $account, string $codeHash): bool
    {
        $deleted = $this->createQueryBuilder('code')
            ->delete()
            ->where('code.account = :account')
            ->andWhere('code.codeHash = :codeHash')
            ->setParameter('account', $account)
            ->setParameter('codeHash', $codeHash)
            ->getQuery()
            ->execute();

        return $deleted === 1;
    }

    public function deleteForAccount(LocalAccount $account): void
    {
        $this->createQueryBuilder('code')
            ->delete()
            ->where('code.account = :account')
            ->setParameter('account', $account)
            ->getQuery()
            ->execute();
    }
}
