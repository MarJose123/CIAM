<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\LocalAccount;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<LocalAccount> */
final class LocalAccountRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, LocalAccount::class);
    }

    public function findByEmail(string $email): ?LocalAccount
    {
        /** @var LocalAccount|null $account */
        $account = $this->findOneBy(['email' => $email]);

        return $account;
    }

    public function findBySubjectId(string $subjectId): ?LocalAccount
    {
        /** @var LocalAccount|null $account */
        $account = $this->findOneBy(['subjectId' => $subjectId]);

        return $account;
    }

    public function acceptTotpTimeStep(LocalAccount $account, int $timeStep): bool
    {
        $accountId = $account->getId();

        if ($accountId === null) {
            return false;
        }

        $updated = $this->createQueryBuilder('account')
            ->update()
            ->set('account.lastTotpTimeStep', ':timeStep')
            ->where('account.id = :accountId')
            ->andWhere('(account.lastTotpTimeStep IS NULL OR account.lastTotpTimeStep < :timeStep)')
            ->setParameter('timeStep', $timeStep)
            ->setParameter('accountId', $accountId)
            ->getQuery()
            ->execute();

        if ($updated !== 1) {
            return false;
        }

        $account->setLastTotpTimeStep($timeStep);

        return true;
    }
}