<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\AccountWebAuthnChallenge;
use App\Entity\LocalAccount;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<AccountWebAuthnChallenge> */
final class AccountWebAuthnChallengeRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, AccountWebAuthnChallenge::class);
    }

    public function consume(
        LocalAccount $account,
        string $purpose,
        string $challengeHash,
        \DateTimeImmutable $now,
    ): ?AccountWebAuthnChallenge {
        $challenge = $this->findOneBy([
            'account' => $account,
            'purpose' => $purpose,
            'challengeHash' => $challengeHash,
        ]);
        if (
            !$challenge instanceof AccountWebAuthnChallenge
            || $challenge->getExpiresAt() <= $now
            || $challenge->getConsumedAt() !== null
        ) {
            return null;
        }

        $updated = $this->createQueryBuilder('challenge')
            ->update()
            ->set('challenge.consumedAt', ':now')
            ->where('challenge.id = :id')
            ->andWhere('challenge.account = :account')
            ->andWhere('challenge.purpose = :purpose')
            ->andWhere('challenge.consumedAt IS NULL')
            ->andWhere('challenge.expiresAt > :now')
            ->setParameter('now', $now)
            ->setParameter('id', $challenge->getId())
            ->setParameter('account', $account)
            ->setParameter('purpose', $purpose)
            ->getQuery()
            ->execute();

        if ($updated !== 1) {
            return null;
        }

        $challenge->markConsumedAt($now);

        return $challenge;
    }

    public function removeStaleForAccount(LocalAccount $account, string $purpose, \DateTimeImmutable $now): void
    {
        $this->createQueryBuilder('challenge')
            ->delete()
            ->where('challenge.account = :account')
            ->andWhere('challenge.purpose = :purpose')
            ->andWhere('(challenge.consumedAt IS NULL OR challenge.expiresAt <= :now)')
            ->setParameter('account', $account)
            ->setParameter('purpose', $purpose)
            ->setParameter('now', $now)
            ->getQuery()
            ->execute();
    }
}
