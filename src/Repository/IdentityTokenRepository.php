<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\IdentityToken;
use App\Entity\LocalAccount;
use App\Identity\TokenPurpose;
use DateTimeImmutable;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<IdentityToken> */
final class IdentityTokenRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, IdentityToken::class);
    }

    public function findByHashAndPurpose(string $tokenHash, TokenPurpose $purpose): ?IdentityToken
    {
        /** @var IdentityToken|null $token */
        $token = $this->findOneBy(['tokenHash' => $tokenHash, 'purpose' => $purpose]);

        return $token;
    }

    public function hasTokenIssuedAtOrAfter(
        LocalAccount $account,
        TokenPurpose $purpose,
        DateTimeImmutable $requestedAt,
    ): bool {
        return $this->createQueryBuilder('token')
            ->select('token.id')
            ->where('token.account = :account')
            ->andWhere('token.purpose = :purpose')
            ->andWhere('token.issuedAt >= :requestedAt')
            ->setParameter('account', $account)
            ->setParameter('purpose', $purpose)
            ->setParameter('requestedAt', (int) $requestedAt->format('Uu'))
            ->setMaxResults(1)
            ->getQuery()
            ->getResult() !== [];
    }

    public function revokeOutstandingForAccount(
        LocalAccount $account,
        TokenPurpose $purpose,
        DateTimeImmutable $revokedAt,
    ): void {
        $this->createQueryBuilder('token')
            ->update()
            ->set('token.consumedAt', ':revokedAt')
            ->where('token.account = :account')
            ->andWhere('token.purpose = :purpose')
            ->andWhere('token.consumedAt IS NULL')
            ->setParameter('revokedAt', $revokedAt)
            ->setParameter('account', $account)
            ->setParameter('purpose', $purpose)
            ->getQuery()
            ->execute();
    }

    public function consume(IdentityToken $token, DateTimeImmutable $consumedAt): bool
    {
        $updated = $this->createQueryBuilder('token')
            ->update()
            ->set('token.consumedAt', ':consumedAt')
            ->where('token.id = :id')
            ->andWhere('token.consumedAt IS NULL')
            ->setParameter('consumedAt', $consumedAt)
            ->setParameter('id', $token->getId())
            ->getQuery()
            ->execute();

        if ($updated !== 1) {
            return false;
        }

        $token->markConsumed($consumedAt);

        return true;
    }
}