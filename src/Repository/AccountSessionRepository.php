<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\AccountSession;
use App\Entity\LocalAccount;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<AccountSession> */
final class AccountSessionRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, AccountSession::class);
    }

    /** @param array<string, string> $digests */
    public function findForAccountByDigests(LocalAccount $account, array $digests): ?AccountSession
    {
        if ($digests === []) {
            return null;
        }

        $builder = $this->createQueryBuilder('session');
        $matches = [];
        foreach ($digests as $version => $digest) {
            $versionParameter = 'version_'.$version;
            $digestParameter = 'digest_'.$version;
            $matches[] = $builder->expr()->andX(
                $builder->expr()->eq('session.keyVersion', ':'.$versionParameter),
                $builder->expr()->eq('session.sessionDigest', ':'.$digestParameter),
            );
            $builder
                ->setParameter($versionParameter, $version)
                ->setParameter($digestParameter, $digest);
        }

        /** @var AccountSession|null $session */
        $session = $builder
            ->where('session.account = :account')
            ->andWhere($builder->expr()->orX(...$matches))
            ->setParameter('account', $account)
            ->setMaxResults(1)
            ->getQuery()
            ->getOneOrNullResult();

        return $session;
    }

    /** @return list<AccountSession> */
    public function findRecentForAccount(LocalAccount $account, int $limit = 50): array
    {
        /** @var list<AccountSession> $sessions */
        $sessions = $this->createQueryBuilder('session')
            ->where('session.account = :account')
            ->andWhere('session.revokedAt IS NULL')
            ->setParameter('account', $account)
            ->orderBy('session.lastSeenAt', 'DESC')
            ->setMaxResults(max(1, min($limit, 100)))
            ->getQuery()
            ->getResult();

        return $sessions;
    }

    /** @return list<AccountSession> */
    public function findActiveForAccount(LocalAccount $account): array
    {
        /** @var list<AccountSession> $sessions */
        $sessions = $this->findBy(['account' => $account, 'revokedAt' => null], ['lastSeenAt' => 'DESC']);

        return $sessions;
    }

    /** @param list<string> $configuredVersions */
    public function hasSessionWithUnknownKeyVersion(LocalAccount $account, array $configuredVersions): bool
    {
        $sessionId = $this->createQueryBuilder('session')
            ->select('session.id')
            ->where('session.account = :account')
            ->andWhere('session.keyVersion NOT IN (:versions)')
            ->setParameter('account', $account)
            ->setParameter('versions', $configuredVersions)
            ->setMaxResults(1)
            ->getQuery()
            ->getOneOrNullResult();

        return $sessionId !== null;
    }

    public function findOwnedById(LocalAccount $account, int $sessionId): ?AccountSession
    {
        /** @var AccountSession|null $session */
        $session = $this->findOneBy(['account' => $account, 'id' => $sessionId]);

        return $session;
    }
}
