<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\LocalAccount;
use App\Entity\OidcConsentGrant;
use App\Entity\RegisteredOidcClient;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<OidcConsentGrant> */
final class OidcConsentGrantRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, OidcConsentGrant::class);
    }

    public function findForAccountAndClient(LocalAccount $account, RegisteredOidcClient $client): ?OidcConsentGrant
    {
        /** @var OidcConsentGrant|null $grant */
        $grant = $this->findOneBy(['account' => $account, 'client' => $client]);

        return $grant;
    }

    /** @return list<OidcConsentGrant> */
    public function findForAccount(LocalAccount $account): array
    {
        /** @var list<OidcConsentGrant> $grants */
        $grants = $this->createQueryBuilder('grant')
            ->where('grant.account = :account')
            ->setParameter('account', $account)
            ->orderBy('grant.updatedAt', 'DESC')
            ->getQuery()
            ->getResult();

        return $grants;
    }

    /** @return list<OidcConsentGrant> */
    public function findForClient(RegisteredOidcClient $client): array
    {
        /** @var list<OidcConsentGrant> $grants */
        $grants = $this->findBy(['client' => $client]);

        return $grants;
    }
}
