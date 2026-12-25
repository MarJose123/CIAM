<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\LocalAccount;
use App\Entity\SocialIdentity;
use App\Identity\SocialProvider;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<SocialIdentity> */
final class SocialIdentityRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, SocialIdentity::class);
    }

    public function findByProviderAndSubject(SocialProvider $provider, string $subject): ?SocialIdentity
    {
        /** @var SocialIdentity|null $identity */
        $identity = $this->findOneBy(['provider' => $provider->value, 'subject' => $subject]);

        return $identity;
    }

    /**
     * @return list<SocialIdentity>
     */
    public function findForAccount(LocalAccount $account): array
    {
        /** @var list<SocialIdentity> $identities */
        $identities = $this->findBy(['account' => $account], ['provider' => 'ASC']);

        return $identities;
    }
}
