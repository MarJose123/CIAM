<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\ResourceApplication;
use App\Entity\ResourceServerCredential;
use App\Entity\ResourceServerCredentialStatus;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<ResourceServerCredential> */
final class ResourceServerCredentialRepository extends ServiceEntityRepository implements ResourceServerCredentialLookupInterface
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, ResourceServerCredential::class);
    }

    public function findByIdentifier(string $identifier): ?ResourceServerCredential
    {
        /** @var ResourceServerCredential|null $credential */
        $credential = $this->findOneBy(['identifier' => $identifier]);

        return $credential;
    }

    /** @return list<ResourceServerCredential> */
    public function findActiveForApplication(ResourceApplication $application): array
    {
        /** @var list<ResourceServerCredential> $credentials */
        $credentials = $this->findBy([
            'application' => $application,
            'status' => ResourceServerCredentialStatus::Active,
        ]);

        return $credentials;
    }
}
