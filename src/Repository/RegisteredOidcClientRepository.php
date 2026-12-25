<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\RegisteredOidcClient;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<RegisteredOidcClient> */
final class RegisteredOidcClientRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, RegisteredOidcClient::class);
    }

    public function findByClientId(string $clientId): ?RegisteredOidcClient
    {
        /** @var RegisteredOidcClient|null $client */
        $client = $this->findOneBy(['identifier' => $clientId]);

        return $client;
    }
}
