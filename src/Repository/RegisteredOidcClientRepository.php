<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\Organization;
use App\Entity\RegisteredOidcClient;
use App\Entity\RegisteredOidcClientPurpose;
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

    /** @return list<RegisteredOidcClient> */
    public function findConsumerClientsForOrganization(Organization $organization): array
    {
        /** @var list<RegisteredOidcClient> $clients */
        $clients = $this->findBy([
            'organization' => $organization,
            'clientPurpose' => RegisteredOidcClientPurpose::ConsumerApi,
        ], ['createdAt' => 'DESC']);

        return $clients;
    }

    public function findOwnedByClientId(Organization $organization, string $clientId): ?RegisteredOidcClient
    {
        /** @var RegisteredOidcClient|null $client */
        $client = $this->findOneBy([
            'identifier' => $clientId,
            'organization' => $organization,
            'clientPurpose' => RegisteredOidcClientPurpose::ConsumerApi,
        ]);

        return $client;
    }
}
