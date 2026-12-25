<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\AccountWebAuthnCredential;
use App\Entity\LocalAccount;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<AccountWebAuthnCredential> */
final class AccountWebAuthnCredentialRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, AccountWebAuthnCredential::class);
    }

    /** @return list<AccountWebAuthnCredential> */
    public function findForAccount(LocalAccount $account): array
    {
        /** @var list<AccountWebAuthnCredential> $credentials */
        $credentials = $this->findBy(['account' => $account], ['id' => 'ASC']);

        return $credentials;
    }

    public function findForAccountByCredentialId(LocalAccount $account, string $credentialId): ?AccountWebAuthnCredential
    {
        /** @var AccountWebAuthnCredential|null $credential */
        $credential = $this->findOneBy(['account' => $account, 'credentialId' => $credentialId]);

        return $credential;
    }

    public function findByCredentialId(string $credentialId): ?AccountWebAuthnCredential
    {
        /** @var AccountWebAuthnCredential|null $credential */
        $credential = $this->findOneBy(['credentialId' => $credentialId]);

        return $credential;
    }

    public function findOwnedById(LocalAccount $account, int $credentialId): ?AccountWebAuthnCredential
    {
        /** @var AccountWebAuthnCredential|null $credential */
        $credential = $this->findOneBy(['account' => $account, 'id' => $credentialId]);

        return $credential;
    }

    public function persistAssertion(
        AccountWebAuthnCredential $credential,
        LocalAccount $account,
        int $expectedCounter,
        int $newCounter,
        string $credentialRecord,
        \DateTimeImmutable $usedAt,
    ): bool {
        return $this->createQueryBuilder('credential')
            ->update()
            ->set('credential.credentialRecord', ':record')
            ->set('credential.signCount', ':newCounter')
            ->set('credential.lastUsedAt', ':usedAt')
            ->where('credential.id = :id')
            ->andWhere('credential.account = :account')
            ->andWhere('credential.signCount = :expectedCounter')
            ->setParameter('record', $credentialRecord)
            ->setParameter('newCounter', $newCounter)
            ->setParameter('usedAt', $usedAt)
            ->setParameter('id', $credential->getId())
            ->setParameter('account', $account)
            ->setParameter('expectedCounter', $expectedCounter)
            ->getQuery()
            ->execute() === 1;
    }
}
