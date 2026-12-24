<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\AccountAppPassword;
use App\Entity\LocalAccount;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<AccountAppPassword> */
final class AccountAppPasswordRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, AccountAppPassword::class);
    }

    /** @return list<AccountAppPassword> */
    public function findForAccount(LocalAccount $account): array
    {
        /** @var list<AccountAppPassword> $passwords */
        $passwords = $this->findBy(['account' => $account], ['id' => 'DESC']);

        return $passwords;
    }

    public function countActiveForAccount(LocalAccount $account): int
    {
        return $this->count(['account' => $account, 'revokedAt' => null]);
    }

    public function findBySelector(string $selector): ?AccountAppPassword
    {
        /** @var AccountAppPassword|null $password */
        $password = $this->findOneBy(['selector' => $selector]);

        return $password;
    }

    public function findOwnedById(LocalAccount $account, int $passwordId): ?AccountAppPassword
    {
        /** @var AccountAppPassword|null $password */
        $password = $this->findOneBy(['account' => $account, 'id' => $passwordId]);

        return $password;
    }
}
