<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\AccountLegalConsent;
use App\Entity\LocalAccount;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<AccountLegalConsent> */
final class AccountLegalConsentRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, AccountLegalConsent::class);
    }

    public function findForAccount(LocalAccount $account): ?AccountLegalConsent
    {
        /** @var AccountLegalConsent|null $consent */
        $consent = $this->findOneBy(['account' => $account]);

        return $consent;
    }
}
