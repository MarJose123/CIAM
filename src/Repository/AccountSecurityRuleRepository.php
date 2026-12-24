<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\AccountSecurityRule;
use App\Entity\LocalAccount;
use App\Identity\AccountRuleType;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<AccountSecurityRule> */
final class AccountSecurityRuleRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, AccountSecurityRule::class);
    }

    /** @return list<AccountSecurityRule> */
    public function findForAccount(LocalAccount $account): array
    {
        /** @var list<AccountSecurityRule> $rules */
        $rules = $this->findBy(['account' => $account], ['type' => 'ASC', 'effect' => 'ASC', 'value' => 'ASC']);

        return $rules;
    }

    /** @return list<AccountSecurityRule> */
    public function findForAccountAndType(LocalAccount $account, AccountRuleType $type): array
    {
        /** @var list<AccountSecurityRule> $rules */
        $rules = $this->findBy(['account' => $account, 'type' => $type->value], ['effect' => 'ASC', 'value' => 'ASC']);

        return $rules;
    }

    public function findOwnedById(LocalAccount $account, int $ruleId): ?AccountSecurityRule
    {
        /** @var AccountSecurityRule|null $rule */
        $rule = $this->findOneBy(['account' => $account, 'id' => $ruleId]);

        return $rule;
    }
}
