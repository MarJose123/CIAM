<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Identity\AccountState;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\ORM\QueryBuilder;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<LocalAccount> */
final class LocalAccountRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, LocalAccount::class);
    }

    public function findByEmail(string $email): ?LocalAccount
    {
        /** @var LocalAccount|null $account */
        $account = $this->findOneBy(['email' => $email]);

        return $account;
    }

    public function findByPendingEmail(string $email): ?LocalAccount
    {
        /** @var LocalAccount|null $account */
        $account = $this->findOneBy(['pendingEmail' => $email]);

        return $account;
    }

    public function findPendingStandaloneRegistrationInDefaultOrganizationByEmail(string $email): ?LocalAccount
    {
        /** @var LocalAccount|null $account */
        $account = $this->createQueryBuilder('account')
            ->innerJoin('account.organization', 'organization')
            ->where('account.email = :email')
            ->andWhere('account.workflowState = :state')
            ->andWhere('account.passwordHash IS NOT NULL')
            ->andWhere('account.familyName IS NOT NULL')
            ->andWhere("TRIM(account.familyName) <> ''")
            ->andWhere('organization.default = :isDefault')
            ->setParameter('email', $email)
            ->setParameter('state', AccountState::PendingVerification->value)
            ->setParameter('isDefault', true)
            ->getQuery()
            ->getOneOrNullResult();

        return $account;
    }

    public function findBySubjectId(string $subjectId): ?LocalAccount
    {
        /** @var LocalAccount|null $account */
        $account = $this->findOneBy(['subjectId' => $subjectId]);

        return $account;
    }

    public function findPersistedSecurityVersion(LocalAccount $account): ?int
    {
        $accountId = $account->getId();
        if ($accountId === null) {
            return null;
        }

        $securityVersion = $this->getEntityManager()->getConnection()->fetchOne(
            'SELECT security_version FROM local_accounts WHERE id = :accountId',
            ['accountId' => $accountId],
        );
        $securityVersion = filter_var($securityVersion, FILTER_VALIDATE_INT);

        return is_int($securityVersion) ? $securityVersion : null;
    }

    /** @return list<LocalAccount> */
    public function findMembersOfOwner(LocalAccount $owner): array
    {
        /** @var list<LocalAccount> $accounts */
        $accounts = $this->createOwnerMembersQuery($owner, '')
            ->orderBy('account.id', 'ASC')
            ->getQuery()
            ->getResult();

        return $accounts;
    }

    public function countMembersOfOwner(LocalAccount $owner, string $search = ''): int
    {
        return (int) $this->createOwnerMembersQuery($owner, $search)
            ->select('COUNT(account.id)')
            ->getQuery()
            ->getSingleScalarResult();
    }

    /** @return list<LocalAccount> */
    public function searchMembersOfOwner(LocalAccount $owner, string $search, int $limit, int $offset): array
    {
        /** @var list<LocalAccount> $accounts */
        $accounts = $this->createOwnerMembersQuery($owner, $search)
            ->orderBy('account.id', 'ASC')
            ->setFirstResult($offset)
            ->setMaxResults($limit)
            ->getQuery()
            ->getResult();

        return $accounts;
    }

    private function createOwnerMembersQuery(LocalAccount $owner, string $search): QueryBuilder
    {
        $queryBuilder = $this->createQueryBuilder('account')
            ->innerJoin('account.organization', 'organization')
            ->where('organization.ownerAccount = :owner')
            ->setParameter('owner', $owner);

        if ($search !== '') {
            $pattern = '%'.strtr(mb_strtolower($search), ['!' => '!!', '%' => '!%', '_' => '!_']).'%';
            $queryBuilder
                ->andWhere("(LOWER(COALESCE(account.displayName, '')) LIKE :search ESCAPE '!' OR LOWER(CONCAT(COALESCE(account.givenName, ''), ' ', COALESCE(account.familyName, ''))) LIKE :search ESCAPE '!' OR LOWER(account.email) LIKE :search ESCAPE '!')")
                ->setParameter('search', $pattern);
        }

        return $queryBuilder;
    }

    public function findMemberOfOwnerById(LocalAccount $owner, int $accountId): ?LocalAccount
    {
        /** @var LocalAccount|null $account */
        $account = $this->createQueryBuilder('account')
            ->innerJoin('account.organization', 'organization')
            ->where('organization.ownerAccount = :owner')
            ->andWhere('account.id = :accountId')
            ->setParameter('owner', $owner)
            ->setParameter('accountId', $accountId)
            ->getQuery()
            ->getOneOrNullResult();

        return $account;
    }

    public function findMemberOfOrganizationById(Organization $organization, int $accountId): ?LocalAccount
    {
        /** @var LocalAccount|null $account */
        $account = $this->createQueryBuilder('account')
            ->where('account.organization = :organization')
            ->andWhere('account.id = :accountId')
            ->setParameter('organization', $organization)
            ->setParameter('accountId', $accountId)
            ->getQuery()
            ->getOneOrNullResult();

        return $account;
    }

    public function acceptTotpTimeStep(LocalAccount $account, int $timeStep): bool
    {
        $accountId = $account->getId();

        if ($accountId === null) {
            return false;
        }

        $updated = $this->createQueryBuilder('account')
            ->update()
            ->set('account.lastTotpTimeStep', ':timeStep')
            ->where('account.id = :accountId')
            ->andWhere('(account.lastTotpTimeStep IS NULL OR account.lastTotpTimeStep < :timeStep)')
            ->setParameter('timeStep', $timeStep)
            ->setParameter('accountId', $accountId)
            ->getQuery()
            ->execute();

        if ($updated !== 1) {
            return false;
        }

        $account->setLastTotpTimeStep($timeStep);

        return true;
    }
}
