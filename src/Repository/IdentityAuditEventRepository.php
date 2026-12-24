<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use App\Entity\Organization;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\Persistence\ManagerRegistry;

/** @extends ServiceEntityRepository<IdentityAuditEvent> */
final class IdentityAuditEventRepository extends ServiceEntityRepository
{
    private const SAFE_ACTIVITY_TYPES = [
        'account.authentication_succeeded',
        'account.social_authentication_succeeded',
        'account.password_changed',
        'account.email_change_verified',
        'account.app_password_created',
        'account.app_password_revoked',
        'account.webauthn_credential_added',
        'account.webauthn_credential_removed',
        'account.oidc_consent_granted',
        'account.oidc_consent_revoked',
        'account.session_revoked',
        'account.sessions_revoked',
    ];

    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, IdentityAuditEvent::class);
    }

    /** @return list<IdentityAuditEvent> */
    public function findSafeActivityForAccount(LocalAccount $account, int $limit = 50): array
    {
        /** @var list<IdentityAuditEvent> $events */
        $events = $this->createQueryBuilder('event')
            ->where('event.account = :account')
            ->andWhere('event.eventType IN (:eventTypes)')
            ->setParameter('account', $account)
            ->setParameter('eventTypes', self::SAFE_ACTIVITY_TYPES)
            ->orderBy('event.occurredAt', 'DESC')
            ->setMaxResults(max(1, min($limit, 100)))
            ->getQuery()
            ->getResult();

        return $events;
    }

    public function countExpiredForOrganization(Organization $organization, \DateTimeImmutable $cutoff): int
    {
        $count = filter_var($this->createQueryBuilder('event')
            ->select('COUNT(event.id)')
            ->where('event.organization = :organization')
            ->andWhere('event.occurredAt < :cutoff')
            ->setParameter('organization', $organization)
            ->setParameter('cutoff', $cutoff, Types::DATETIME_IMMUTABLE)
            ->getQuery()
            ->getSingleScalarResult(), FILTER_VALIDATE_INT);

        if (!is_int($count)) {
            throw new \UnexpectedValueException('The audit retention preview could not read its event count.');
        }

        return $count;
    }

    public function assignUnattributedToOrganization(LocalAccount $account, Organization $organization): int
    {
        $accountId = $account->getId();
        $organizationId = $organization->getId();
        if ($accountId === null || $organizationId === null) {
            return 0;
        }

        return self::affectedRowCount($this->getEntityManager()->getConnection()->executeStatement(
            'UPDATE identity_audit_events SET organization_id = :organization_id WHERE account_id = :account_id AND organization_id IS NULL',
            ['organization_id' => $organizationId, 'account_id' => $accountId],
        ));
    }

    public function deleteExpiredForOrganization(Organization $organization, \DateTimeImmutable $cutoff): int
    {
        $organizationId = $organization->getId();
        if ($organizationId === null) {
            return 0;
        }

        return self::affectedRowCount($this->getEntityManager()->getConnection()->executeStatement(
            'DELETE FROM identity_audit_events WHERE organization_id = :org AND occurred_at < :cutoff',
            ['org' => $organizationId, 'cutoff' => $cutoff],
            ['cutoff' => Types::DATETIME_IMMUTABLE],
        ));
    }

    public function deleteExpiredBatchForOrganization(
        Organization $organization,
        \DateTimeImmutable $cutoff,
        int $batchSize,
    ): int {
        $organizationId = $organization->getId();
        if ($organizationId === null || $batchSize < 1 || $batchSize > 1000) {
            return 0;
        }

        return self::affectedRowCount($this->getEntityManager()->getConnection()->executeStatement(
            'DELETE FROM identity_audit_events WHERE id IN (SELECT id FROM identity_audit_events WHERE organization_id = :organization_id AND occurred_at < :cutoff ORDER BY occurred_at ASC LIMIT :batch_size)',
            [
                'organization_id' => $organizationId,
                'cutoff' => $cutoff,
                'batch_size' => $batchSize,
            ],
            ['cutoff' => Types::DATETIME_IMMUTABLE],
        ));
    }

    public function deleteExpiredBatchUnattributed(\DateTimeImmutable $cutoff, int $batchSize): int
    {
        if ($batchSize < 1 || $batchSize > 1000) {
            return 0;
        }

        return self::affectedRowCount($this->getEntityManager()->getConnection()->executeStatement(
            'DELETE FROM identity_audit_events WHERE id IN (SELECT id FROM identity_audit_events WHERE organization_id IS NULL AND occurred_at < :cutoff ORDER BY occurred_at ASC LIMIT :batch_size)',
            ['cutoff' => $cutoff, 'batch_size' => $batchSize],
            ['cutoff' => Types::DATETIME_IMMUTABLE],
        ));
    }

    private static function affectedRowCount(int|string $value): int
    {
        $count = filter_var($value, FILTER_VALIDATE_INT);
        if (!is_int($count)) {
            throw new \UnexpectedValueException('The audit event repository received an invalid affected-row count.');
        }

        return $count;
    }
}
