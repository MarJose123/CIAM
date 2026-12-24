<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\OrganizationRepository;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: OrganizationRepository::class)]
#[ORM\Table(name: 'organizations')]
#[ORM\UniqueConstraint(name: 'uniq_organizations_owner_account', columns: ['owner_account_id'])]
final class Organization
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\Column(length: 120)]
    private string $name;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'owner_account_id', nullable: false, onDelete: 'RESTRICT')]
    private LocalAccount $ownerAccount;

    #[ORM\Column(name: 'is_default', options: ['default' => false])]
    private bool $default = false;

    #[ORM\Column(name: 'audit_retention_days', options: ['default' => 365])]
    private int $auditRetentionDays = 365;

    public function __construct(string $name, LocalAccount $ownerAccount, bool $default = false)
    {
        $this->name = LocalAccount::normalizePersonName($name);
        $this->ownerAccount = $ownerAccount;
        $this->default = $default;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function getOwnerAccount(): LocalAccount
    {
        return $this->ownerAccount;
    }

    public function transferOwnershipTo(LocalAccount $account): void
    {
        $accountId = $account->getId();
        if ($accountId === null
            || $accountId === $this->ownerAccount->getId()
            || $account->getOrganization()->getId() !== $this->id
            || !$account->isActive()
            || !$account->hasVerifiedPrimaryEmail()
        ) {
            throw new \InvalidArgumentException('The new owner must be an active member with a verified primary email.');
        }

        $this->ownerAccount = $account;
    }

    public function getAuditRetentionDays(): int
    {
        return $this->auditRetentionDays;
    }

    public function setAuditRetentionDays(int $days): void
    {
        if ($days < 30 || $days > 3650) {
            throw new \InvalidArgumentException('Audit retention must be between 30 and 3650 days.');
        }

        $this->auditRetentionDays = $days;
    }

    public function isDefault(): bool
    {
        return $this->default;
    }
}
