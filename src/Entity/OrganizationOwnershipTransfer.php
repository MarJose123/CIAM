<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\OrganizationOwnershipTransferRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: OrganizationOwnershipTransferRepository::class)]
#[ORM\Table(name: 'organization_ownership_transfers')]
#[ORM\Index(name: 'idx_org_transfer_target_pending', columns: ['target_account_id', 'completed_at', 'expires_at'])]
#[ORM\Index(name: 'idx_org_transfer_org_pending', columns: ['organization_id', 'completed_at', 'expires_at'])]
final class OrganizationOwnershipTransfer
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: Organization::class)]
    #[ORM\JoinColumn(name: 'organization_id', nullable: false, onDelete: 'RESTRICT')]
    private Organization $organization;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'initiating_owner_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $initiatingOwner;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'target_account_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $targetAccount;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'expires_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $expiresAt;

    #[ORM\Column(name: 'target_confirmed_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $targetConfirmedAt = null;

    #[ORM\Column(name: 'completed_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $completedAt = null;

    #[ORM\Column(name: 'cancelled_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $cancelledAt = null;

    #[ORM\Column(name: 'failed_attempts', options: ['default' => 0])]
    private int $failedAttempts = 0;

    public function __construct(
        Organization $organization,
        LocalAccount $initiatingOwner,
        LocalAccount $targetAccount,
        \DateTimeImmutable $createdAt,
        \DateTimeImmutable $expiresAt,
    ) {
        $this->organization = $organization;
        $this->initiatingOwner = $initiatingOwner;
        $this->targetAccount = $targetAccount;
        $this->createdAt = $createdAt;
        $this->expiresAt = $expiresAt;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getOrganization(): Organization
    {
        return $this->organization;
    }

    public function getInitiatingOwner(): LocalAccount
    {
        return $this->initiatingOwner;
    }

    public function getTargetAccount(): LocalAccount
    {
        return $this->targetAccount;
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getExpiresAt(): \DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function getTargetConfirmedAt(): ?\DateTimeImmutable
    {
        return $this->targetConfirmedAt;
    }

    public function confirmTarget(\DateTimeImmutable $confirmedAt): void
    {
        $this->targetConfirmedAt = $confirmedAt;
    }

    public function complete(\DateTimeImmutable $completedAt): void
    {
        $this->completedAt = $completedAt;
    }

    public function cancel(\DateTimeImmutable $cancelledAt): void
    {
        $this->cancelledAt = $cancelledAt;
    }

    public function failAttempt(): void
    {
        ++$this->failedAttempts;
    }

    public function isPendingAt(\DateTimeImmutable $now): bool
    {
        return $this->completedAt === null
            && $this->cancelledAt === null
            && $this->failedAttempts < 5
            && $this->expiresAt > $now;
    }
}
