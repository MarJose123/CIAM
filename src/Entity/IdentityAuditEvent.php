<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\IdentityAuditEventRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: IdentityAuditEventRepository::class)]
#[ORM\Table(name: 'identity_audit_events')]
#[ORM\Index(name: 'idx_identity_audit_account_time', columns: ['account_id', 'occurred_at'])]
#[ORM\Index(name: 'idx_identity_audit_org_time', columns: ['organization_id', 'occurred_at'])]
class IdentityAuditEvent
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: true, onDelete: 'SET NULL')]
    private ?LocalAccount $account;

    #[ORM\ManyToOne(targetEntity: Organization::class)]
    #[ORM\JoinColumn(name: 'organization_id', nullable: true, onDelete: 'RESTRICT')]
    private ?Organization $organization;

    #[ORM\Column(name: 'actor_reference', length: 64, nullable: true)]
    private ?string $actorReference;

    #[ORM\Column(name: 'target_reference', length: 64, nullable: true)]
    private ?string $targetReference;

    #[ORM\Column(name: 'event_type', length: 64)]
    private string $eventType;

    #[ORM\Column(name: 'occurred_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $occurredAt;

    public function __construct(
        ?LocalAccount $account,
        string $eventType,
        \DateTimeImmutable $occurredAt,
        ?Organization $organization = null,
        ?string $actorReference = null,
        ?string $targetReference = null,
    ) {
        $this->account = $account;
        $this->eventType = $eventType;
        $this->occurredAt = $occurredAt;
        $this->organization = $organization;
        $this->actorReference = $actorReference;
        $this->targetReference = $targetReference;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getAccount(): ?LocalAccount
    {
        return $this->account;
    }

    public function getEventType(): string
    {
        return $this->eventType;
    }

    public function getOccurredAt(): \DateTimeImmutable
    {
        return $this->occurredAt;
    }

    public function getOrganization(): ?Organization
    {
        return $this->organization;
    }

    public function getActorReference(): ?string
    {
        return $this->actorReference;
    }

    public function getTargetReference(): ?string
    {
        return $this->targetReference;
    }
}
