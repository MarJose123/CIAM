<?php

declare(strict_types=1);

namespace App\Entity;

use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'identity_audit_events')]
#[ORM\Index(name: 'idx_identity_audit_account_time', columns: ['account_id', 'occurred_at'])]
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

    #[ORM\Column(name: 'event_type', length: 64)]
    private string $eventType;

    #[ORM\Column(name: 'occurred_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $occurredAt;

    public function __construct(?LocalAccount $account, string $eventType, DateTimeImmutable $occurredAt)
    {
        $this->account = $account;
        $this->eventType = $eventType;
        $this->occurredAt = $occurredAt;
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

    public function getOccurredAt(): DateTimeImmutable
    {
        return $this->occurredAt;
    }
}