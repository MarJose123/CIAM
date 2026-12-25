<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\AccountWebAuthnCredentialRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: AccountWebAuthnCredentialRepository::class)]
#[ORM\Table(name: 'account_webauthn_credentials')]
#[ORM\UniqueConstraint(name: 'uniq_account_webauthn_credential_id', columns: ['credential_id'])]
#[ORM\Index(name: 'idx_account_webauthn_account', columns: ['account_id'])]
class AccountWebAuthnCredential
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $account;

    #[ORM\Column(name: 'credential_id', length: 1024)]
    private string $credentialId;

    #[ORM\Column(length: 80)]
    private string $label;

    #[ORM\Column(name: 'credential_record', type: Types::TEXT)]
    private string $credentialRecord;

    #[ORM\Column(name: 'sign_count', type: Types::BIGINT, options: ['default' => 0])]
    private int $signCount;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'last_used_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $lastUsedAt = null;

    public function __construct(
        LocalAccount $account,
        string $credentialId,
        string $label,
        string $credentialRecord,
        int $signCount,
        \DateTimeImmutable $createdAt,
    ) {
        $this->account = $account;
        $this->credentialId = $credentialId;
        $this->label = $label;
        $this->credentialRecord = $credentialRecord;
        $this->signCount = $signCount;
        $this->createdAt = $createdAt;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getAccount(): LocalAccount
    {
        return $this->account;
    }

    public function getCredentialId(): string
    {
        return $this->credentialId;
    }

    public function getLabel(): string
    {
        return $this->label;
    }

    public function getCredentialRecord(): string
    {
        return $this->credentialRecord;
    }

    public function getSignCount(): int
    {
        return $this->signCount;
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getLastUsedAt(): ?\DateTimeImmutable
    {
        return $this->lastUsedAt;
    }

    public function updateCredentialRecord(string $record, int $signCount, \DateTimeImmutable $usedAt): void
    {
        $this->credentialRecord = $record;
        $this->signCount = $signCount;
        $this->lastUsedAt = $usedAt;
    }
}
