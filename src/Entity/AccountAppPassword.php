<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\AccountAppPasswordRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: AccountAppPasswordRepository::class)]
#[ORM\Table(name: 'account_app_passwords')]
#[ORM\UniqueConstraint(name: 'uniq_account_app_password_selector', columns: ['selector'])]
#[ORM\Index(name: 'idx_account_app_password_account', columns: ['account_id'])]
class AccountAppPassword
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $account;

    #[ORM\Column(length: 32)]
    private string $selector;

    #[ORM\Column(name: 'secret_hash', length: 255)]
    private string $secretHash;

    #[ORM\Column(length: 80)]
    private string $label;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'revoked_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $revokedAt = null;

    public function __construct(
        LocalAccount $account,
        string $selector,
        string $secretHash,
        string $label,
        \DateTimeImmutable $createdAt,
    ) {
        $this->account = $account;
        $this->selector = $selector;
        $this->secretHash = $secretHash;
        $this->label = $label;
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

    public function getSelector(): string
    {
        return $this->selector;
    }

    public function getSecretHash(): string
    {
        return $this->secretHash;
    }

    public function getLabel(): string
    {
        return $this->label;
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function isRevoked(): bool
    {
        return $this->revokedAt !== null;
    }

    public function revoke(\DateTimeImmutable $at): void
    {
        $this->revokedAt ??= $at;
    }
}
