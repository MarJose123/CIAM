<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\IdentityRecoveryCodeRepository;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: IdentityRecoveryCodeRepository::class)]
#[ORM\Table(name: 'identity_recovery_codes')]
#[ORM\UniqueConstraint(name: 'uniq_identity_recovery_codes_hash', columns: ['code_hash'])]
#[ORM\Index(name: 'idx_identity_recovery_codes_account', columns: ['account_id'])]
class IdentityRecoveryCode
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $account;

    #[ORM\Column(name: 'code_hash', length: 64)]
    private string $codeHash;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $createdAt;

    public function __construct(LocalAccount $account, string $codeHash, DateTimeImmutable $createdAt)
    {
        $this->account = $account;
        $this->codeHash = $codeHash;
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

    public function getCodeHash(): string
    {
        return $this->codeHash;
    }

    public function getCreatedAt(): DateTimeImmutable
    {
        return $this->createdAt;
    }
}