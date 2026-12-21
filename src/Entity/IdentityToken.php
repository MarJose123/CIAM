<?php

declare(strict_types=1);

namespace App\Entity;

use App\Identity\TokenPurpose;
use App\Repository\IdentityTokenRepository;
use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: IdentityTokenRepository::class)]
#[ORM\Table(name: 'identity_tokens')]
#[ORM\UniqueConstraint(name: 'uniq_identity_tokens_hash', columns: ['token_hash'])]
#[ORM\Index(name: 'idx_identity_tokens_account_purpose', columns: ['account_id', 'purpose'])]
#[ORM\Index(name: 'idx_identity_tokens_account_purpose_issued_at', columns: ['account_id', 'purpose', 'issued_at'])]
class IdentityToken
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $account;

    #[ORM\Column(name: 'token_hash', length: 64)]
    private string $tokenHash;

    #[ORM\Column(length: 32, enumType: TokenPurpose::class)]
    private TokenPurpose $purpose;

    #[ORM\Column(name: 'issued_at', type: Types::BIGINT, nullable: true)]
    private ?int $issuedAt;

    #[ORM\Column(name: 'expires_at', type: Types::DATETIME_IMMUTABLE)]
    private DateTimeImmutable $expiresAt;

    #[ORM\Column(name: 'consumed_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?DateTimeImmutable $consumedAt = null;

    public function __construct(
        LocalAccount $account,
        string $tokenHash,
        TokenPurpose $purpose,
        DateTimeImmutable $expiresAt,
        ?int $issuedAt = null,
    ) {
        $this->account = $account;
        $this->tokenHash = $tokenHash;
        $this->purpose = $purpose;
        $this->issuedAt = $issuedAt;
        $this->expiresAt = $expiresAt;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getAccount(): LocalAccount
    {
        return $this->account;
    }

    public function getTokenHash(): string
    {
        return $this->tokenHash;
    }

    public function getPurpose(): TokenPurpose
    {
        return $this->purpose;
    }

    public function getIssuedAt(): ?int
    {
        return $this->issuedAt;
    }

    public function getExpiresAt(): DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function getConsumedAt(): ?DateTimeImmutable
    {
        return $this->consumedAt;
    }

    public function markConsumed(DateTimeImmutable $consumedAt): void
    {
        $this->consumedAt = $consumedAt;
    }
}