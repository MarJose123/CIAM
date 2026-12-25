<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\AccountWebAuthnChallengeRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: AccountWebAuthnChallengeRepository::class)]
#[ORM\Table(name: 'account_webauthn_challenges')]
#[ORM\UniqueConstraint(name: 'uniq_account_webauthn_challenge_hash', columns: ['challenge_hash'])]
#[ORM\Index(name: 'idx_account_webauthn_challenge_account', columns: ['account_id', 'purpose'])]
class AccountWebAuthnChallenge
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $account;

    #[ORM\Column(length: 16)]
    private string $purpose;

    #[ORM\Column(name: 'challenge_hash', length: 64)]
    private string $challengeHash;

    #[ORM\Column(name: 'options_json', type: Types::TEXT)]
    private string $optionsJson;

    #[ORM\Column(name: 'expires_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $expiresAt;

    #[ORM\Column(name: 'consumed_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $consumedAt = null;

    public function __construct(
        LocalAccount $account,
        string $purpose,
        string $challengeHash,
        string $optionsJson,
        \DateTimeImmutable $expiresAt,
    ) {
        $this->account = $account;
        $this->purpose = $purpose;
        $this->challengeHash = $challengeHash;
        $this->optionsJson = $optionsJson;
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

    public function getPurpose(): string
    {
        return $this->purpose;
    }

    public function getChallengeHash(): string
    {
        return $this->challengeHash;
    }

    public function getOptionsJson(): string
    {
        return $this->optionsJson;
    }

    public function getExpiresAt(): \DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function getConsumedAt(): ?\DateTimeImmutable
    {
        return $this->consumedAt;
    }

    public function markConsumedAt(\DateTimeImmutable $consumedAt): void
    {
        $this->consumedAt = $consumedAt;
    }
}
