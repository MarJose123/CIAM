<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\AccountSessionRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: AccountSessionRepository::class)]
#[ORM\Table(name: 'account_sessions')]
#[ORM\UniqueConstraint(name: 'uniq_account_session_digest', columns: ['key_version', 'session_digest'])]
#[ORM\Index(name: 'idx_account_session_account_last_seen', columns: ['account_id', 'last_seen_at'])]
class AccountSession
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $account;

    #[ORM\Column(name: 'security_version')]
    private int $securityVersion;

    #[ORM\Column(name: 'key_version', length: 16)]
    private string $keyVersion;

    #[ORM\Column(name: 'session_digest', length: 64)]
    private string $sessionDigest;

    #[ORM\Column(name: 'device_type', length: 16)]
    private string $deviceType;

    #[ORM\Column(length: 16)]
    private string $browser;

    #[ORM\Column(length: 16)]
    private string $platform;

    #[ORM\Column(name: 'country_code', length: 2, nullable: true)]
    private ?string $countryCode;

    #[ORM\Column(name: 'country_name', length: 100, nullable: true)]
    private ?string $countryName;

    #[ORM\Column(name: 'network_label', length: 200, nullable: true)]
    private ?string $networkLabel;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'last_seen_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $lastSeenAt;

    #[ORM\Column(name: 'revoked_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $revokedAt = null;

    public function __construct(
        LocalAccount $account,
        int $securityVersion,
        string $keyVersion,
        string $sessionDigest,
        string $deviceType,
        string $browser,
        string $platform,
        ?string $countryCode,
        ?string $countryName,
        ?string $networkLabel,
        \DateTimeImmutable $recordedAt,
    ) {
        $this->account = $account;
        $this->securityVersion = $securityVersion;
        $this->keyVersion = $keyVersion;
        $this->sessionDigest = $sessionDigest;
        $this->deviceType = $deviceType;
        $this->browser = $browser;
        $this->platform = $platform;
        $this->countryCode = $countryCode;
        $this->countryName = $countryName;
        $this->networkLabel = $networkLabel;
        $this->createdAt = $recordedAt;
        $this->lastSeenAt = $recordedAt;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getAccount(): LocalAccount
    {
        return $this->account;
    }

    public function getSecurityVersion(): int
    {
        return $this->securityVersion;
    }

    public function getKeyVersion(): string
    {
        return $this->keyVersion;
    }

    public function matchesDigest(string $keyVersion, string $sessionDigest): bool
    {
        return $this->keyVersion === $keyVersion && hash_equals($this->sessionDigest, $sessionDigest);
    }

    public function getDeviceType(): string
    {
        return $this->deviceType;
    }

    public function getBrowser(): string
    {
        return $this->browser;
    }

    public function getPlatform(): string
    {
        return $this->platform;
    }

    public function getCountryCode(): ?string
    {
        return $this->countryCode;
    }

    public function getCountryName(): ?string
    {
        return $this->countryName;
    }

    public function getNetworkLabel(): ?string
    {
        return $this->networkLabel;
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getLastSeenAt(): \DateTimeImmutable
    {
        return $this->lastSeenAt;
    }

    public function getRevokedAt(): ?\DateTimeImmutable
    {
        return $this->revokedAt;
    }

    public function isRevoked(): bool
    {
        return $this->revokedAt !== null;
    }

    public function recordSeen(\DateTimeImmutable $seenAt): void
    {
        if ($this->revokedAt === null && $seenAt > $this->lastSeenAt) {
            $this->lastSeenAt = $seenAt;
        }
    }

    public function rotateDigest(string $keyVersion, string $sessionDigest): void
    {
        if ($this->revokedAt !== null) {
            return;
        }

        $this->keyVersion = $keyVersion;
        $this->sessionDigest = $sessionDigest;
    }

    public function revoke(\DateTimeImmutable $revokedAt): void
    {
        $this->revokedAt ??= $revokedAt;
    }
}
