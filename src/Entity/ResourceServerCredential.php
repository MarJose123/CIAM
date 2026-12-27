<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\ResourceServerCredentialRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: ResourceServerCredentialRepository::class)]
#[ORM\Table(name: 'resource_server_credentials')]
#[ORM\UniqueConstraint(name: 'uniq_resource_server_credential_identifier', columns: ['identifier'])]
#[ORM\Index(name: 'idx_resource_server_credentials_resource_status', columns: ['app_key', 'status'])]
final class ResourceServerCredential
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: ResourceApplication::class)]
    #[ORM\JoinColumn(name: 'app_key', referencedColumnName: 'app_key', nullable: false, onDelete: 'RESTRICT')]
    private ResourceApplication $application;

    #[ORM\Column(length: 64)]
    private string $identifier;

    #[ORM\Column(name: 'secret_hash', length: 255)]
    private string $secretHash;

    #[ORM\Column(length: 16, enumType: ResourceServerCredentialStatus::class)]
    private ResourceServerCredentialStatus $status = ResourceServerCredentialStatus::Active;

    #[ORM\Column(name: 'rotated_at', type: Types::DATETIMETZ_IMMUTABLE)]
    private \DateTimeImmutable $rotatedAt;

    #[ORM\Column(name: 'expires_at', type: Types::DATETIMETZ_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $expiresAt;

    #[ORM\Column(name: 'revoked_at', type: Types::DATETIMETZ_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $revokedAt = null;

    #[ORM\Column(name: 'created_at', type: Types::DATETIMETZ_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    public function __construct(
        ResourceApplication $application,
        string $identifier,
        string $secretHash,
        \DateTimeImmutable $now,
        ?\DateTimeImmutable $expiresAt,
    ) {
        if (preg_match('/\Arsc_[A-Za-z0-9_-]{16,60}\z/', $identifier) !== 1 || $secretHash === '') {
            throw new \InvalidArgumentException('Resource-server credential data is invalid.');
        }

        $this->application = $application;
        $this->identifier = $identifier;
        $this->secretHash = $secretHash;
        $this->rotatedAt = $now;
        $this->createdAt = $now;
        $this->expiresAt = $expiresAt;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getApplication(): ResourceApplication
    {
        return $this->application;
    }

    public function getIdentifier(): string
    {
        return $this->identifier;
    }

    public function getSecretHash(): string
    {
        return $this->secretHash;
    }

    public function getStatus(): ResourceServerCredentialStatus
    {
        return $this->status;
    }

    public function isActiveAt(\DateTimeImmutable $now): bool
    {
        return $this->status === ResourceServerCredentialStatus::Active
            && ($this->expiresAt === null || $this->expiresAt > $now);
    }

    public function revoke(\DateTimeImmutable $now): void
    {
        $this->status = ResourceServerCredentialStatus::Revoked;
        $this->revokedAt = $now;
    }

    public function getRotatedAt(): \DateTimeImmutable
    {
        return $this->rotatedAt;
    }

    public function getExpiresAt(): ?\DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function getRevokedAt(): ?\DateTimeImmutable
    {
        return $this->revokedAt;
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }
}
