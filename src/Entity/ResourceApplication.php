<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\ResourceApplicationRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: ResourceApplicationRepository::class)]
#[ORM\Table(name: 'resource_applications')]
#[ORM\Index(name: 'idx_resource_applications_enabled', columns: ['enabled'])]
final class ResourceApplication
{
    #[ORM\Id]
    #[ORM\Column(name: 'app_key', length: 64)]
    private string $appKey;

    #[ORM\Column(options: ['default' => false])]
    private bool $enabled = false;

    #[ORM\Column(name: 'catalog_version')]
    private int $catalogVersion;

    #[ORM\Column(name: 'created_at', type: Types::DATETIMETZ_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'updated_at', type: Types::DATETIMETZ_IMMUTABLE)]
    private \DateTimeImmutable $updatedAt;

    public function __construct(string $appKey, int $catalogVersion, \DateTimeImmutable $now)
    {
        if (preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $appKey) !== 1 || $catalogVersion < 1) {
            throw new \InvalidArgumentException('Resource application registration is invalid.');
        }

        $this->appKey = $appKey;
        $this->catalogVersion = $catalogVersion;
        $this->createdAt = $now;
        $this->updatedAt = $now;
    }

    public function getAppKey(): string
    {
        return $this->appKey;
    }

    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    public function setEnabled(bool $enabled, \DateTimeImmutable $now): void
    {
        if ($this->enabled !== $enabled) {
            $this->enabled = $enabled;
            $this->updatedAt = $now;
        }
    }

    public function getCatalogVersion(): int
    {
        return $this->catalogVersion;
    }

    public function loadCatalogVersion(int $version, \DateTimeImmutable $now): void
    {
        if ($version < 1) {
            throw new \InvalidArgumentException('Catalog version must be positive.');
        }

        if ($this->catalogVersion !== $version) {
            $this->catalogVersion = $version;
            $this->updatedAt = $now;
        }
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getUpdatedAt(): \DateTimeImmutable
    {
        return $this->updatedAt;
    }
}
