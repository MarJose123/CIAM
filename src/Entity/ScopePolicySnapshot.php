<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\ScopePolicySnapshotRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: ScopePolicySnapshotRepository::class)]
#[ORM\Table(name: 'api_scope_policy_snapshots')]
final class ScopePolicySnapshot
{
    #[ORM\Id]
    #[ORM\Column(name: 'scope_id', type: Types::TEXT)]
    private string $scopeId;

    #[ORM\Column(name: 'application_key', type: Types::TEXT)]
    private string $applicationKey;

    #[ORM\Column(name: 'scope_namespace', type: Types::TEXT)]
    private string $scopeNamespace;

    #[ORM\Column(type: Types::TEXT)]
    private string $audience;

    #[ORM\Column(length: 16)]
    private string $action;

    #[ORM\Column(type: Types::BOOLEAN)]
    private bool $enabled;

    /** @var list<string> */
    #[ORM\Column(type: Types::JSON)]
    private array $grants;

    /** @var list<string> */
    #[ORM\Column(name: 'operation_ids', type: Types::JSON)]
    private array $operationIds;

    #[ORM\Column(name: 'display_name', type: Types::TEXT)]
    private string $displayName;

    #[ORM\Column(type: Types::TEXT)]
    private string $description;

    #[ORM\Column(name: 'registry_version')]
    private int $registryVersion;

    #[ORM\Column(name: 'retired_at', type: Types::DATETIMETZ_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $retiredAt = null;

    /**
     * @param list<string> $grants
     * @param list<string> $operationIds
     */
    public function __construct(
        string $scopeId,
        string $applicationKey,
        string $scopeNamespace,
        string $audience,
        string $action,
        bool $enabled,
        array $grants,
        array $operationIds,
        string $displayName,
        string $description,
        int $registryVersion,
    ) {
        if ($registryVersion < 1) {
            throw new \InvalidArgumentException('Scope registry version must be positive.');
        }

        $this->scopeId = $scopeId;
        $this->applicationKey = $applicationKey;
        $this->scopeNamespace = $scopeNamespace;
        $this->audience = $audience;
        $this->action = $action;
        $this->enabled = $enabled;
        $this->grants = $grants;
        $this->operationIds = $operationIds;
        $this->displayName = $displayName;
        $this->description = $description;
        $this->registryVersion = $registryVersion;
    }

    public function getScopeId(): string
    {
        return $this->scopeId;
    }

    /** @return list<string> */
    public function getOperationIds(): array
    {
        return $this->operationIds;
    }

    /**
     * @param list<string> $grants
     * @param list<string> $operationIds
     */
    public function matchesImmutablePolicy(
        string $applicationKey,
        string $scopeNamespace,
        string $audience,
        string $action,
        bool $enabled,
        array $grants,
        array $operationIds,
    ): bool {
        return $this->applicationKey === $applicationKey
            && $this->scopeNamespace === $scopeNamespace
            && $this->audience === $audience
            && $this->action === $action
            && $this->enabled === $enabled
            && self::sameSet($this->grants, $grants)
            && self::sameSet($this->operationIds, $operationIds);
    }

    /**
     * @param list<string> $left
     * @param list<string> $right
     */
    private static function sameSet(array $left, array $right): bool
    {
        sort($left, SORT_STRING);
        sort($right, SORT_STRING);

        return $left === $right;
    }

    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    /** @return list<string> */
    public function getGrants(): array
    {
        return $this->grants;
    }

    public function hasSamePresentation(string $displayName, string $description): bool
    {
        return $this->displayName === $displayName && $this->description === $description;
    }

    public function synchronizePresentation(string $displayName, string $description, int $registryVersion): void
    {
        if ($registryVersion < $this->registryVersion) {
            throw new \InvalidArgumentException('Scope registry version cannot decrease.');
        }

        if (
            ($this->displayName !== $displayName || $this->description !== $description)
            && $registryVersion <= $this->registryVersion
        ) {
            throw new \InvalidArgumentException('Presentation changes require a scope registry version increase.');
        }

        $this->displayName = $displayName;
        $this->description = $description;
        $this->registryVersion = $registryVersion;
    }

    public function retire(\DateTimeImmutable $retiredAt): void
    {
        $this->enabled = false;
        $this->retiredAt ??= $retiredAt;
    }

    public function advanceRegistryVersion(int $registryVersion): void
    {
        if ($registryVersion < $this->registryVersion) {
            throw new \InvalidArgumentException('Scope registry version cannot decrease.');
        }

        $this->registryVersion = $registryVersion;
    }

    public function getRegistryVersion(): int
    {
        return $this->registryVersion;
    }

    public function getDisplayName(): string
    {
        return $this->displayName;
    }

    public function getDescription(): string
    {
        return $this->description;
    }

    public function getRetiredAt(): ?\DateTimeImmutable
    {
        return $this->retiredAt;
    }
}
