<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\OidcConsentGrantRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: OidcConsentGrantRepository::class)]
#[ORM\Table(name: 'oidc_consent_grants')]
#[ORM\UniqueConstraint(name: 'uniq_oidc_consent_account_client', columns: ['account_id', 'client_id'])]
class OidcConsentGrant
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /**
     * @phpstan-ignore property.onlyWritten, property.unusedType (Doctrine assigns the generated identifier after insertion.)
     */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: false, onDelete: 'CASCADE')]
    /** @phpstan-ignore property.onlyWritten (Doctrine hydrates this association.) */
    private LocalAccount $account;

    #[ORM\ManyToOne(targetEntity: RegisteredOidcClient::class)]
    #[ORM\JoinColumn(name: 'client_id', referencedColumnName: 'identifier', nullable: false, onDelete: 'CASCADE')]
    /** @phpstan-ignore property.onlyWritten (Doctrine hydrates this association.) */
    private RegisteredOidcClient $client;

    /** @var list<string> */
    #[ORM\Column(type: Types::JSON)]
    private array $scopes;

    #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(name: 'updated_at', type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $updatedAt;

    /** @param list<string> $scopes */
    public function __construct(LocalAccount $account, RegisteredOidcClient $client, array $scopes)
    {
        $now = new \DateTimeImmutable();
        $this->account = $account;
        $this->client = $client;
        $this->scopes = array_values(array_unique($scopes));
        $this->createdAt = $now;
        $this->updatedAt = $now;
    }

    /** @param list<string> $scopes */
    public function mergeScopes(array $scopes): void
    {
        foreach ($scopes as $scope) {
            if (!in_array($scope, $this->scopes, true)) {
                $this->scopes[] = $scope;
            }
        }

        $this->updatedAt = new \DateTimeImmutable();
    }

    /** @return list<string> */
    public function getScopes(): array
    {
        return $this->scopes;
    }

    public function getAccount(): LocalAccount
    {
        return $this->account;
    }

    public function getClient(): RegisteredOidcClient
    {
        return $this->client;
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
