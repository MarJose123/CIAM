<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\RegisteredOidcClientRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use League\Bundle\OAuth2ServerBundle\Model\AbstractClient;

#[ORM\Entity(repositoryClass: RegisteredOidcClientRepository::class)]
#[ORM\Table(name: 'registered_oidc_clients')]
#[ORM\Index(name: 'idx_registered_oidc_client_org_active', columns: ['organization_id', 'active'])]
class RegisteredOidcClient extends AbstractClient
{
    /** @var non-empty-string */
    #[ORM\Id]
    #[ORM\Column(length: 255)]
    protected string $identifier;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\ManyToOne(targetEntity: Organization::class)]
    #[ORM\JoinColumn(name: 'organization_id', nullable: true, onDelete: 'RESTRICT')]
    private ?Organization $organization = null;

    #[ORM\Column(name: 'client_purpose', length: 24, enumType: RegisteredOidcClientPurpose::class)]
    private RegisteredOidcClientPurpose $clientPurpose = RegisteredOidcClientPurpose::ConsumerApi;

    #[ORM\Column(name: 'client_type', length: 16, enumType: RegisteredOidcClientType::class)]
    private RegisteredOidcClientType $clientType;

    #[ORM\Column(name: 'pkce_required', options: ['default' => false])]
    private bool $pkceRequired = false;

    #[ORM\Column(name: 'token_endpoint_auth_method', length: 32)]
    private string $tokenEndpointAuthMethod;

    /** @param non-empty-string $identifier */
    public function __construct(string $name, string $identifier, ?string $secret)
    {
        parent::__construct($name, $identifier, $secret);
        $this->createdAt = new \DateTimeImmutable();
        $this->clientType = $secret === null
            ? RegisteredOidcClientType::Public
            : RegisteredOidcClientType::Confidential;
        $this->tokenEndpointAuthMethod = $secret === null ? 'none' : 'client_secret_basic';
    }

    public function getClientId(): string
    {
        return $this->getIdentifier();
    }

    public function getCreatedAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function getOrganization(): ?Organization
    {
        return $this->organization;
    }

    public function getClientPurpose(): RegisteredOidcClientPurpose
    {
        return $this->clientPurpose;
    }

    public function getClientType(): RegisteredOidcClientType
    {
        return $this->clientType;
    }

    public function setPurpose(RegisteredOidcClientPurpose $purpose, ?Organization $organization): void
    {
        if (($purpose === RegisteredOidcClientPurpose::ConsumerApi && $organization === null)
            || ($purpose === RegisteredOidcClientPurpose::FirstPartyWeb && $organization !== null)
        ) {
            throw new \InvalidArgumentException('Client purpose and organization ownership are inconsistent.');
        }

        $this->clientPurpose = $purpose;
        $this->organization = $organization;
    }

    public function setClientType(RegisteredOidcClientType $clientType): void
    {
        if ($clientType->isConfidential() !== $this->isConfidential()) {
            throw new \InvalidArgumentException('Client type must match whether a client secret is configured.');
        }

        $this->clientType = $clientType;
        $this->tokenEndpointAuthMethod = $clientType->isConfidential() ? 'client_secret_basic' : 'none';
    }

    public function setPkceRequired(bool $required): void
    {
        $this->pkceRequired = $required;
        $this->setAllowPlainTextPkce(false);
    }

    public function isPkceRequired(): bool
    {
        return $this->pkceRequired;
    }

    public function getTokenEndpointAuthMethod(): string
    {
        return $this->tokenEndpointAuthMethod;
    }

    public function getConsentConfigurationFingerprint(): string
    {
        $grants = array_map(strval(...), $this->getGrants());
        $scopes = array_map(strval(...), $this->getScopes());
        $redirectUris = array_map(strval(...), $this->getRedirectUris());
        sort($grants, SORT_STRING);
        sort($scopes, SORT_STRING);
        sort($redirectUris, SORT_STRING);

        return hash('sha256', json_encode([
            'client_id' => $this->getClientId(),
            'organization_id' => $this->organization?->getId(),
            'purpose' => $this->clientPurpose->value,
            'type' => $this->clientType->value,
            'active' => $this->isActive(),
            'name' => $this->getName(),
            'grants' => $grants,
            'scopes' => $scopes,
            'redirect_uris' => $redirectUris,
            'pkce_required' => $this->pkceRequired,
            'allow_plain_text_pkce' => $this->isPlainTextPkceAllowed(),
            'token_endpoint_auth_method' => $this->tokenEndpointAuthMethod,
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
    }
}
