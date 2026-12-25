<?php

declare(strict_types=1);

namespace App\Entity;

use App\Repository\AccountLegalConsentRepository;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: AccountLegalConsentRepository::class)]
#[ORM\Table(name: 'account_legal_consents')]
#[ORM\UniqueConstraint(name: 'uniq_account_legal_consents_account', columns: ['account_id'])]
#[ORM\Index(name: 'idx_account_legal_consents_org_time', columns: ['organization_id', 'privacy_accepted_at'])]
final class AccountLegalConsent
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\OneToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', referencedColumnName: 'id', nullable: true, onDelete: 'SET NULL')]
    private ?LocalAccount $account;

    #[ORM\ManyToOne(targetEntity: Organization::class)]
    #[ORM\JoinColumn(name: 'organization_id', nullable: true, onDelete: 'RESTRICT')]
    private ?Organization $organization;

    #[ORM\Column(name: 'terms_policy_identifier', length: 120)]
    private string $termsPolicyIdentifier;

    #[ORM\Column(name: 'terms_policy_version', length: 80)]
    private string $termsPolicyVersion;

    #[ORM\Column(name: 'terms_accepted_at', type: Types::DATETIMETZ_IMMUTABLE)]
    private \DateTimeImmutable $termsAcceptedAt;

    #[ORM\Column(name: 'privacy_policy_identifier', length: 120)]
    private string $privacyPolicyIdentifier;

    #[ORM\Column(name: 'privacy_policy_version', length: 80)]
    private string $privacyPolicyVersion;

    #[ORM\Column(name: 'privacy_accepted_at', type: Types::DATETIMETZ_IMMUTABLE)]
    private \DateTimeImmutable $privacyAcceptedAt;

    public function __construct(
        LocalAccount $account,
        ?Organization $organization,
        string $termsPolicyIdentifier,
        string $termsPolicyVersion,
        \DateTimeImmutable $termsAcceptedAt,
        string $privacyPolicyIdentifier,
        string $privacyPolicyVersion,
        \DateTimeImmutable $privacyAcceptedAt,
    ) {
        $this->account = $account;
        $this->organization = $organization;
        $this->termsPolicyIdentifier = $termsPolicyIdentifier;
        $this->termsPolicyVersion = $termsPolicyVersion;
        $this->termsAcceptedAt = $termsAcceptedAt;
        $this->privacyPolicyIdentifier = $privacyPolicyIdentifier;
        $this->privacyPolicyVersion = $privacyPolicyVersion;
        $this->privacyAcceptedAt = $privacyAcceptedAt;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getAccount(): ?LocalAccount
    {
        return $this->account;
    }

    public function detachAccount(): void
    {
        $this->account = null;
    }

    public function getOrganization(): ?Organization
    {
        return $this->organization;
    }

    public function assignOrganization(Organization $organization): void
    {
        $this->organization = $organization;
    }

    public function getTermsPolicyIdentifier(): string
    {
        return $this->termsPolicyIdentifier;
    }

    public function getTermsPolicyVersion(): string
    {
        return $this->termsPolicyVersion;
    }

    public function getTermsAcceptedAt(): \DateTimeImmutable
    {
        return $this->termsAcceptedAt;
    }

    public function getPrivacyPolicyIdentifier(): string
    {
        return $this->privacyPolicyIdentifier;
    }

    public function getPrivacyPolicyVersion(): string
    {
        return $this->privacyPolicyVersion;
    }

    public function getPrivacyAcceptedAt(): \DateTimeImmutable
    {
        return $this->privacyAcceptedAt;
    }
}
