<?php

declare(strict_types=1);

namespace App\Entity;

use DateTimeImmutable;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
#[ORM\Table(name: 'account_legal_consents')]
final class AccountLegalConsent
{
    #[ORM\Id]
    #[ORM\OneToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
    /** @phpstan-ignore property.onlyWritten (Doctrine hydrates this association.) */
    private LocalAccount $account;

    #[ORM\Column(name: 'terms_policy_identifier', length: 120)]
    private string $termsPolicyIdentifier;

    #[ORM\Column(name: 'terms_policy_version', length: 80)]
    private string $termsPolicyVersion;

    #[ORM\Column(name: 'terms_accepted_at', type: Types::DATETIMETZ_IMMUTABLE)]
    private DateTimeImmutable $termsAcceptedAt;

    #[ORM\Column(name: 'privacy_policy_identifier', length: 120)]
    private string $privacyPolicyIdentifier;

    #[ORM\Column(name: 'privacy_policy_version', length: 80)]
    private string $privacyPolicyVersion;

    #[ORM\Column(name: 'privacy_accepted_at', type: Types::DATETIMETZ_IMMUTABLE)]
    private DateTimeImmutable $privacyAcceptedAt;

    public function __construct(
        LocalAccount $account,
        string $termsPolicyIdentifier,
        string $termsPolicyVersion,
        DateTimeImmutable $termsAcceptedAt,
        string $privacyPolicyIdentifier,
        string $privacyPolicyVersion,
        DateTimeImmutable $privacyAcceptedAt,
    ) {
        $this->account = $account;
        $this->termsPolicyIdentifier = $termsPolicyIdentifier;
        $this->termsPolicyVersion = $termsPolicyVersion;
        $this->termsAcceptedAt = $termsAcceptedAt;
        $this->privacyPolicyIdentifier = $privacyPolicyIdentifier;
        $this->privacyPolicyVersion = $privacyPolicyVersion;
        $this->privacyAcceptedAt = $privacyAcceptedAt;
    }

    public function getTermsPolicyIdentifier(): string
    {
        return $this->termsPolicyIdentifier;
    }

    public function getTermsPolicyVersion(): string
    {
        return $this->termsPolicyVersion;
    }

    public function getTermsAcceptedAt(): DateTimeImmutable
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

    public function getPrivacyAcceptedAt(): DateTimeImmutable
    {
        return $this->privacyAcceptedAt;
    }
}