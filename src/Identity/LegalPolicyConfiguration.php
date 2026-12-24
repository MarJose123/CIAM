<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\AccountLegalConsent;
use App\Entity\LocalAccount;

final readonly class LegalPolicyConfiguration
{
    private ?LegalPolicy $terms;
    private ?LegalPolicy $privacy;

    public function __construct(
        string $termsUrl,
        string $privacyUrl,
    ) {
        $this->terms = self::policy($termsUrl);
        $this->privacy = self::policy($privacyUrl);
    }

    public function terms(): ?LegalPolicy
    {
        return $this->terms;
    }

    public function privacy(): ?LegalPolicy
    {
        return $this->privacy;
    }

    public function termsUrl(): ?string
    {
        return $this->terms?->url;
    }

    public function privacyUrl(): ?string
    {
        return $this->privacy?->url;
    }

    public function isAvailable(): bool
    {
        return $this->terms !== null && $this->privacy !== null;
    }

    public function matches(LegalConsentAcknowledgement $acknowledgement): bool
    {
        $terms = $this->terms;
        $privacy = $this->privacy;

        return $terms !== null
            && $privacy !== null
            && $acknowledgement->termsAccepted
            && $acknowledgement->privacyAccepted
            && $acknowledgement->termsUrl === $terms->url
            && $acknowledgement->privacyUrl === $privacy->url;
    }

    public function createConsent(
        LocalAccount $account,
        LegalConsentAcknowledgement $acknowledgement,
        \DateTimeImmutable $termsAcceptedAt,
        \DateTimeImmutable $privacyAcceptedAt,
    ): ?AccountLegalConsent {
        if (!$this->matches($acknowledgement)) {
            return null;
        }

        $terms = $this->terms;
        $privacy = $this->privacy;

        if ($terms === null || $privacy === null) {
            return null;
        }

        return new AccountLegalConsent(
            $account,
            $account->getOrganizationOrNull(),
            $terms->identifier,
            $terms->version,
            $termsAcceptedAt,
            $privacy->identifier,
            $privacy->version,
            $privacyAcceptedAt,
        );
    }

    private static function policy(string $url): ?LegalPolicy
    {
        $url = trim($url);

        if (!self::isValidHttpUrl($url)) {
            return null;
        }

        return new LegalPolicy($url);
    }

    private static function isValidHttpUrl(string $url): bool
    {
        if (filter_var($url, FILTER_VALIDATE_URL) === false) {
            return false;
        }

        $parts = parse_url($url);
        $scheme = is_array($parts) ? ($parts['scheme'] ?? null) : null;
        $host = is_array($parts) ? ($parts['host'] ?? null) : null;

        return is_string($scheme)
            && in_array(strtolower($scheme), ['http', 'https'], true)
            && is_string($host)
            && $host !== '';
    }
}
