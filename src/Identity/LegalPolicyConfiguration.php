<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\AccountLegalConsent;
use App\Entity\LocalAccount;
use DateTimeImmutable;

final readonly class LegalPolicyConfiguration
{
    private ?LegalPolicy $terms;
    private ?LegalPolicy $privacy;
    private string $termsUrl;
    private string $privacyUrl;

    public function __construct(
        string $termsIdentifier,
        string $termsVersion,
        string $termsContent,
        string $termsUrl,
        string $privacyIdentifier,
        string $privacyVersion,
        string $privacyContent,
        string $privacyUrl,
    ) {
        $this->termsUrl = trim($termsUrl);
        $this->privacyUrl = trim($privacyUrl);
        $this->terms = self::policy($termsIdentifier, $termsVersion, $termsContent, $termsUrl);
        $this->privacy = self::policy($privacyIdentifier, $privacyVersion, $privacyContent, $privacyUrl);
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
        return self::isValidHttpUrl($this->termsUrl) ? $this->termsUrl : null;
    }

    public function privacyUrl(): ?string
    {
        return self::isValidHttpUrl($this->privacyUrl) ? $this->privacyUrl : null;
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
            && $acknowledgement->termsIdentifier === $terms->identifier
            && $acknowledgement->termsVersion === $terms->version
            && $acknowledgement->privacyIdentifier === $privacy->identifier
            && $acknowledgement->privacyVersion === $privacy->version;
    }

    public function createConsent(
        LocalAccount $account,
        LegalConsentAcknowledgement $acknowledgement,
        DateTimeImmutable $termsAcceptedAt,
        DateTimeImmutable $privacyAcceptedAt,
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
            $terms->identifier,
            $terms->version,
            $termsAcceptedAt,
            $privacy->identifier,
            $privacy->version,
            $privacyAcceptedAt,
        );
    }

    private static function policy(string $identifier, string $version, string $content, string $url): ?LegalPolicy
    {
        $identifier = trim($identifier);
        $version = trim($version);
        $url = trim($url);

        if ($identifier === '' || $version === '' || trim($content) === ''
            || mb_strlen($identifier) > 120 || mb_strlen($version) > 80
            || !self::isValidHttpUrl($url)
        ) {
            return null;
        }

        return new LegalPolicy($identifier, $version, $content, $url);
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