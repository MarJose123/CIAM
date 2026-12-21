<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use InvalidArgumentException;

use League\OAuth2\Client\Provider\FacebookUser;
use League\OAuth2\Client\Provider\GithubResourceOwner;
use League\OAuth2\Client\Provider\GoogleUser;
use League\OAuth2\Client\Provider\ResourceOwnerInterface;
use TheNetworg\OAuth2\Client\Provider\AzureResourceOwner;

final class SocialProviderProfileMapper
{
    public function map(SocialProvider $provider, ResourceOwnerInterface $owner): ?SocialProviderProfile
    {
        return match ($provider) {
            SocialProvider::Google => $owner instanceof GoogleUser
                ? $this->create($owner->getId(), $owner->getEmail(), $owner->getFirstName(), $owner->getLastName())
                : null,
            SocialProvider::Facebook => $owner instanceof FacebookUser
                ? $this->create($owner->getId(), $owner->getEmail(), $owner->getFirstName(), $owner->getLastName())
                : null,
            SocialProvider::Github => $owner instanceof GithubResourceOwner
                ? $this->create($owner->getId(), $owner->getEmail())
                : null,
            SocialProvider::Microsoft => $owner instanceof AzureResourceOwner
                ? $this->microsoftProfile($owner)
                : null,
        };
    }

    private function microsoftProfile(AzureResourceOwner $owner): ?SocialProviderProfile
    {
        $tenant = $owner->getTenantId();
        $subject = $owner->getId();

        if (!is_string($tenant) || !is_string($subject)) {
            return null;
        }

        return $this->create(
            strtolower($tenant).':'.strtolower($subject),
            $owner->getEmail(),
            $owner->getFirstName(),
            $owner->getLastName(),
        );
    }

    /**
     * Provider values are untrusted; keep only the fields needed for local identity mapping.
     *
     * @param mixed $subject
     * @param mixed $email
     * @param mixed $givenName
     * @param mixed $familyName
     */
    private function create(mixed $subject, mixed $email, mixed $givenName = null, mixed $familyName = null): ?SocialProviderProfile
    {
        if ((!is_string($subject) && !is_int($subject))
            || ($email !== null && !is_string($email))
        ) {
            return null;
        }

        $subject = (string) $subject;
        if ($subject === '' || strlen($subject) > 255 || preg_match('/[\x00-\x1f\x7f]/', $subject) === 1) {
            return null;
        }

        $email = is_string($email) ? trim($email) : null;

        return new SocialProviderProfile(
            $subject,
            $email === '' ? null : $email,
            self::name($givenName),
            self::name($familyName),
        );
    }

    private static function name(mixed $value): ?string
    {
        if (!is_string($value)) {
            return null;
        }

        try {
            return LocalAccount::normalizePersonName($value);
        } catch (InvalidArgumentException) {
            return null;
        }
    }
}