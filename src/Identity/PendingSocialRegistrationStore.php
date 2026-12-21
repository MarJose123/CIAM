<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use InvalidArgumentException;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

final readonly class PendingSocialRegistrationStore
{
    private const SESSION_KEY = 'identity.pending_social_registration';
    private const LIFETIME_SECONDS = 600;

    public function __construct(private ClockInterface $clock)
    {
    }

    public function begin(SessionInterface $session, SocialProvider $provider, SocialProviderProfile $profile): void
    {
        if ($profile->email === null) {
            throw new \LogicException('A social registration requires an email address.');
        }

        $session->set(self::SESSION_KEY, [
            'provider' => $provider->value,
            'subject' => $profile->subject,
            'email' => $profile->email,
            'given_name' => $profile->givenName,
            'family_name' => $profile->familyName,
            'expires_at' => $this->clock->now()->getTimestamp() + self::LIFETIME_SECONDS,
        ]);
    }

    public function get(SessionInterface $session): ?PendingSocialRegistration
    {
        $stored = $session->get(self::SESSION_KEY);
        if (!is_array($stored)) {
            $session->remove(self::SESSION_KEY);

            return null;
        }

        $providerValue = $stored['provider'] ?? null;
        $subject = $stored['subject'] ?? null;
        $email = $stored['email'] ?? null;
        $expiresAt = $stored['expires_at'] ?? null;

        if (!is_string($providerValue)
            || !is_string($subject)
            || $subject === ''
            || strlen($subject) > 255
            || preg_match('/[\x00-\x1f\x7f]/', $subject) === 1
            || !is_string($email)
            || strlen($email) > 254
            || filter_var($email, FILTER_VALIDATE_EMAIL) === false
            || !is_int($expiresAt)
            || $expiresAt <= $this->clock->now()->getTimestamp()
        ) {
            $session->remove(self::SESSION_KEY);

            return null;
        }

        $provider = SocialProvider::tryFrom($providerValue);
        if ($provider === null) {
            $session->remove(self::SESSION_KEY);

            return null;
        }

        return new PendingSocialRegistration(
            $provider,
            $subject,
            $email,
            self::name($stored['given_name'] ?? null),
            self::name($stored['family_name'] ?? null),
        );
    }

    public function clear(SessionInterface $session): void
    {
        $session->remove(self::SESSION_KEY);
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