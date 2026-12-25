<?php

declare(strict_types=1);

namespace App\Identity;

use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

final readonly class SocialAuthenticationFlow
{
    private const SESSION_KEY = 'identity.social_auth_flows';
    private const LIFETIME_SECONDS = 600;

    public function __construct(private ClockInterface $clock)
    {
    }

    public function begin(
        SessionInterface $session,
        SocialProvider $provider,
        string $state,
        ?int $accountId,
    ): void {
        if ($state === '' || strlen($state) > 512) {
            throw new \LogicException('The OAuth client did not generate a usable state value.');
        }

        $flows = [hash('sha256', $state) => [
            'provider' => $provider->value,
            'account_id' => $accountId,
            'expires_at' => $this->clock->now()->getTimestamp() + self::LIFETIME_SECONDS,
        ]];
        $session->set(self::SESSION_KEY, $flows);
    }

    public function consume(
        SessionInterface $session,
        SocialProvider $provider,
        string $state,
    ): ?SocialAuthenticationIntent {
        if ($state === '' || strlen($state) > 512) {
            return null;
        }

        $flows = $session->get(self::SESSION_KEY, []);
        if (!is_array($flows)) {
            $session->remove(self::SESSION_KEY);

            return null;
        }

        $key = hash('sha256', $state);
        $flow = $flows[$key] ?? null;
        unset($flows[$key]);
        if ($flows === []) {
            $session->remove(self::SESSION_KEY);
        } else {
            $session->set(self::SESSION_KEY, $flows);
        }

        if (!is_array($flow)
            || ($flow['provider'] ?? null) !== $provider->value
            || !is_int($flow['expires_at'] ?? null)
            || $flow['expires_at'] <= $this->clock->now()->getTimestamp()
        ) {
            return null;
        }

        $accountId = $flow['account_id'] ?? null;
        if ($accountId !== null && (!is_int($accountId) || $accountId < 1)) {
            return null;
        }

        return new SocialAuthenticationIntent($accountId);
    }

    public function discardProvider(SessionInterface $session, SocialProvider $provider): void
    {
        $flows = $session->get(self::SESSION_KEY, []);
        if (!is_array($flows)) {
            $session->remove(self::SESSION_KEY);

            return;
        }

        foreach ($flows as $key => $flow) {
            if (is_array($flow) && ($flow['provider'] ?? null) === $provider->value) {
                unset($flows[$key]);
            }
        }

        if ($flows === []) {
            $session->remove(self::SESSION_KEY);
        } else {
            $session->set(self::SESSION_KEY, $flows);
        }
    }
}
