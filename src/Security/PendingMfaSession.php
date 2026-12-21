<?php

declare(strict_types=1);

namespace App\Security;

use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

final readonly class PendingMfaSession
{
    public const KEY = 'identity.pending_mfa';

    private const LIFETIME_SECONDS = 300;

    public function __construct(private ClockInterface $clock)
    {
    }

    public function start(SessionInterface $session, int $accountId, int $securityVersion): void
    {
        $session->migrate(true);
        $session->set(self::KEY, [
            'account_id' => $accountId,
            'security_version' => $securityVersion,
            'expires_at' => $this->clock->now()->getTimestamp() + self::LIFETIME_SECONDS,
        ]);
    }

    public function accountId(SessionInterface $session): ?int
    {
        $pending = $session->get(self::KEY);

        if (!is_array($pending)
            || !isset($pending['account_id'], $pending['expires_at'])
            || !is_int($pending['account_id'])
            || !isset($pending['security_version'])
            || !is_int($pending['security_version'])
            || !is_int($pending['expires_at'])
            || $pending['expires_at'] <= $this->clock->now()->getTimestamp()
        ) {
            $this->clear($session);

            return null;
        }

        return $pending['account_id'];
    }

    public function matchesSecurityVersion(SessionInterface $session, int $securityVersion): bool
    {
        $pending = $session->get(self::KEY);

        if (!is_array($pending)
            || !isset($pending['security_version'])
            || !is_int($pending['security_version'])
            || $pending['security_version'] !== $securityVersion
        ) {
            $this->clear($session);

            return false;
        }

        return true;
    }

    public function clear(SessionInterface $session): void
    {
        $session->remove(self::KEY);
    }
}