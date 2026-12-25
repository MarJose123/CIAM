<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Security\SafeRedirectPath;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final readonly class AccountReauthenticationService
{
    public const SESSION_KEY = '_account_reauthentication';
    public const RETURN_PATH_KEY = '_account_reauthentication_return_path';
    public const EXPLICIT_STEP_UP_KEY = '_account_reauthentication_explicit_step_up';
    public const IDLE_TIMEOUT_SECONDS = 600;
    public const SENSITIVE_STEP_UP_SECONDS = 10800;
    public const MAX_PASSWORD_LENGTH = 1024;

    public function __construct(
        private ClockInterface $clock,
        private UserPasswordHasherInterface $passwordHasher,
        private WebAuthnAuthentication $webAuthn,
        private int $sensitiveStepUpSeconds,
    ) {
    }

    public function hasSessionState(SessionInterface $session): bool
    {
        return $session->has(self::SESSION_KEY);
    }

    public function bindSuccessfulAuthentication(LocalAccount $account, SessionInterface $session): bool
    {
        return $this->bindSession($account, $session, $this->clock->now()->getTimestamp());
    }

    /** @return array{account_id: int, security_version: int, timestamp: int}|null */
    public function captureNavigationActivity(LocalAccount $account, SessionInterface $session): ?array
    {
        $state = $this->boundState($account, $session);
        if ($state === null) {
            return null;
        }

        $timestamp = $this->clock->now()->getTimestamp();
        $elapsed = $timestamp - $state['last_activity'];
        if ($elapsed < 0 || $elapsed >= self::IDLE_TIMEOUT_SECONDS) {
            return null;
        }

        return [
            'account_id' => $state['account_id'],
            'security_version' => $state['security_version'],
            'timestamp' => $timestamp,
        ];
    }

    public function isFresh(LocalAccount $account, SessionInterface $session): bool
    {
        $state = $this->boundState($account, $session);
        if ($state === null) {
            return false;
        }

        $elapsed = $this->clock->now()->getTimestamp() - $state['last_activity'];

        return $elapsed >= 0 && $elapsed < self::IDLE_TIMEOUT_SECONDS;
    }

    public function hasFreshSensitiveStepUp(LocalAccount $account, SessionInterface $session): bool
    {
        $state = $this->boundState($account, $session);
        if ($state === null) {
            return false;
        }

        $elapsed = $this->clock->now()->getTimestamp() - $state['reauthenticated_at'];

        return $elapsed >= 0 && $elapsed < $this->sensitiveStepUpSeconds;
    }

    public function hasExplicitSensitiveStepUp(LocalAccount $account, SessionInterface $session): bool
    {
        $state = $this->boundState($account, $session);
        $timestamp = $state['step_up_at'] ?? null;
        if (!is_int($timestamp)) {
            return false;
        }

        $elapsed = $this->clock->now()->getTimestamp() - $timestamp;

        return $elapsed >= 0 && $elapsed < $this->sensitiveStepUpSeconds;
    }

    public function remainingIdleSeconds(LocalAccount $account, SessionInterface $session): int
    {
        $state = $this->boundState($account, $session);
        if ($state === null) {
            return 0;
        }

        $elapsed = $this->clock->now()->getTimestamp() - $state['last_activity'];
        if ($elapsed < 0 || $elapsed >= self::IDLE_TIMEOUT_SECONDS) {
            return 0;
        }

        return self::IDLE_TIMEOUT_SECONDS - $elapsed;
    }

    public function recordActivity(LocalAccount $account, SessionInterface $session): bool
    {
        if (!$this->isFresh($account, $session)) {
            return false;
        }

        $state = $session->get(self::SESSION_KEY);
        if (!is_array($state)) {
            return false;
        }

        $state['last_activity'] = $this->clock->now()->getTimestamp();
        $session->set(self::SESSION_KEY, $state);

        return true;
    }

    /** @param array{account_id: int, security_version: int, timestamp: int} $activity */
    public function recordNavigationActivity(
        LocalAccount $account,
        SessionInterface $session,
        array $activity,
    ): bool {
        $state = $this->boundState($account, $session);
        $now = $this->clock->now()->getTimestamp();
        if (
            $state === null
            || $state['account_id'] !== $activity['account_id']
            || $state['security_version'] !== $activity['security_version']
            || $activity['timestamp'] < $state['reauthenticated_at']
            || $activity['timestamp'] > $now
            || $state['last_activity'] >= $activity['timestamp']
        ) {
            return false;
        }

        $state['last_activity'] = $activity['timestamp'];
        $session->set(self::SESSION_KEY, $state);

        return true;
    }

    public function supportsPasswordStepUp(LocalAccount $account): bool
    {
        return $account->getId() !== null && $account->getPassword() !== null;
    }

    public function supportsWebAuthnStepUp(LocalAccount $account): bool
    {
        return $account->getId() !== null
            && $account->isActive()
            && $this->webAuthn->isConfigured()
            && $this->webAuthn->hasCredentials($account);
    }

    public function completePasswordStepUp(
        LocalAccount $account,
        string $password,
        SessionInterface $session,
        bool $explicitStepUp = true,
    ): bool {
        if (!$this->isCurrentPasswordValid($account, $password)) {
            return false;
        }

        $previousState = $explicitStepUp ? null : $this->boundState($account, $session);
        if (!$session->migrate(true)) {
            return false;
        }

        $timestamp = $this->clock->now()->getTimestamp();
        $stepUpAt = $explicitStepUp ? $timestamp : ($previousState['step_up_at'] ?? null);

        return $this->bindSession($account, $session, $timestamp, is_int($stepUpAt) ? $stepUpAt : null);
    }

    public function isCurrentPasswordValid(LocalAccount $account, string $password): bool
    {
        return $this->supportsPasswordStepUp($account)
            && $password !== ''
            && strlen($password) <= self::MAX_PASSWORD_LENGTH
            && $this->passwordHasher->isPasswordValid($account, $password);
    }

    public function completeWebAuthnStepUp(
        LocalAccount $account,
        string $credentialJson,
        SessionInterface $session,
        bool $explicitStepUp = true,
    ): bool {
        if (
            !$this->supportsWebAuthnStepUp($account)
            || strlen($credentialJson) > 32768
            || !$this->webAuthn->verifyAssertion($account, $credentialJson)
        ) {
            return false;
        }

        $previousState = $explicitStepUp ? null : $this->boundState($account, $session);
        if (!$session->migrate(true)) {
            return false;
        }

        $timestamp = $this->clock->now()->getTimestamp();
        $stepUpAt = $explicitStepUp ? $timestamp : ($previousState['step_up_at'] ?? null);

        return $this->bindSession($account, $session, $timestamp, is_int($stepUpAt) ? $stepUpAt : null);
    }

    public function safeReturnPath(?string $targetPath): string
    {
        $safePath = SafeRedirectPath::resolve($targetPath, '/account');
        $path = parse_url($safePath, PHP_URL_PATH);

        if (!is_string($path) || !$this->isProtectedPath($path) || $this->isExemptPath($path)) {
            return '/account';
        }

        return $safePath;
    }

    public function isProtectedPath(string $path): bool
    {
        return $path === '/account'
            || str_starts_with($path, '/account/')
            || $path === '/admin/accounts'
            || str_starts_with($path, '/admin/accounts/');
    }

    public function isExemptPath(string $path): bool
    {
        return in_array($path, [
            '/account/reauthenticate',
            '/account/reauthenticate/status',
            '/account/reauthenticate/activity',
            '/logout',
        ], true);
    }

    /** @return array{account_id: int, security_version: int, reauthenticated_at: int, last_activity: int, step_up_at?: int}|null */
    private function boundState(LocalAccount $account, SessionInterface $session): ?array
    {
        $state = $session->get(self::SESSION_KEY);
        $accountId = $account->getId();

        if (
            !is_array($state)
            || $accountId === null
            || ($state['account_id'] ?? null) !== $accountId
            || ($state['security_version'] ?? null) !== $account->getSecurityVersion()
            || !is_int($state['reauthenticated_at'] ?? null)
            || $state['reauthenticated_at'] > $this->clock->now()->getTimestamp()
            || !is_int($state['last_activity'] ?? null)
            || (array_key_exists('step_up_at', $state) && !is_int($state['step_up_at']))
        ) {
            return null;
        }

        /* @var array{account_id: int, security_version: int, reauthenticated_at: int, last_activity: int, step_up_at?: int} $state */
        return $state;
    }

    private function bindSession(
        LocalAccount $account,
        SessionInterface $session,
        int $timestamp,
        ?int $stepUpAt = null,
    ): bool {
        $accountId = $account->getId();
        if ($accountId === null) {
            return false;
        }

        $state = [
            'account_id' => $accountId,
            'security_version' => $account->getSecurityVersion(),
            'reauthenticated_at' => $timestamp,
            'last_activity' => $timestamp,
        ];
        if ($stepUpAt !== null) {
            $state['step_up_at'] = $stepUpAt;
        }

        $session->set(self::SESSION_KEY, $state);

        return true;
    }
}
