<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\AccountSession;
use App\Entity\LocalAccount;
use App\Repository\AccountSessionRepository;
use App\Repository\LocalAccountRepository;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

final readonly class AccountSessionService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private AccountSessionRepository $sessions,
        private LocalAccountRepository $accounts,
        private AccountSessionDigest $digests,
        private AccountReauthenticationService $reauthentication,
        private GeoIpResolver $geoIp,
        private IdentityAuditLogger $audit,
        private ClockInterface $clock,
    ) {
    }

    public function isConfigured(): bool
    {
        return $this->digests->isConfigured();
    }

    public function recordRequest(
        LocalAccount $account,
        string $sessionId,
        string $userAgent,
        ?string $clientIp,
    ): bool {
        $this->assertConfiguredForAccount($account);

        $allDigests = $this->digests->digestsForSession($sessionId);
        $activeDigest = $this->digests->activeDigest($sessionId);
        $existing = $this->sessions->findForAccountByDigests($account, $allDigests);
        $securityVersion = $this->accounts->findPersistedSecurityVersion($account);
        $now = $this->clock->now();
        if ($securityVersion === null) {
            return false;
        }

        if ($existing !== null) {
            if ($existing->isRevoked()) {
                return false;
            }

            if ($existing->getSecurityVersion() !== $securityVersion) {
                $existing->revoke($now);
                $this->entityManager->flush();

                return false;
            }

            if ($existing->getKeyVersion() !== $activeDigest['key_version']) {
                $existing->rotateDigest($activeDigest['key_version'], $activeDigest['session_digest']);
            }
            $existing->recordSeen($now);
            $this->entityManager->flush();

            return true;
        }

        $fingerprint = $this->deviceFingerprint($userAgent);
        $metadata = $clientIp === null ? null : $this->geoIp->resolve($clientIp);
        $this->entityManager->persist(new AccountSession(
            account: $account,
            securityVersion: $securityVersion,
            keyVersion: $activeDigest['key_version'],
            sessionDigest: $activeDigest['session_digest'],
            deviceType: $fingerprint['device_type'],
            browser: $fingerprint['browser'],
            platform: $fingerprint['platform'],
            countryCode: $metadata?->countryCode,
            countryName: $metadata?->countryName,
            networkLabel: $metadata?->networkLabel,
            recordedAt: $now,
        ));
        $this->entityManager->flush();

        return true;
    }

    /** @return list<AccountSessionView> */
    public function recentForAccount(LocalAccount $account, ?string $currentSessionId = null, int $limit = 50): array
    {
        $this->assertConfiguredForAccount($account);
        $currentDigests = $currentSessionId === null ? [] : $this->digests->digestsForSession($currentSessionId);
        $views = [];
        foreach ($this->sessions->findRecentForAccount($account, $limit) as $session) {
            $views[] = new AccountSessionView(
                $session,
                isset($currentDigests[$session->getKeyVersion()])
                    && $session->matchesDigest($session->getKeyVersion(), $currentDigests[$session->getKeyVersion()]),
            );
        }

        return $views;
    }

    public function rebindSession(
        LocalAccount $account,
        string $previousSessionId,
        string $currentSessionId,
    ): void {
        $this->assertConfiguredForAccount($account);
        if ($account->getId() === null || $previousSessionId === $currentSessionId) {
            return;
        }

        $previousDigests = $this->digests->digestsForSession($previousSessionId);
        $currentDigest = $this->digests->activeDigest($currentSessionId);
        $trackedSession = $this->sessions->findForAccountByDigests($account, $previousDigests);
        if ($trackedSession === null || $trackedSession->isRevoked()) {
            return;
        }

        $trackedSession->rotateDigest($currentDigest['key_version'], $currentDigest['session_digest']);
        $this->entityManager->flush();
    }

    public function revokeRemoteSession(
        LocalAccount $account,
        int $sessionId,
        string $currentSessionId,
        SessionInterface $session,
    ): bool {
        $this->assertConfiguredForAccount($account);
        if (
            $sessionId <= 0
            || $account->getId() === null
            || !$this->reauthentication->hasFreshSensitiveStepUp($account, $session)
        ) {
            return false;
        }

        $currentDigests = $this->digests->digestsForSession($currentSessionId);

        return $this->entityManager->wrapInTransaction(function () use ($account, $sessionId, $currentDigests): bool {
            $session = $this->sessions->findOwnedById($account, $sessionId);
            if (
                $session === null
                || $session->isRevoked()
                || (isset($currentDigests[$session->getKeyVersion()])
                    && $session->matchesDigest($session->getKeyVersion(), $currentDigests[$session->getKeyVersion()]))
            ) {
                return false;
            }

            $session->revoke($this->clock->now());
            $this->audit->record('account.session_revoked', $account);

            return true;
        });
    }

    public function revokeOtherSessions(
        LocalAccount $account,
        string $currentSessionId,
        SessionInterface $session,
    ): int {
        $this->assertConfiguredForAccount($account);
        if ($account->getId() === null || !$this->reauthentication->hasFreshSensitiveStepUp($account, $session)) {
            return 0;
        }

        $currentDigests = $this->digests->digestsForSession($currentSessionId);

        return $this->entityManager->wrapInTransaction(function () use ($account, $currentDigests): int {
            $revokedCount = 0;
            $now = $this->clock->now();
            foreach ($this->sessions->findActiveForAccount($account) as $session) {
                if (
                    isset($currentDigests[$session->getKeyVersion()])
                    && $session->matchesDigest($session->getKeyVersion(), $currentDigests[$session->getKeyVersion()])
                ) {
                    continue;
                }

                $session->revoke($now);
                ++$revokedCount;
            }

            if ($revokedCount > 0) {
                $this->audit->record('account.sessions_revoked', $account);
            }

            return $revokedCount;
        });
    }

    private function assertConfiguredForAccount(LocalAccount $account): void
    {
        if (
            !$this->digests->isConfigured()
            || $account->getId() === null
            || $this->sessions->hasSessionWithUnknownKeyVersion($account, $this->digests->versions())
        ) {
            throw new AccountSessionTrackingUnavailable();
        }
    }

    /** @return array{device_type: string, browser: string, platform: string} */
    private function deviceFingerprint(string $userAgent): array
    {
        if ($userAgent === '') {
            return ['device_type' => 'unknown', 'browser' => 'unknown', 'platform' => 'unknown'];
        }

        $deviceType = preg_match('/ipad|tablet/i', $userAgent) === 1
            ? 'tablet'
            : (preg_match('/mobile|iphone|android/i', $userAgent) === 1 ? 'mobile' : 'desktop');
        $browser = match (true) {
            preg_match('/edg\//i', $userAgent) === 1 => 'edge',
            preg_match('/opr\//i', $userAgent) === 1 => 'opera',
            preg_match('/firefox\//i', $userAgent) === 1 => 'firefox',
            preg_match('/chrome\//i', $userAgent) === 1 => 'chrome',
            preg_match('/safari\//i', $userAgent) === 1 => 'safari',
            default => 'other',
        };
        $platform = match (true) {
            preg_match('/iphone|ipad|ipod/i', $userAgent) === 1 => 'ios',
            preg_match('/android/i', $userAgent) === 1 => 'android',
            preg_match('/windows/i', $userAgent) === 1 => 'windows',
            preg_match('/macintosh|mac os/i', $userAgent) === 1 => 'macos',
            preg_match('/cros/i', $userAgent) === 1 => 'chromeos',
            preg_match('/linux/i', $userAgent) === 1 => 'linux',
            default => 'other',
        };

        return ['device_type' => $deviceType, 'browser' => $browser, 'platform' => $platform];
    }
}
