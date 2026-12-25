<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\IdentityRecoveryCode;
use App\Entity\LocalAccount;
use App\Repository\IdentityRecoveryCodeRepository;
use App\Repository\LocalAccountRepository;
use Doctrine\ORM\EntityManagerInterface;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final readonly class TotpMfaService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private IdentityRecoveryCodeRepository $recoveryCodes,
        private LocalAccountRepository $accounts,
        private SecretCipher $cipher,
        private IdentityAuditLogger $audit,
        private ClockInterface $clock,
        #[Autowire(service: 'limiter.identity_mfa')]
        private RateLimiterFactoryInterface $limiter,
    ) {
    }

    public function beginEnrollment(LocalAccount $account): TotpEnrollment
    {
        if (!$account->isActive() || $account->isTotpEnabled()) {
            throw new \DomainException('MFA enrollment is not available for this account.');
        }

        $totp = TOTP::create(clock: $this->clock);
        $totp->setIssuer('Centralized Identity');
        $totp->setLabel($account->getEmail());
        $secret = $totp->getSecret();
        $account->setTotpSecret($this->cipher->encrypt($secret));
        $this->entityManager->flush();
        $this->audit->record('account.mfa_enrollment_started', $account);

        return new TotpEnrollment($secret, $totp->getProvisioningUri());
    }

    public function pendingEnrollment(LocalAccount $account): ?TotpEnrollment
    {
        $encryptedSecret = $account->getTotpSecret();

        if (!$account->isActive() || $account->isTotpEnabled() || $encryptedSecret === null) {
            return null;
        }

        $totp = $this->totp($encryptedSecret);
        $totp->setIssuer('Centralized Identity');
        $totp->setLabel($account->getEmail());

        return new TotpEnrollment($totp->getSecret(), $totp->getProvisioningUri());
    }

    /** @return list<string>|null */
    public function confirmEnrollment(LocalAccount $account, string $code): ?array
    {
        if (!$this->consumeAttempt($account)) {
            return null;
        }

        if (!$account->isActive() || $account->isTotpEnabled() || $account->getTotpSecret() === null) {
            $this->audit->record('account.mfa_enrollment_failed', $account);

            return null;
        }

        $totp = $this->totp($account->getTotpSecret());
        $timeStep = $this->matchingTimeStep($totp, $code);

        if ($timeStep === null) {
            $this->audit->record('account.mfa_enrollment_failed', $account);

            return null;
        }

        return $this->entityManager->wrapInTransaction(function () use ($account, $timeStep): ?array {
            if (!$this->accounts->acceptTotpTimeStep($account, $timeStep)) {
                $this->audit->record('account.mfa_enrollment_failed', $account);

                return null;
            }

            $this->recoveryCodes->deleteForAccount($account);
            $account->setTotpEnabled(true);
            $codes = [];
            $recoveryCodeEntities = $this->createRecoveryCodes($account, $codes);

            foreach ($recoveryCodeEntities as $recoveryCode) {
                $this->entityManager->persist($recoveryCode);
            }
            $this->audit->record('account.mfa_enabled', $account);

            return $codes;
        });
    }

    public function disable(LocalAccount $account): bool
    {
        if ($account->getId() === null) {
            return false;
        }

        return $this->entityManager->wrapInTransaction(function () use ($account): bool {
            if (
                !$account->isTotpEnabled()
                && $account->getTotpSecret() === null
                && $account->getLastTotpTimeStep() === null
            ) {
                return false;
            }

            $account->setTotpEnabled(false);
            $account->setTotpSecret(null);
            $account->setLastTotpTimeStep(null);
            $this->recoveryCodes->deleteForAccount($account);
            $this->audit->record('account.mfa_disabled', $account);

            return true;
        });
    }

    public function verifyChallenge(LocalAccount $account, string $code): bool
    {
        if (!$this->consumeAttempt($account)) {
            return false;
        }

        $encryptedSecret = $account->getTotpSecret();

        if (!$account->isActive() || !$account->isTotpEnabled() || $encryptedSecret === null) {
            $this->audit->record('account.mfa_challenge_failed', $account);

            return false;
        }

        $timeStep = $this->matchingTimeStep($this->totp($encryptedSecret), $code);

        if ($timeStep !== null && $this->entityManager->wrapInTransaction(
            fn (): bool => $this->accounts->acceptTotpTimeStep($account, $timeStep),
        )) {
            $this->audit->record('account.mfa_challenge_succeeded', $account);

            return true;
        }

        $accountId = $account->getId();

        if ($accountId !== null && $this->recoveryCodes->consume($account, hash('sha256', strtolower(trim($code))))) {
            $this->audit->record('account.mfa_recovery_code_used', $account);

            return true;
        }

        $this->audit->record('account.mfa_challenge_failed', $account);

        return false;
    }

    private function consumeAttempt(LocalAccount $account): bool
    {
        $accountId = $account->getId();

        if ($accountId === null) {
            return false;
        }

        if ($this->limiter->create((string) $accountId)->consume()->isAccepted()) {
            return true;
        }

        $this->audit->record('account.mfa_rate_limited', $account);

        return false;
    }

    private function totp(string $encryptedSecret): TOTP
    {
        $secret = $this->cipher->decrypt($encryptedSecret);

        if ($secret === '') {
            throw new \UnexpectedValueException('The stored TOTP secret is empty.');
        }

        return TOTP::createFromSecret($secret, $this->clock);
    }

    private function matchingTimeStep(TOTP $totp, string $code): ?int
    {
        if (preg_match('/\A\d{6}\z/D', $code) !== 1) {
            return null;
        }

        $period = $totp->getPeriod();
        $timestamp = max(0, $this->clock->now()->getTimestamp());
        $epoch = $totp->getEpoch();
        $currentTimeStep = intdiv(max(0, $timestamp - $epoch), $period);
        $earliestTimeStep = max(0, $currentTimeStep - 1);

        for ($timeStep = $currentTimeStep + 1; $timeStep >= $earliestTimeStep; --$timeStep) {
            $stepTimestamp = max(0, $epoch + $timeStep * $period);

            if ($totp->verify($code, $stepTimestamp) && hash_equals($totp->at($stepTimestamp), $code)) {
                return $timeStep;
            }
        }

        return null;
    }

    /**
     * @param list<string> $plainCodes
     *
     * @return list<IdentityRecoveryCode>
     */
    private function createRecoveryCodes(LocalAccount $account, array &$plainCodes): array
    {
        $codes = [];
        $plainCodes = [];
        $now = $this->clock->now();

        for ($i = 0; $i < 10; ++$i) {
            $code = strtoupper(bin2hex(random_bytes(16)));
            $plainCodes[] = $code;
            $codes[] = new IdentityRecoveryCode($account, hash('sha256', strtolower($code)), $now);
        }

        return $codes;
    }
}
