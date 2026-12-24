<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Repository\LocalAccountRepository;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;

final readonly class AccountSettingsService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private LocalAccountRepository $accounts,
        private IdentityTokenManager $tokens,
        private IdentityMailer $mailer,
        private IdentityAuditLogger $audit,
        private ClockInterface $clock,
    ) {
    }

    public function requestEmailChange(LocalAccount $account, string $address): bool
    {
        $address = strtolower(trim($address));
        if (
            !$account->isActive()
            || strlen($address) > 254
            || filter_var($address, FILTER_VALIDATE_EMAIL) === false
        ) {
            return false;
        }

        try {
            return $this->entityManager->wrapInTransaction(function () use ($account, $address): bool {
                if ($account->getId() === null) {
                    return false;
                }

                $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);
                if (!$account->isActive() || $address === $account->getEmail()) {
                    return false;
                }

                $currentOwner = $this->accounts->findByEmail($address);
                $pendingOwner = $this->accounts->findByPendingEmail($address);
                if ($this->belongsToAnotherAccount($currentOwner, $account)
                    || $this->belongsToAnotherAccount($pendingOwner, $account)
                ) {
                    $this->audit->record('account.email_change_request_rejected', $account);

                    return false;
                }

                $now = $this->clock->now();
                $this->tokens->revokeOutstandingForAccount($account, TokenPurpose::EmailChangeVerification, $now);
                $account->setPendingEmail($address);
                $token = $this->tokens->issue(
                    $account,
                    TokenPurpose::EmailChangeVerification,
                    $now->add(new \DateInterval('PT30M')),
                );
                $this->audit->record('account.email_change_requested', $account);
                $this->mailer->sendEmailChangeVerification($account, $address, $token);

                return true;
            });
        } catch (UniqueConstraintViolationException $exception) {
            if (str_contains($exception->getMessage(), 'uniq_local_accounts_pending_email')) {
                return false;
            }

            throw $exception;
        }
    }

    public function isEmailChangeTokenUsable(string $token, LocalAccount $account): bool
    {
        $record = $this->tokens->findForConsumption($token, TokenPurpose::EmailChangeVerification);

        return $record !== null
            && $record->getAccount()->getId() === $account->getId()
            && $record->getConsumedAt() === null
            && $record->getExpiresAt() > $this->clock->now()
            && $record->getAccount()->isActive()
            && $record->getAccount()->getPendingEmail() !== null;
    }

    public function confirmEmailChange(string $token, LocalAccount $account): bool
    {
        $originalEmail = $account->getEmail();
        $originalPendingEmail = $account->getPendingEmail();

        try {
            return $this->entityManager->wrapInTransaction(function () use ($token, $account): bool {
                $now = $this->clock->now();
                $currentAccountId = $account->getId();
                $record = $this->tokens->findForConsumption($token, TokenPurpose::EmailChangeVerification);
                if ($record === null || $currentAccountId === null || $record->getAccount()->getId() !== $currentAccountId) {
                    $this->audit->record('account.email_change_verification_failed');

                    return false;
                }

                $account = $record->getAccount();

                $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);
                if ($record->getConsumedAt() !== null || !$account->isActive()) {
                    $this->audit->record('account.email_change_verification_failed', $account);

                    return false;
                }

                if ($record->getExpiresAt() <= $now) {
                    $this->tokens->consumeRecord($record, $now);
                    $this->audit->record('account.email_change_verification_expired', $account);

                    return false;
                }

                $pendingEmail = $account->getPendingEmail();
                if ($pendingEmail === null) {
                    $this->audit->record('account.email_change_verification_failed', $account);

                    return false;
                }

                $currentOwner = $this->accounts->findByEmail($pendingEmail);
                $pendingOwner = $this->accounts->findByPendingEmail($pendingEmail);
                if ($this->belongsToAnotherAccount($currentOwner, $account)
                    || $this->belongsToAnotherAccount($pendingOwner, $account)
                ) {
                    $this->tokens->consumeRecord($record, $now);
                    $this->tokens->revokeOutstandingForAccount($account, TokenPurpose::EmailChangeVerification, $now);
                    $account->setPendingEmail(null);
                    $this->audit->record('account.email_change_conflict', $account);

                    return false;
                }

                if ($this->tokens->consumeRecord($record, $now) === null) {
                    $this->audit->record('account.email_change_verification_failed', $account);

                    return false;
                }

                $account->setEmail($pendingEmail);
                $account->markPrimaryEmailVerified($now);
                $account->setPendingEmail(null);
                $this->tokens->revokeOutstandingForAccount($account, TokenPurpose::EmailChangeVerification, $now);
                $this->audit->record('account.email_change_verified', $account);

                return true;
            });
        } catch (UniqueConstraintViolationException $exception) {
            if (str_contains($exception->getMessage(), 'uniq_local_accounts_email')
                || str_contains($exception->getMessage(), 'local_accounts.email')
            ) {
                $account->setEmail($originalEmail);
                $account->setPendingEmail($originalPendingEmail);

                return false;
            }

            throw $exception;
        }
    }

    private function belongsToAnotherAccount(?LocalAccount $owner, LocalAccount $account): bool
    {
        return $owner !== null && $owner->getId() !== $account->getId();
    }
}
