<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Repository\LocalAccountRepository;
use DateInterval;
use DateTimeImmutable;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final readonly class AccountRecoveryService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private LocalAccountRepository $accounts,
        private IdentityTokenManager $tokens,
        private UserPasswordHasherInterface $passwordHasher,
        private PasswordPolicy $passwordPolicy,
        private IdentityMailer $mailer,
        private IdentityAuditLogger $audit,
        private ClockInterface $clock,
    ) {
    }

    public function request(string $email, DateTimeImmutable $requestedAt): void
    {
        $email = strtolower(trim($email));

        $this->entityManager->wrapInTransaction(function () use ($email, $requestedAt): void {
            $account = $this->accounts->findByEmail($email);

            if ($account === null) {
                $this->audit->record('account.recovery_request_rejected');

                return;
            }

            $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);

            if (!$account->isActive() || $account->getPassword() === null) {
                $this->audit->record('account.recovery_request_rejected');

                return;
            }

            if ($this->tokens->hasTokenIssuedAtOrAfter($account, TokenPurpose::PasswordRecovery, $requestedAt)) {
                return;
            }

            $now = $this->clock->now();
            $this->tokens->revokeOutstandingForAccount($account, TokenPurpose::PasswordRecovery, $now);
            $token = $this->tokens->issue(
                $account,
                TokenPurpose::PasswordRecovery,
                $now->add(new DateInterval('PT30M')),
                $requestedAt,
            );
            $this->entityManager->flush();
            $this->audit->record('account.recovery_requested', $account);
            $this->mailer->sendRecovery($account, $token);
        });
    }

    public function isResetTokenUsable(string $token): bool
    {
        $record = $this->tokens->findForConsumption($token, TokenPurpose::PasswordRecovery);

        return $record !== null
            && $record->getConsumedAt() === null
            && $record->getExpiresAt() > $this->clock->now()
            && $record->getAccount()->isActive();
    }

    public function reset(string $token, string $password): bool
    {
        $this->passwordPolicy->validate($password);

        return $this->entityManager->wrapInTransaction(function () use ($token, $password): bool {
            $now = $this->clock->now();
            $record = $this->tokens->findForConsumption($token, TokenPurpose::PasswordRecovery);

            if ($record === null) {
                $this->audit->record('account.recovery_failed');

                return false;
            }

            $account = $record->getAccount();
            $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);

            if (!$account->isActive()) {
                $this->audit->record('account.recovery_failed', $account);

                return false;
            }

            $record = $this->tokens->consumeRecord($record, $now);

            if ($record === null) {
                $this->audit->record('account.recovery_failed');

                return false;
            }

            if ($record->getExpiresAt() <= $now) {
                $this->audit->record('account.recovery_expired', $account);

                return false;
            }

            $this->tokens->revokeOutstandingForAccount($account, TokenPurpose::PasswordRecovery, $now);
            $account->setPasswordHash($this->passwordHasher->hashPassword($account, $password));
            $account->incrementSecurityVersion();
            $this->audit->record('account.recovery_completed', $account);

            return true;
        });
    }
}