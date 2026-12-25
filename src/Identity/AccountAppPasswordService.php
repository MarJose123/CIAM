<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\AccountAppPassword;
use App\Entity\LocalAccount;
use App\Repository\AccountAppPasswordRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\PasswordHasher\Hasher\PasswordHasherFactoryInterface;

final readonly class AccountAppPasswordService
{
    public function __construct(
        private AccountAppPasswordRepository $passwords,
        private EntityManagerInterface $entityManager,
        private PasswordHasherFactoryInterface $hasherFactory,
        private ClockInterface $clock,
        private IdentityAuditLogger $audit,
    ) {
    }

    /** @return list<AccountAppPassword> */
    public function listFor(LocalAccount $account): array
    {
        return $this->passwords->findForAccount($account);
    }

    public function issue(LocalAccount $account, string $label): IssuedAppPassword
    {
        $label = trim($label);
        if (
            $label === ''
            || mb_strlen($label) > 80
            || preg_match('/[\x00-\x1f\x7f]/u', $label) === 1
        ) {
            throw new \InvalidArgumentException('Enter a valid app-password name; accounts may have at most ten app passwords.');
        }

        if ($account->getId() === null) {
            throw new \InvalidArgumentException('Enter a valid app-password name; accounts may have at most ten app passwords.');
        }

        $selector = bin2hex(random_bytes(16));
        $secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $token = 'ciam_ap_'.$selector.'.'.$secret;
        $secretHash = $this->hasherFactory->getPasswordHasher($account)->hash($secret);

        $issued = $this->entityManager->wrapInTransaction(function () use (
            $account,
            $label,
            $selector,
            $secretHash,
            $token,
        ): ?IssuedAppPassword {
            $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);
            if (
                !$account->isActive()
                || $account->getPassword() === null
                || $this->passwords->countActiveForAccount($account) >= 10
            ) {
                return null;
            }

            $record = new AccountAppPassword($account, $selector, $secretHash, $label, $this->clock->now());
            $this->entityManager->persist($record);
            $this->entityManager->flush();
            $this->audit->record('account.app_password_created', $account);

            return new IssuedAppPassword($record, $token);
        });

        return $issued ?? throw new \InvalidArgumentException('Enter a valid app-password name; accounts may have at most ten app passwords.');
    }

    public function authenticate(string $token): ?LocalAccount
    {
        if (strlen($token) > 256 || preg_match('/\Aciam_ap_([a-f0-9]{32})\.([A-Za-z0-9_-]{43})\z/D', $token, $matches) !== 1) {
            return null;
        }

        $password = $this->passwords->findBySelector($matches[1]);
        if ($password === null || $password->isRevoked()) {
            return null;
        }

        $account = $password->getAccount();
        if (
            !$account->isActive()
            || !$this->hasherFactory->getPasswordHasher($account)->verify($password->getSecretHash(), $matches[2])
        ) {
            return null;
        }

        $this->audit->record('account.app_password_authenticated', $account);

        return $account;
    }

    public function revoke(LocalAccount $account, int $passwordId): bool
    {
        $password = $this->passwords->findOwnedById($account, $passwordId);
        if ($password === null || $password->isRevoked()) {
            return false;
        }

        $password->revoke($this->clock->now());
        $this->entityManager->flush();
        $this->audit->record('account.app_password_revoked', $account);

        return true;
    }
}
