<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Repository\LocalAccountRepository;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final class LocalCredentialAuthenticator implements IdentityAuthenticatorInterface
{
    private LocalAccount $dummyAccount;

    public function __construct(
        private readonly LocalAccountRepository $accounts,
        private readonly UserPasswordHasherInterface $passwordHasher,
        private readonly EntityManagerInterface $entityManager,
        private readonly IdentityAuditLogger $audit,
        #[Autowire(service: 'limiter.identity_authentication')]
        private readonly RateLimiterFactoryInterface $limiter,
    ) {
        $this->dummyAccount = new LocalAccount('unknown@example.invalid');
        $this->dummyAccount->setPasswordHash($this->passwordHasher->hashPassword($this->dummyAccount, random_bytes(32)));
    }

    public function authenticate(string $email, #[\SensitiveParameter] string $password): ?CredentialAuthentication
    {
        $email = strtolower(trim($email));
        $rateLimit = $this->limiter->create(hash('sha256', $email))->consume();

        if (!$rateLimit->isAccepted()) {
            $this->audit->record('account.authentication_rate_limited');

            return null;
        }

        $account = $this->accounts->findByEmail($email);
        $hashTarget = $account?->getPassword() === null ? $this->dummyAccount : $account;
        $validPassword = $this->passwordHasher->isPasswordValid($hashTarget, $password);

        if ($account === null || !$validPassword || !$account->isActive()) {
            $this->audit->record('account.authentication_failed', $account);

            return null;
        }

        if ($this->passwordHasher->needsRehash($account)) {
            $account->setPasswordHash($this->passwordHasher->hashPassword($account, $password));
            $this->entityManager->flush();
        }

        $this->audit->record('account.authentication_succeeded', $account);

        return new CredentialAuthentication($account, $account->isTotpEnabled());
    }
}