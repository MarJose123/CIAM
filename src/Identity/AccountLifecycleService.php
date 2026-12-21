<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Entity\SocialIdentity;
use App\Identity\LegalConsentAcknowledgement;
use App\Repository\LocalAccountRepository;
use App\Repository\SocialIdentityRepository;
use DateInterval;
use DomainException;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\Security\Core\Authorization\AuthorizationCheckerInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;
use Symfony\Component\Workflow\Registry;
use Symfony\Component\Workflow\WorkflowInterface;

final readonly class AccountLifecycleService
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private LocalAccountRepository $accounts,
        private SocialIdentityRepository $socialIdentities,
        private Registry $workflows,
        private AuthorizationCheckerInterface $authorizationChecker,
        private \Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface $passwordHasher,
        private PasswordPolicy $passwordPolicy,
        private IdentityTokenManager $tokens,
        private IdentityMailer $mailer,
        private IdentityAuditLogger $audit,
        private ClockInterface $clock,
        private LegalPolicyConfiguration $legalPolicies,
    ) {
    }

    public function register(
        string $email,
        string $password,
        string $givenName,
        string $familyName,
        LegalConsentAcknowledgement $acknowledgement,
    ): bool
    {
        if (!$this->legalPolicies->isAvailable() || !$this->legalPolicies->matches($acknowledgement)) {
            return false;
        }

        $this->passwordPolicy->validate($password);
        $email = self::normalizeEmail($email);
        $account = new LocalAccount($email);
        $account->setRegistrationNames($givenName, $familyName);
        $account->setPasswordHash($this->passwordHasher->hashPassword($account, $password));
        $consent = $this->legalPolicies->createConsent(
            $account,
            $acknowledgement,
            $this->clock->now(),
            $this->clock->now(),
        );
        if ($consent === null) {
            return false;
        }

        try {
            return $this->entityManager->wrapInTransaction(function () use ($account, $consent, $email): bool {
                if ($this->accounts->findByEmail($email) !== null) {
                    $this->audit->record('account.signup_duplicate');

                    return false;
                }

                $this->workflow($account)->apply($account, 'self_signup');
                $this->entityManager->persist($account);
                $this->entityManager->persist($consent);
                $token = $this->tokens->issue(
                    $account,
                    TokenPurpose::EmailVerification,
                    $this->clock->now()->add(new DateInterval('PT1H')),
                );
                $this->audit->record('account.self_signup', $account);
                $this->mailer->sendVerification($account, $token);

                return true;
            });
        } catch (UniqueConstraintViolationException $exception) {
            if (!str_contains($exception->getMessage(), 'uniq_local_accounts_email')) {
                throw $exception;
            }

            return false;
        }
    }

    public function registerFromSocial(
        SocialProvider $provider,
        string $subject,
        string $email,
        string $givenName,
        string $familyName,
        LegalConsentAcknowledgement $acknowledgement,
    ): ?LocalAccount {
        if (!$this->legalPolicies->isAvailable() || !$this->legalPolicies->matches($acknowledgement)) {
            return null;
        }

        $email = self::normalizeEmail($email);

        if (strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            $this->audit->record('account.social_signup_rejected');

            return null;
        }

        try {
            return $this->entityManager->wrapInTransaction(function () use (
                $provider,
                $subject,
                $email,
                $givenName,
                $familyName,
                $acknowledgement,
            ): ?LocalAccount {
                if ($this->accounts->findByEmail($email) !== null
                    || $this->socialIdentities->findByProviderAndSubject($provider, $subject) !== null
                ) {
                    $this->audit->record('account.social_signup_duplicate');

                    return null;
                }

                $account = new LocalAccount($email);
                $account->setRegistrationNames($givenName, $familyName);
                $consent = $this->legalPolicies->createConsent(
                    $account,
                    $acknowledgement,
                    $this->clock->now(),
                    $this->clock->now(),
                );
                if ($consent === null) {
                    return null;
                }

                $this->workflow($account)->apply($account, 'self_signup');
                $this->entityManager->persist($account);
                $this->entityManager->persist($consent);
                $this->entityManager->persist(new SocialIdentity($provider, $subject, $account));
                $token = $this->tokens->issue(
                    $account,
                    TokenPurpose::EmailVerification,
                    $this->clock->now()->add(new DateInterval('PT1H')),
                );
                $this->audit->record('account.social_signup', $account);
                $this->mailer->sendVerification($account, $token);

                return $account;
            });
        } catch (UniqueConstraintViolationException $exception) {
            if (str_contains($exception->getMessage(), 'uniq_local_accounts_email')
                || str_contains($exception->getMessage(), 'local_accounts.email')
                || str_contains($exception->getMessage(), 'uniq_social_identity_provider_subject')
                || str_contains($exception->getMessage(), 'social_identities.provider')
            ) {
                return null;
            }

            throw $exception;
        }
    }

    public function invite(string $email): bool
    {
        $this->requireAdministrator();
        $email = self::normalizeEmail($email);

        try {
            return $this->entityManager->wrapInTransaction(function () use ($email): bool {
                if ($this->accounts->findByEmail($email) !== null) {
                    $this->audit->record('account.invitation_duplicate');

                    return false;
                }

                $account = new LocalAccount($email);
                $this->workflow($account)->apply($account, 'admin_invite');
                $this->entityManager->persist($account);
                $token = $this->tokens->issue(
                    $account,
                    TokenPurpose::Invitation,
                    $this->clock->now()->add(new DateInterval('P3D')),
                );
                $this->audit->record('account.invited', $account);
                $this->mailer->sendInvitation($account, $token);

                return true;
            });
        } catch (UniqueConstraintViolationException $exception) {
            if (!self::isEmailUniqueConstraintViolation($exception)) {
                throw $exception;
            }

            return false;
        }
    }

    public function provision(string $email, string $password): LocalAccount
    {
        $this->requireAdministrator();
        $this->passwordPolicy->validate($password);
        $email = self::normalizeEmail($email);

        if ($this->accounts->findByEmail($email) !== null) {
            throw new \DomainException('The account already exists.');
        }

        $account = new LocalAccount($email);
        $this->workflow($account)->apply($account, 'admin_provision');
        $account->setPasswordHash($this->passwordHasher->hashPassword($account, $password));
        $this->entityManager->persist($account);
        try {
            $this->entityManager->flush();
        } catch (UniqueConstraintViolationException $exception) {
            if (!self::isEmailUniqueConstraintViolation($exception)) {
                throw $exception;
            }

            throw new DomainException('The account already exists.', previous: $exception);
        }
        $this->audit->record('account.provisioned', $account);

        return $account;
    }

    public function verifyEmail(string $token): bool
    {
        return $this->entityManager->wrapInTransaction(function () use ($token): bool {
            $record = $this->tokens->consume($token, TokenPurpose::EmailVerification, $this->clock->now());

            if ($record === null) {
                $this->audit->record('account.email_verification_failed');

                return false;
            }

            $account = $record->getAccount();

            if ($record->getExpiresAt() <= $this->clock->now()) {
                if ($this->workflow($account)->can($account, 'expire')) {
                    $this->workflow($account)->apply($account, 'expire');
                }
                $this->audit->record('account.email_verification_expired', $account);

                return false;
            }

            if (!$this->workflow($account)->can($account, 'verify_email')) {
                $this->audit->record('account.email_verification_failed', $account);

                return false;
            }

            $this->workflow($account)->apply($account, 'verify_email');
            $this->audit->record('account.email_verified', $account);

            return true;
        });
    }

    public function acceptInvitation(
        string $token,
        string $password,
        string $givenName,
        string $familyName,
        LegalConsentAcknowledgement $acknowledgement,
    ): bool
    {
        if (!$this->legalPolicies->matches($acknowledgement)) {
            return false;
        }

        $givenName = LocalAccount::normalizePersonName($givenName);
        $familyName = LocalAccount::normalizePersonName($familyName);
        $this->passwordPolicy->validate($password);

        return $this->entityManager->wrapInTransaction(function () use (
            $token,
            $password,
            $givenName,
            $familyName,
            $acknowledgement,
        ): bool {
            $record = $this->tokens->consume($token, TokenPurpose::Invitation, $this->clock->now());

            if ($record === null) {
                $this->audit->record('account.invitation_acceptance_failed');

                return false;
            }

            $account = $record->getAccount();

            if ($record->getExpiresAt() <= $this->clock->now()) {
                if ($this->workflow($account)->can($account, 'expire')) {
                    $this->workflow($account)->apply($account, 'expire');
                }
                $this->audit->record('account.invitation_expired', $account);

                return false;
            }

            if (!$this->workflow($account)->can($account, 'accept_invitation')) {
                $this->audit->record('account.invitation_acceptance_failed', $account);

                return false;
            }

            $account->setRegistrationNames($givenName, $familyName);
            $account->setPasswordHash($this->passwordHasher->hashPassword($account, $password));
            $consent = $this->legalPolicies->createConsent(
                $account,
                $acknowledgement,
                $this->clock->now(),
                $this->clock->now(),
            );

            if ($consent === null) {
                return false;
            }

            $this->entityManager->persist($consent);
            $this->workflow($account)->apply($account, 'accept_invitation');
            $this->audit->record('account.invitation_accepted', $account);

            return true;
        });
    }

    public function activate(LocalAccount $account): void
    {
        $this->requireAdministrator();
        $this->workflow($account)->apply($account, 'activate');
        $this->entityManager->flush();
        $this->audit->record('account.activated', $account);
    }

    public function disable(LocalAccount $account): void
    {
        $this->requireAdministrator();
        $this->entityManager->wrapInTransaction(function () use ($account): void {
            $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);
            $this->workflow($account)->apply($account, 'disable');
            $account->incrementSecurityVersion();
            $this->tokens->revokeOutstandingForAccount(
                $account,
                TokenPurpose::PasswordRecovery,
                $this->clock->now(),
            );
            $this->audit->record('account.disabled', $account);
        });
    }

    public function updateEmail(LocalAccount $account, string $email): void
    {
        $this->requireAdministrator();
        $previousEmail = $account->getEmail();
        $account->setEmail(self::normalizeEmail($email));
        try {
            $this->entityManager->flush();
        } catch (UniqueConstraintViolationException $exception) {
            if (!self::isEmailUniqueConstraintViolation($exception)) {
                throw $exception;
            }

            $account->setEmail($previousEmail);
            throw new DomainException('The account already exists.', previous: $exception);
        }
        $this->audit->record('account.email_updated', $account);
    }

    public function updateProfile(LocalAccount $account, string $displayName): void
    {
        $displayName = LocalAccount::normalizeDisplayName($displayName);

        $this->entityManager->wrapInTransaction(function () use ($account, $displayName): void {
            $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);

            if (!$account->isActive()) {
                throw new AccessDeniedException('Only active accounts may update profile data.');
            }

            $account->setDisplayName($displayName);
        });
    }

    private function workflow(LocalAccount $account): WorkflowInterface
    {
        return $this->workflows->get($account, 'identity_account');
    }

    private function requireAdministrator(): void
    {
        if (!$this->authorizationChecker->isGranted('ROLE_ADMIN')) {
            throw new AccessDeniedException();
        }
    }

    private static function isEmailUniqueConstraintViolation(UniqueConstraintViolationException $exception): bool
    {
        return str_contains($exception->getMessage(), 'uniq_local_accounts_email')
            || str_contains($exception->getMessage(), 'local_accounts.email');
    }

    private static function normalizeEmail(string $email): string
    {
        return strtolower(trim($email));
    }
}