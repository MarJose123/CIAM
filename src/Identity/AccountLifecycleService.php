<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Entity\Organization;
use App\Entity\SocialIdentity;
use App\Repository\AccountLegalConsentRepository;
use App\Repository\IdentityAuditEventRepository;
use App\Repository\LocalAccountRepository;
use App\Repository\SocialIdentityRepository;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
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
        private OrganizationAuthorizationService $organizationAuthorization,
        private OrganizationMembershipService $organizationMembership,
        private \Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface $passwordHasher,
        private PasswordPolicy $passwordPolicy,
        private IdentityTokenManager $tokens,
        private IdentityMailer $mailer,
        private IdentityAuditLogger $audit,
        private ClockInterface $clock,
        private LegalPolicyConfiguration $legalPolicies,
        private AccountSettingsService $accountSettings,
        private AccountReauthenticationService $reauthentication,
        private LegalConsentRetentionPolicy $consentRetention,
        private ProfilePhotoStorage $profilePhotos,
        private AccountLegalConsentRepository $consents,
        private IdentityAuditEventRepository $auditEvents,
    ) {
    }

    public function register(
        string $email,
        string $password,
        string $givenName,
        string $familyName,
        LegalConsentAcknowledgement $acknowledgement,
    ): bool {
        try {
            $givenName = LocalAccount::normalizePersonName($givenName);
            $familyName = LocalAccount::normalizePersonName($familyName);
        } catch (\InvalidArgumentException) {
            return false;
        }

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
                if ($this->accounts->findByEmail($email) !== null || $this->accounts->findByPendingEmail($email) !== null) {
                    $this->audit->record('account.signup_duplicate');

                    return false;
                }

                $this->workflow($account)->apply($account, 'self_signup');
                $this->entityManager->persist($account);
                $this->entityManager->persist($consent);
                $token = $this->tokens->issue(
                    $account,
                    TokenPurpose::EmailVerification,
                    $this->clock->now()->add(new \DateInterval('PT1H')),
                );
                $this->entityManager->flush();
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
        try {
            $givenName = LocalAccount::normalizePersonName($givenName);
            $familyName = LocalAccount::normalizePersonName($familyName);
        } catch (\InvalidArgumentException) {
            $this->audit->record('account.social_signup_rejected');

            return null;
        }

        if (!$this->legalPolicies->isAvailable() || !$this->legalPolicies->matches($acknowledgement)) {
            return null;
        }

        try {
            $email = self::normalizeEmail($email);
        } catch (\InvalidArgumentException) {
            $this->audit->record('account.social_signup_rejected');

            return null;
        }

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
                    || $this->accounts->findByPendingEmail($email) !== null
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
                    $this->clock->now()->add(new \DateInterval('PT1H')),
                );
                $this->entityManager->flush();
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

    public function invite(LocalAccount $owner, string $email, SessionInterface $session): bool
    {
        $organization = $this->requireFreshOwner($owner, $session);
        $email = self::normalizeEmail($email);

        try {
            return $this->entityManager->wrapInTransaction(function () use ($owner, $email, $organization, $session): bool {
                $this->entityManager->refresh($organization, LockMode::PESSIMISTIC_WRITE);
                $this->entityManager->refresh($owner, LockMode::PESSIMISTIC_WRITE);
                $currentOrganization = $this->requireFreshOwner($owner, $session);
                if ($currentOrganization->getId() !== $organization->getId()) {
                    throw new AccessDeniedException();
                }

                if ($this->accounts->findByEmail($email) !== null || $this->accounts->findByPendingEmail($email) !== null) {
                    $this->audit->recordOrganizationEvent('organization.invitation_duplicate', $organization, $owner, null);

                    return false;
                }

                $account = new LocalAccount($email);
                $account->assignOrganization($organization);
                $this->workflow($account)->apply($account, 'admin_invite');
                $this->entityManager->persist($account);
                $token = $this->tokens->issue(
                    $account,
                    TokenPurpose::Invitation,
                    $this->clock->now()->add(new \DateInterval('P3D')),
                );
                $this->entityManager->flush();
                $this->audit->recordOrganizationEvent('organization.member_invited', $organization, $owner, $account);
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

    public function provision(
        LocalAccount $owner,
        string $email,
        string $givenName,
        string $familyName,
        string $password,
        SessionInterface $session,
    ): LocalAccount {
        $organization = $this->requireFreshOwner($owner, $session);
        $this->passwordPolicy->validate($password);
        $email = self::normalizeEmail($email);
        $givenName = LocalAccount::normalizePersonName($givenName);
        $familyName = LocalAccount::normalizePersonName($familyName);

        try {
            return $this->entityManager->wrapInTransaction(function () use (
                $owner,
                $organization,
                $email,
                $givenName,
                $familyName,
                $password,
                $session,
            ): LocalAccount {
                $this->entityManager->refresh($organization, LockMode::PESSIMISTIC_WRITE);
                $this->entityManager->refresh($owner, LockMode::PESSIMISTIC_WRITE);
                $currentOrganization = $this->requireFreshOwner($owner, $session);
                if ($currentOrganization->getId() !== $organization->getId()) {
                    throw new AccessDeniedException();
                }

                if ($this->accounts->findByEmail($email) !== null || $this->accounts->findByPendingEmail($email) !== null) {
                    throw new \DomainException('The account already exists.');
                }

                $account = new LocalAccount($email);
                $account->assignOrganization($organization);
                $account->setRegistrationNames($givenName, $familyName);
                $this->workflow($account)->apply($account, 'admin_provision');
                $account->setPasswordHash($this->passwordHasher->hashPassword($account, $password));
                $this->entityManager->persist($account);
                $this->entityManager->flush();
                $this->audit->recordOrganizationEvent('organization.member_provisioned', $organization, $owner, $account);

                return $account;
            });
        } catch (UniqueConstraintViolationException $exception) {
            if (!self::isEmailUniqueConstraintViolation($exception)) {
                throw $exception;
            }

            throw new \DomainException('The account already exists.', previous: $exception);
        }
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
            $account->markPrimaryEmailVerified($this->clock->now());
            $this->organizationMembership->promoteVerifiedSignupToOwner($account);
            $this->auditEvents->assignUnattributedToOrganization($account, $account->getOrganization());
            $consent = $this->consents->findForAccount($account);
            if ($consent === null) {
                throw new \LogicException('A verified signup requires its legal consent record.');
            }
            $consent->assignOrganization($account->getOrganization());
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
    ): bool {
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
            $account->getOrganization();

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
            $account->markPrimaryEmailVerified($this->clock->now());
            $this->audit->record('account.invitation_accepted', $account);

            return true;
        });
    }

    public function activate(LocalAccount $owner, LocalAccount $account, SessionInterface $session): void
    {
        $organization = $this->requireFreshOwner($owner, $session);
        $this->organizationAuthorization->requireMemberManagement($owner, $account);

        $this->entityManager->wrapInTransaction(function () use ($owner, $account, $organization, $session): void {
            $this->lockAndRecheckMemberMutation($owner, $account, $organization, $session);

            $this->workflow($account)->apply($account, 'activate');
            $this->audit->recordOrganizationEvent('organization.member_activated', $organization, $owner, $account);
        });
    }

    public function disable(LocalAccount $owner, LocalAccount $account, SessionInterface $session): void
    {
        $organization = $this->requireFreshOwner($owner, $session);
        $this->organizationAuthorization->requireMemberManagement($owner, $account);

        $this->entityManager->wrapInTransaction(function () use ($owner, $account, $organization, $session): void {
            $this->lockAndRecheckMemberMutation($owner, $account, $organization, $session);

            $this->workflow($account)->apply($account, 'disable');
            $account->incrementSecurityVersion();
            $this->tokens->revokeOutstandingForAccount(
                $account,
                TokenPurpose::PasswordRecovery,
                $this->clock->now(),
            );
            $this->audit->recordOrganizationEvent('organization.member_disabled', $organization, $owner, $account);
        });
    }

    public function updateEmail(
        LocalAccount $owner,
        LocalAccount $account,
        string $email,
        SessionInterface $session,
    ): bool {
        $organization = $this->requireFreshOwner($owner, $session);
        $this->organizationAuthorization->requireMemberManagement($owner, $account);
        $email = self::normalizeEmail($email);

        return $this->entityManager->wrapInTransaction(function () use ($owner, $account, $organization, $email, $session): bool {
            $this->lockAndRecheckMemberMutation($owner, $account, $organization, $session);
            if (!$account->isActive()) {
                return false;
            }

            $updated = $this->accountSettings->requestEmailChange($account, $email);
            if ($updated) {
                $this->audit->recordOrganizationEvent(
                    'organization.member_email_change_requested',
                    $organization,
                    $owner,
                    $account,
                );
            }

            return $updated;
        });
    }

    public function deleteMember(
        LocalAccount $owner,
        LocalAccount $account,
        string $confirmation,
        SessionInterface $session,
    ): void {
        $organization = $this->requireFreshOwner($owner, $session);
        $this->organizationAuthorization->requireMemberManagement($owner, $account);

        if (!$this->consentRetention->isConfigured()) {
            throw new \LogicException('Legal-consent retention must be explicitly configured before account deletion.');
        }

        if ($confirmation !== 'DELETE') {
            throw new \InvalidArgumentException('Explicit deletion confirmation is required.');
        }

        $this->entityManager->wrapInTransaction(function () use ($owner, $account, $organization, $session): void {
            $this->lockAndRecheckMemberMutation($owner, $account, $organization, $session);
            if (!$this->consentRetention->isConfigured()) {
                throw new AccessDeniedException();
            }

            $consent = $this->consents->findForAccount($account);
            $consent?->detachAccount();
            $this->audit->recordOrganizationEvent('organization.member_deleted', $organization, $owner, $account);
            $this->entityManager->remove($account);
        });

        $this->profilePhotos->deleteAfterAccountDeletion($account);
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

    private function lockAndRecheckMemberMutation(
        LocalAccount $owner,
        LocalAccount $account,
        Organization $organization,
        SessionInterface $session,
    ): void {
        $organizationId = $organization->getId();
        $ownerId = $owner->getId();
        $accountId = $account->getId();

        if ($organizationId === null || $ownerId === null || $accountId === null || $ownerId === $accountId) {
            throw new AccessDeniedException();
        }

        $this->entityManager->refresh($organization, LockMode::PESSIMISTIC_WRITE);
        $this->entityManager->refresh($owner, LockMode::PESSIMISTIC_WRITE);
        $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);

        $currentOrganization = $this->organizationAuthorization->requireOwner($owner);
        if ($currentOrganization->getId() !== $organizationId
            || $organization->getOwnerAccount()->getId() !== $ownerId
            || $this->accounts->findMemberOfOrganizationById($organization, $accountId) === null
        ) {
            throw new AccessDeniedException();
        }

        $this->assertFreshStepUp($owner, $session);
    }

    private static function isEmailUniqueConstraintViolation(UniqueConstraintViolationException $exception): bool
    {
        return str_contains($exception->getMessage(), 'uniq_local_accounts_email')
            || str_contains($exception->getMessage(), 'local_accounts.email');
    }

    private static function normalizeEmail(string $email): string
    {
        $email = strtolower(trim($email));
        if (strlen($email) > 254 || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw new \InvalidArgumentException('A valid email address of at most 254 characters is required.');
        }

        return $email;
    }

    private function requireFreshOwner(LocalAccount $owner, SessionInterface $session): Organization
    {
        $organization = $this->organizationAuthorization->requireOwner($owner);
        $this->assertFreshStepUp($owner, $session);

        return $organization;
    }

    private function assertFreshStepUp(LocalAccount $owner, SessionInterface $session): void
    {
        if (!$this->reauthentication->hasFreshSensitiveStepUp($owner, $session)) {
            throw new AccessDeniedException();
        }
    }
}
