<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use App\Entity\Organization;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final readonly class IdentityAuditLogger
{
    private const ALLOWED_EVENT_TYPES = [
        'identity.email_delivery_failed',
        'account.signup_duplicate',
        'account.self_signup',
        'account.social_signup',
        'account.social_signup_duplicate',
        'account.social_signup_rejected',
        'account.invitation_duplicate',
        'account.invited',
        'account.provisioned',
        'account.email_verification_failed',
        'account.email_verification_expired',
        'account.email_verified',
        'account.invitation_acceptance_failed',
        'account.invitation_expired',
        'account.invitation_accepted',
        'account.activated',
        'account.disabled',
        'account.email_updated',
        'account.recovery_request_rejected',
        'account.recovery_requested',
        'account.recovery_failed',
        'account.recovery_expired',
        'account.recovery_completed',
        'account.authentication_failed',
        'account.authentication_policy_failed',
        'account.authentication_rate_limited',
        'account.authentication_succeeded',
        'account.social_authentication_succeeded',
        'account.app_password_authentication_failed',
        'account.app_password_authenticated',
        'account.app_password_created',
        'account.app_password_revoked',
        'account.webauthn_authentication_failed',
        'account.webauthn_credential_added',
        'account.webauthn_credential_removed',
        'account.social_login_failed',
        'account.social_link_rejected',
        'account.social_identity_linked',
        'account.mfa_enrollment_started',
        'account.mfa_enrollment_failed',
        'account.mfa_enabled',
        'account.mfa_disabled',
        'account.mfa_challenge_failed',
        'account.mfa_challenge_succeeded',
        'account.mfa_recovery_code_used',
        'account.mfa_rate_limited',
        'account.email_change_request_rejected',
        'account.email_change_requested',
        'account.email_change_verification_failed',
        'account.email_change_verification_expired',
        'account.email_change_conflict',
        'account.email_change_verified',
        'account.password_changed',
        'account.security_rule_added',
        'account.security_rule_removed',
        'account.country_allowlist_updated',
        'account.session_revoked',
        'account.sessions_revoked',
        'account.preferences_updated',
        'account.profile_photo_updated',
        'account.profile_photo_removed',
        'account.oidc_consent_granted',
        'account.oidc_consent_revoked',
        'account.oidc_token_revoked',
        'account.super_admin_bootstrapped',
        'account.admin_granted',
        'resource_application.activated',
        'organization.invitation_duplicate',
        'organization.member_invited',
        'organization.member_provisioned',
        'organization.member_activated',
        'organization.member_disabled',
        'organization.member_email_change_requested',
        'organization.member_deleted',
        'organization.ownership_transfer_requested',
        'organization.ownership_transfer_confirmed',
        'organization.ownership_transfer_cancelled',
        'organization.ownership_transferred',
        'organization.ownership_recovered',
        'organization.audit_retention_updated',
        'organization.oidc_client_created',
        'organization.oidc_client_updated',
        'organization.oidc_client_deactivated',
        'organization.oidc_client_secret_rotated',
        'organization.oidc_client_scope_granted',
        'organization.oidc_client_scope_revoked',
        'organization.oidc_client_consent_revoked',
        'organization.oidc_client_tokens_revoked',
    ];
    private const RATE_LIMITED_FAILURE_EVENTS = [
        'account.signup_duplicate',
        'account.email_verification_failed',
        'account.email_verification_expired',
        'account.invitation_acceptance_failed',
        'account.invitation_expired',
        'account.recovery_request_rejected',
        'account.recovery_failed',
        'account.recovery_expired',
        'account.authentication_failed',
        'account.authentication_policy_failed',
        'account.authentication_rate_limited',
        'account.app_password_authentication_failed',
        'account.webauthn_authentication_failed',
        'account.social_signup_duplicate',
        'account.social_signup_rejected',
        'account.social_login_failed',
        'account.social_link_rejected',
        'account.mfa_enrollment_failed',
        'account.mfa_challenge_failed',
        'account.mfa_rate_limited',
        'account.email_change_request_rejected',
        'account.email_change_verification_failed',
        'account.email_change_verification_expired',
    ];

    public function __construct(
        private EntityManagerInterface $entityManager,
        private ClockInterface $clock,
        #[Autowire(service: 'limiter.identity_audit_failures')]
        private RateLimiterFactoryInterface $failureLimiter,
        #[Autowire(service: 'limiter.identity_audit_suppression_notice')]
        private RateLimiterFactoryInterface $suppressionNoticeLimiter,
        #[Autowire('%env(APP_SECRET)%')]
        private string $referenceKey,
    ) {
    }

    public function record(string $eventType, ?LocalAccount $account = null): void
    {
        $this->assertAllowedEventType($eventType);
        if (
            in_array($eventType, self::RATE_LIMITED_FAILURE_EVENTS, true)
            && !$this->failureLimiter->create($eventType)->consume()->isAccepted()
        ) {
            if ($this->suppressionNoticeLimiter->create($eventType)->consume()->isAccepted()) {
                error_log(json_encode([
                    'event' => 'identity.audit.persistence_suppressed',
                    'failure_event' => $eventType,
                ], JSON_THROW_ON_ERROR));
            }

            return;
        }

        $organization = $account?->getOrganizationOrNull();
        $this->entityManager->persist(new IdentityAuditEvent(
            $account,
            $eventType,
            $this->clock->now(),
            $organization,
            null,
            $account === null ? null : $this->accountReference($account),
        ));
        $this->entityManager->flush();
    }

    public function recordResourceApplicationActivation(string $appKey): void
    {
        $eventType = 'resource_application.activated';
        $this->assertAllowedEventType($eventType);
        if (preg_match('/\A[a-z][a-z0-9_]{0,63}\z/', $appKey) !== 1) {
            throw new \InvalidArgumentException('Resource application audit attribution is invalid.');
        }

        $this->entityManager->persist(new IdentityAuditEvent(
            null,
            $eventType,
            $this->clock->now(),
            null,
            $this->keyedReference('operator:resource-application-activation'),
            $this->keyedReference('resource-application:'.$appKey),
        ));
        $this->entityManager->flush();
    }

    public function recordOrganizationEvent(
        string $eventType,
        Organization $organization,
        ?LocalAccount $actor,
        ?LocalAccount $target,
        ?string $operatorReference = null,
    ): void {
        $this->assertAllowedEventType($eventType);
        $organizationId = $organization->getId();

        if ($organizationId === null
            || ($actor !== null && $actor->getOrganization()->getId() !== $organizationId)
            || ($target !== null && $target->getOrganization()->getId() !== $organizationId)
            || ($actor === null && ($operatorReference === null || trim($operatorReference) === ''))
        ) {
            throw new \InvalidArgumentException('Organization audit attribution is invalid.');
        }

        $actorReference = $actor === null
            ? $this->keyedReference('operator:'.trim((string) $operatorReference))
            : $this->accountReference($actor);

        $this->entityManager->persist(new IdentityAuditEvent(
            $target,
            $eventType,
            $this->clock->now(),
            $organization,
            $actorReference,
            $target === null ? null : $this->accountReference($target),
        ));
        $this->entityManager->flush();
    }

    public function recordOrganizationClientEvent(
        string $eventType,
        Organization $organization,
        LocalAccount $actor,
        string $clientId,
    ): void {
        $this->assertAllowedEventType($eventType);
        $organizationId = $organization->getId();
        if ($organizationId === null
            || $actor->getId() === null
            || $actor->getOrganization()->getId() !== $organizationId
            || $organization->getOwnerAccount()->getId() !== $actor->getId()
            || preg_match('/\A[A-Za-z0-9._-]{1,255}\z/', $clientId) !== 1
        ) {
            throw new \InvalidArgumentException('Organization client audit attribution is invalid.');
        }

        $this->entityManager->persist(new IdentityAuditEvent(
            $actor,
            $eventType,
            $this->clock->now(),
            $organization,
            $this->accountReference($actor),
            $this->keyedReference('registered-oidc-client:'.$clientId),
        ));
        $this->entityManager->flush();
    }

    private function assertAllowedEventType(string $eventType): void
    {
        if (!in_array($eventType, self::ALLOWED_EVENT_TYPES, true)) {
            throw new \InvalidArgumentException('Identity audit event type is not allow-listed.');
        }
    }

    private function accountReference(LocalAccount $account): string
    {
        $id = $account->getId();
        if ($id === null) {
            throw new \InvalidArgumentException('Audit account references require a persisted account.');
        }

        return $this->keyedReference('account:'.$id);
    }

    private function keyedReference(string $value): string
    {
        return hash_hmac('sha256', $value, $this->referenceKey);
    }
}
