<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\IdentityAuditEvent;
use App\Entity\LocalAccount;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

final readonly class IdentityAuditLogger
{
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
        'account.authentication_rate_limited',
        'account.social_signup_duplicate',
        'account.social_signup_rejected',
        'account.social_login_failed',
        'account.social_link_rejected',
        'account.mfa_enrollment_failed',
        'account.mfa_challenge_failed',
        'account.mfa_rate_limited',
    ];

    public function __construct(
        private EntityManagerInterface $entityManager,
        private ClockInterface $clock,
        #[Autowire(service: 'limiter.identity_audit_failures')]
        private RateLimiterFactoryInterface $failureLimiter,
        #[Autowire(service: 'limiter.identity_audit_suppression_notice')]
        private RateLimiterFactoryInterface $suppressionNoticeLimiter,
    ) {
    }

    public function record(string $eventType, ?LocalAccount $account = null): void
    {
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

        $this->entityManager->persist(new IdentityAuditEvent($account, $eventType, $this->clock->now()));
        $this->entityManager->flush();
    }
}