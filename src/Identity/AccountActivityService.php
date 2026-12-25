<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\LocalAccount;
use App\Repository\IdentityAuditEventRepository;

final readonly class AccountActivityService
{
    private const EVENT_LABELS = [
        'account.authentication_succeeded' => 'Password sign-in',
        'account.social_authentication_succeeded' => 'Social sign-in',
        'account.password_changed' => 'Password changed',
        'account.email_change_verified' => 'Email address verified',
        'account.app_password_created' => 'App password created',
        'account.app_password_revoked' => 'App password revoked',
        'account.webauthn_credential_added' => 'Passkey added',
        'account.webauthn_credential_removed' => 'Passkey removed',
        'account.oidc_consent_granted' => 'Application access approved',
        'account.oidc_consent_revoked' => 'Application access revoked',
        'account.session_revoked' => 'Session signed out remotely',
        'account.sessions_revoked' => 'Other sessions signed out',
    ];

    public function __construct(private IdentityAuditEventRepository $events)
    {
    }

    /** @return list<array{label: string, occurred_at: \DateTimeImmutable}> */
    public function historyForAccount(LocalAccount $account): array
    {
        $history = [];
        foreach ($this->events->findSafeActivityForAccount($account) as $event) {
            $label = self::EVENT_LABELS[$event->getEventType()] ?? null;
            if ($label !== null) {
                $history[] = ['label' => $label, 'occurred_at' => $event->getOccurredAt()];
            }
        }

        return $history;
    }
}
