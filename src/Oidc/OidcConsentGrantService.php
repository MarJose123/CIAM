<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Entity\LocalAccount;
use App\Entity\OidcConsentGrant;
use App\Entity\RegisteredOidcClient;
use App\Identity\AccountReauthenticationService;
use App\Identity\IdentityAuditLogger;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\OidcProviderTokenRepository;
use App\Repository\RegisteredOidcClientRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

final readonly class OidcConsentGrantService
{
    public function __construct(
        private OidcConsentGrantRepository $grants,
        private RegisteredOidcClientRepository $clients,
        private OidcProviderTokenRepository $providerTokens,
        private EntityManagerInterface $entityManager,
        private IdentityAuditLogger $audit,
        private AccountReauthenticationService $reauthentication,
        private ClockInterface $clock,
    ) {
    }

    /** @param list<string> $scopes */
    public function hasGrantedScopes(LocalAccount $account, RegisteredOidcClient $client, array $scopes): bool
    {
        $grant = $this->grants->findForAccountAndClient($account, $client);
        if ($grant === null) {
            return false;
        }

        foreach ($scopes as $scope) {
            if (!in_array($scope, $grant->getScopes(), true)) {
                return false;
            }
        }

        return true;
    }

    /** @param list<string> $scopes */
    public function grantScopes(LocalAccount $account, string $clientId, array $scopes): bool
    {
        $client = $this->clients->findByClientId($clientId);
        if ($client === null) {
            return false;
        }

        return $this->entityManager->wrapInTransaction(function () use ($account, $client, $scopes): bool {
            $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);

            $grant = $this->grants->findForAccountAndClient($account, $client);
            if ($grant === null) {
                $this->entityManager->persist(new OidcConsentGrant($account, $client, $scopes));
            } else {
                $grant->mergeScopes($scopes);
            }
            $this->audit->record('account.oidc_consent_granted', $account);

            return true;
        });
    }

    /** @return list<array{grant: OidcConsentGrant, active_access_tokens: int, active_refresh_tokens: int, residual_seconds: int}> */
    public function applicationsForAccount(LocalAccount $account): array
    {
        $applications = [];
        foreach ($this->grants->findForAccount($account) as $grant) {
            $observed = $this->providerTokens->observeGrant($account, $grant->getClient(), $this->clock->now());
            $applications[] = ['grant' => $grant] + $observed;
        }

        return $applications;
    }

    public function revokeForAccount(LocalAccount $account, string $clientId, SessionInterface $session): ?int
    {
        $client = $this->clients->findByClientId($clientId);
        if (
            $client === null
            || $account->getId() === null
            || !$this->reauthentication->hasFreshSensitiveStepUp($account, $session)
        ) {
            return null;
        }

        return $this->entityManager->wrapInTransaction(function () use ($account, $client): ?int {
            $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);
            $grant = $this->grants->findForAccountAndClient($account, $client);
            if ($grant === null) {
                return null;
            }

            $this->entityManager->lock($grant, LockMode::PESSIMISTIC_WRITE);
            $residualSeconds = $this->providerTokens->revokeGrant($account, $client, $this->clock->now());
            $this->entityManager->remove($grant);
            $this->audit->record('account.oidc_consent_revoked', $account);

            return $residualSeconds;
        });
    }
}
