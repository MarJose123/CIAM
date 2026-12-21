<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Entity\LocalAccount;
use App\Entity\OidcConsentGrant;
use App\Entity\RegisteredOidcClient;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\RegisteredOidcClientRepository;
use DateTimeImmutable;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;

final readonly class OidcConsentGrantService
{
    public function __construct(
        private OidcConsentGrantRepository $grants,
        private RegisteredOidcClientRepository $clients,
        private EntityManagerInterface $entityManager,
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

            return true;
        });
    }
}