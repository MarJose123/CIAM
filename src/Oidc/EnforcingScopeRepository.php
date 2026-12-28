<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Repository\LocalAccountRepository;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\RegisteredOidcClientRepository;
use App\Repository\ResourceApplicationRepository;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\ClientInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;

final readonly class EnforcingScopeRepository implements ScopeRepositoryInterface
{
    public function __construct(
        private ScopeRepositoryInterface $inner,
        private ClientManagerInterface $clients,
        private LocalAccountRepository $accounts,
        private OidcConsentGrantRepository $grants,
        private RegisteredOidcClientRepository $registeredClients,
        private ResourceApplicationRepository $resourceApplications,
        private EntityManagerInterface $entityManager,
        private CiamScopeRegistry $scopeRegistry,
    ) {
    }

    public function getScopeEntityByIdentifier(string $identifier): ?ScopeEntityInterface
    {
        if (!$this->scopeRegistry->isEnabled($identifier)) {
            return null;
        }

        return $this->inner->getScopeEntityByIdentifier($identifier);
    }

    /**
     * @param list<ScopeEntityInterface> $scopes
     *
     * @return list<ScopeEntityInterface>
     */
    public function finalizeScopes(
        array $scopes,
        string $grantType,
        ClientEntityInterface $clientEntity,
        ?string $userIdentifier = null,
        ?string $authCodeId = null,
    ): array {
        $client = $this->clients->find($clientEntity->getIdentifier());
        if (!$client instanceof ClientInterface || !$client->isActive()) {
            throw OAuthServerException::unauthorizedClient();
        }

        $registeredClient = $this->registeredClients->findByClientId($clientEntity->getIdentifier());
        if ($registeredClient === null) {
            throw OAuthServerException::unauthorizedClient();
        }

        if (in_array($grantType, ['authorization_code', 'refresh_token'], true)) {
            $this->entityManager->refresh($registeredClient, LockMode::PESSIMISTIC_WRITE);
            if (!$registeredClient->isActive()) {
                throw OAuthServerException::unauthorizedClient();
            }

            $registeredGrants = array_map(strval(...), $registeredClient->getGrants());
            if (!in_array($grantType, $registeredGrants, true)) {
                throw OAuthServerException::unauthorizedClient();
            }

            $account = $userIdentifier === null ? null : $this->accounts->findBySubjectId($userIdentifier);
            if ($account !== null) {
                $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);
            }

            $grant = $account === null || !$account->isActive()
                ? null
                : $this->grants->findForAccountAndClient($account, $registeredClient);
            if ($account === null || !$account->isActive() || $grant === null) {
                throw OAuthServerException::invalidGrant('The current account consent is no longer active.');
            }

            $this->entityManager->refresh($grant, LockMode::PESSIMISTIC_WRITE);
            $clientScopes = array_map(strval(...), $registeredClient->getScopes());
            foreach ($scopes as $scope) {
                if (
                    !in_array($scope->getIdentifier(), $grant->getScopes(), true)
                    || !in_array($scope->getIdentifier(), $clientScopes, true)
                ) {
                    throw OAuthServerException::invalidScope($scope->getIdentifier());
                }
            }

            if ($grantType === 'authorization_code') {
                $authCodeIsActive = $authCodeId !== null && $this->entityManager->getConnection()->fetchOne(
                    'SELECT identifier FROM oauth2_authorization_code WHERE identifier = :identifier AND client = :client AND user_identifier = :user_identifier AND revoked = FALSE FOR UPDATE',
                    [
                        'identifier' => $authCodeId,
                        'client' => $registeredClient->getClientId(),
                        'user_identifier' => $account->getSubjectId(),
                    ],
                ) !== false;
                if (!$authCodeIsActive) {
                    throw OAuthServerException::invalidGrant('The authorization code is no longer active.');
                }
            }
        } else {
            $clientScopes = array_map(strval(...), $client->getScopes());
        }

        foreach ($scopes as $scope) {
            $identifier = $scope->getIdentifier();
            $resourceKey = $this->scopeRegistry->resourceKeyForScope($identifier);
            if (
                !$this->scopeRegistry->allowsGrant($identifier, $grantType)
                || !in_array($identifier, $clientScopes, true)
            ) {
                throw OAuthServerException::invalidScope($identifier);
            }

            if ($resourceKey !== null) {
                $resourceApplication = $this->resourceApplications->find($resourceKey);
                if ($resourceApplication === null) {
                    throw OAuthServerException::invalidScope($identifier);
                }

                $this->entityManager->refresh($resourceApplication);
                if (
                    !$resourceApplication->isEnabled()
                    || $resourceApplication->getCatalogVersion() !== $this->scopeRegistry->version()
                ) {
                    throw OAuthServerException::invalidScope($identifier);
                }
            }
        }

        $finalizedScopes = array_values($this->inner->finalizeScopes(
            $scopes,
            $grantType,
            $clientEntity,
            $userIdentifier,
            $authCodeId,
        ));
        $requestedIdentifiers = array_map(static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(), $scopes);
        $finalizedIdentifiers = array_map(static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(), $finalizedScopes);
        if ($requestedIdentifiers !== $finalizedIdentifiers) {
            $scope = $requestedIdentifiers[0] ?? $finalizedIdentifiers[0] ?? 'openid';
            throw OAuthServerException::invalidScope($scope);
        }

        return $finalizedScopes;
    }
}
