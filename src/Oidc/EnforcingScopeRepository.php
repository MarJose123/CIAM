<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Repository\LocalAccountRepository;
use App\Repository\OidcConsentGrantRepository;
use App\Repository\RegisteredOidcClientRepository;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\ClientInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;

final readonly class EnforcingScopeRepository implements ScopeRepositoryInterface
{
    /**
     * @param list<string> $availableScopes
     */
    public function __construct(
        private ScopeRepositoryInterface $inner,
        private ClientManagerInterface $clients,
        private LocalAccountRepository $accounts,
        private OidcConsentGrantRepository $grants,
        private RegisteredOidcClientRepository $registeredClients,
        private array $availableScopes,
    ) {
    }

    public function getScopeEntityByIdentifier(string $identifier): ?ScopeEntityInterface
    {
        if (!in_array($identifier, $this->availableScopes, true)) {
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

        if ($grantType === 'refresh_token') {
            $account = $userIdentifier === null ? null : $this->accounts->findBySubjectId($userIdentifier);
            $registeredClient = $this->registeredClients->findByClientId($clientEntity->getIdentifier());
            $grant = $account === null || $registeredClient === null
                ? null
                : $this->grants->findForAccountAndClient($account, $registeredClient);
            if ($account === null || !$account->isActive() || $grant === null) {
                $firstScope = $scopes[0] ?? null;
                throw OAuthServerException::invalidScope($firstScope?->getIdentifier() ?? 'openid');
            }

            foreach ($scopes as $scope) {
                if (!in_array($scope->getIdentifier(), $grant->getScopes(), true)) {
                    throw OAuthServerException::invalidScope($scope->getIdentifier());
                }
            }
        }

        $clientScopes = array_map(strval(...), $client->getScopes());
        foreach ($scopes as $scope) {
            $identifier = $scope->getIdentifier();
            if (
                !in_array($identifier, $this->availableScopes, true)
                || !in_array($identifier, $clientScopes, true)
            ) {
                throw OAuthServerException::invalidScope($identifier);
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
