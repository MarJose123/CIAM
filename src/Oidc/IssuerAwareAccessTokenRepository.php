<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Controller\OidcJwksController;
use League\Bundle\OAuth2ServerBundle\Event\AccessTokenExtraClaimsResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use League\Bundle\OAuth2ServerBundle\Repository\AccessTokenRepository;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

final class IssuerAwareAccessTokenRepository implements AccessTokenRepositoryInterface
{
    /** @var non-empty-string */
    private readonly string $issuer;

    /** @var non-empty-string */
    private readonly string $publicKeyContents;

    public function __construct(
        private readonly AccessTokenRepository $repository,
        private readonly EventDispatcherInterface $events,
        private readonly OidcJwksController $jwks,
        private readonly CiamScopeRegistry $scopeRegistry,
        private readonly ClockInterface $clock,
        string $identityPublicBaseUrl,
        string $publicKey,
    ) {
        $issuer = rtrim($identityPublicBaseUrl, '/');
        if ($issuer === '') {
            throw new \LogicException('The canonical identity issuer must be configured.');
        }

        $this->issuer = $issuer;

        $publicKeyContents = (new CryptKey($publicKey, null, false))->getKeyContents();
        if ($publicKeyContents === '') {
            throw new \LogicException('The configured active public key is empty.');
        }

        $this->publicKeyContents = $publicKeyContents;
    }

    /**
     * @param ScopeEntityInterface[] $scopes
     */
    public function getNewToken(
        ClientEntityInterface $clientEntity,
        array $scopes,
        ?string $userIdentifier = null,
    ): AccessTokenEntityInterface {
        $event = $this->events->dispatch(
            new AccessTokenExtraClaimsResolveEvent($clientEntity, $scopes, $userIdentifier),
            OAuth2Events::ACCESS_TOKEN_EXTRA_CLAIMS_RESOLVE,
        );
        $scopeIdentifiers = array_values(array_map(
            static fn (ScopeEntityInterface $scope): string => $scope->getIdentifier(),
            $scopes,
        ));
        $audiences = $this->scopeRegistry->audiencesForScopes($scopeIdentifiers);
        if ($audiences === null || $audiences === []) {
            throw OAuthServerException::invalidScope($scopeIdentifiers[0] ?? 'openid');
        }

        $accessToken = new IssuerAwareAccessTokenEntity(
            $this->issuer,
            $this->keyId(),
            $audiences,
            $event->getExtraClaims(),
            $this->publicKeyContents,
            $this->clock,
        );
        $accessToken->setClient($clientEntity);
        if ($userIdentifier !== null && $userIdentifier !== '') {
            $accessToken->setUserIdentifier($userIdentifier);
        }
        foreach ($scopes as $scope) {
            $accessToken->addScope($scope);
        }

        return $accessToken;
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        if ($accessTokenEntity instanceof IssuerAwareAccessTokenEntity) {
            $accessTokenEntity->capExpiryAtFiveMinutes();
        }

        $this->repository->persistNewAccessToken($accessTokenEntity);
    }

    public function revokeAccessToken(string $tokenId): void
    {
        $this->repository->revokeAccessToken($tokenId);
    }

    public function isAccessTokenRevoked(string $tokenId): bool
    {
        return $this->repository->isAccessTokenRevoked($tokenId);
    }

    /** @return non-empty-string */
    private function keyId(): string
    {
        $keyId = $this->jwks->activeKeyId();
        if ($keyId === '') {
            throw new \LogicException('The active signing key identifier must not be empty.');
        }

        return $keyId;
    }
}
