<?php

declare(strict_types=1);

namespace App\Oidc;

use Ajgarlag\Bundle\OpenIDConnectProviderBundle\Controller\JwksController;
use League\Bundle\OAuth2ServerBundle\Event\AccessTokenExtraClaimsResolveEvent;
use League\Bundle\OAuth2ServerBundle\OAuth2Events;
use League\Bundle\OAuth2ServerBundle\Repository\AccessTokenRepository;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use LogicException;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RequestStack;
use UnexpectedValueException;

final class IssuerAwareAccessTokenRepository implements AccessTokenRepositoryInterface
{
    /** @var non-empty-string|null */
    private ?string $currentKeyId = null;
    /** @var non-empty-string */
    private readonly string $apiAudience;

    public function __construct(
        private readonly AccessTokenRepository $repository,
        private readonly EventDispatcherInterface $events,
        private readonly RequestStack $requests,
        private readonly JwksController $jwks,
        string $apiAudience,
    ) {
        if ($apiAudience === '') {
            throw new LogicException('The API audience must be configured.');
        }

        $this->apiAudience = $apiAudience;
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
        $request = $this->requests->getCurrentRequest();
        if ($request === null) {
            throw new LogicException('An access token can only be issued during an HTTP request.');
        }
        $issuer = $request->getSchemeAndHttpHost();
        if ($issuer === '') {
            throw new LogicException('The issuer must be configured.');
        }

        $accessToken = new IssuerAwareAccessTokenEntity(
            $issuer,
            $this->keyId(),
            $this->apiAudience,
            $event->getExtraClaims(),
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
        if ($this->currentKeyId !== null) {
            return $this->currentKeyId;
        }

        $response = $this->jwks->__invoke();
        if (!is_string($content = $response->getContent())) {
            throw new UnexpectedValueException('The active signing key is not available in the JWKS provider.');
        }
        $keySet = json_decode($content, true, flags: JSON_THROW_ON_ERROR);
        $keys = is_array($keySet) ? ($keySet['keys'] ?? null) : null;
        $firstKey = is_array($keys) ? ($keys[0] ?? null) : null;
        $keyId = is_array($firstKey) ? ($firstKey['kid'] ?? null) : null;
        if (!is_string($keyId) || $keyId === '') {
            throw new UnexpectedValueException('The active signing key has no key identifier.');
        }

        return $this->currentKeyId = $keyId;
    }
}