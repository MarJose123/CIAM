<?php

declare(strict_types=1);

namespace App\Oidc;

use Ajgarlag\Bundle\OpenIDConnectProviderBundle\OpenIDConnect\SessionSidTrait;
use DateInterval;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\RequestTypes\AuthorizationRequestInterface;
use League\OAuth2\Server\ResponseTypes\RedirectResponse;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\UriFactoryInterface;
use Symfony\Component\HttpFoundation\RequestStack;

final class OfflineAwareAuthCodeGrant extends AuthCodeGrant
{
    use SessionSidTrait;

    public function __construct(
        AuthCodeRepositoryInterface $authCodeRepository,
        RefreshTokenRepositoryInterface $refreshTokenRepository,
        DateInterval $authCodeTTL,
        private readonly RequestStack $requestStack,
        private readonly ResponseFactoryInterface $responseFactory,
        private readonly UriFactoryInterface $uriFactory,
    ) {
        parent::__construct($authCodeRepository, $refreshTokenRepository, $authCodeTTL);
    }

    public function completeAuthorizationRequest(AuthorizationRequestInterface $authorizationRequest): ResponseTypeInterface
    {
        $response = parent::completeAuthorizationRequest($authorizationRequest);
        if (!$response instanceof RedirectResponse) {
            return $response;
        }

        $request = $this->requestStack->getCurrentRequest();
        if ($request === null || (!$request->query->has('nonce') && !$request->hasSession())) {
            return $response;
        }

        $psr7Response = $response->generateHttpResponse($this->responseFactory->createResponse());
        $psr7Uri = $this->uriFactory->createUri($psr7Response->getHeaderLine('Location'));
        $queryParams = [];
        parse_str($psr7Uri->getQuery(), $queryParams);

        if (!isset($queryParams['code']) || !is_string($queryParams['code'])) {
            return $response;
        }

        $payload = json_decode($this->decrypt($queryParams['code']), true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($payload)) {
            return $response;
        }

        if ($request->query->has('nonce')) {
            $payload['nonce'] = $request->query->getString('nonce');
        }
        if ($request->hasSession()) {
            $payload['sid'] = $this->getOrGenerateSid($request->getSession());
        }

        $jsonPayload = json_encode($payload, JSON_THROW_ON_ERROR);
        $queryParams['code'] = $this->encrypt($jsonPayload);
        $response->setRedirectUri($psr7Uri->withQuery(http_build_query($queryParams))->__toString());

        return $response;
    }

    protected function issueRefreshToken(AccessTokenEntityInterface $accessToken): ?RefreshTokenEntityInterface
    {
        foreach ($accessToken->getScopes() as $scope) {
            if ($scope->getIdentifier() === 'offline_access') {
                return parent::issueRefreshToken($accessToken);
            }
        }

        return null;
    }
}