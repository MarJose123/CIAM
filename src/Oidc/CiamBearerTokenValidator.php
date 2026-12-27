<?php

declare(strict_types=1);

namespace App\Oidc;

use League\OAuth2\Server\AuthorizationValidators\AuthorizationValidatorInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use Psr\Http\Message\ServerRequestInterface;

final readonly class CiamBearerTokenValidator implements AuthorizationValidatorInterface
{
    public function __construct(
        private OidcAccessTokenVerifier $verifier,
        private OidcAccessTokenStateValidator $stateValidator,
        private CiamScopeRegistry $scopeRegistry,
    ) {
    }

    public function validateAuthorization(ServerRequestInterface $request): ServerRequestInterface
    {
        if (preg_match('/\ABearer\s+([^\s]+)\z/i', $request->getHeaderLine('Authorization'), $matches) !== 1) {
            throw OAuthServerException::accessDenied('Missing or invalid bearer token.');
        }

        $jwt = $this->verifier->verify($matches[1]);
        $accessToken = $jwt === null ? null : $this->stateValidator->validate($jwt);
        if ($accessToken === null) {
            throw OAuthServerException::accessDenied('The access token is inactive or invalid.');
        }

        if ($request->getUri()->getPath() === '/userinfo') {
            $userInfoAudience = $this->scopeRegistry->userInfoAudience();
            $audiences = is_array($accessToken->audience) ? $accessToken->audience : [$accessToken->audience];
            if (
                !in_array('openid', $accessToken->scopes, true)
                || $userInfoAudience === null
                || !in_array($userInfoAudience, $audiences, true)
            ) {
                throw OAuthServerException::accessDenied('The access token is not valid for UserInfo.');
            }
        }

        return $request
            ->withAttribute('oauth_access_token_id', $accessToken->identifier)
            ->withAttribute('oauth_client_id', $accessToken->clientId)
            ->withAttribute('oauth_user_id', $accessToken->subject ?? $accessToken->clientId)
            ->withAttribute('oauth_scopes', $accessToken->scopes);
    }
}
