<?php

declare(strict_types=1);

namespace App\Oidc;

use League\OAuth2\Server\Grant\AbstractAuthorizeGrant;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use Psr\Http\Message\ServerRequestInterface;

final class DisabledIdTokenGrant extends AbstractAuthorizeGrant
{
    /** Required by the bundle compiler pass; the disabled grant does not consume either value. */
    // @phpstan-ignore constructor.unusedParameter (The null placeholder is required by the bundle compiler pass.)
    public function __construct(
        null $unused,
        \DateInterval $accessTokenTTL,
    ) {
        unset($accessTokenTTL);
    }

    public function getIdentifier(): string
    {
        return 'id_token';
    }

    public function canRespondToAuthorizationRequest(ServerRequestInterface $request): bool
    {
        return false;
    }

    public function canRespondToAccessTokenRequest(ServerRequestInterface $request): bool
    {
        return false;
    }

    public function respondToAccessTokenRequest(
        ServerRequestInterface $request,
        ResponseTypeInterface $responseType,
        \DateInterval $accessTokenTTL,
    ): ResponseTypeInterface {
        throw new \LogicException('The ID token grant is disabled.');
    }
}
