<?php

declare(strict_types=1);

namespace App\Oidc;

/*
 * Behavior adapted from ajgarlag/openid-connect-provider-bundle 0.3.1, licensed under MIT.
 * Copyright (c) Antonio J. García Lagar and contributors.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

use Ajgarlag\Bundle\OpenIDConnectProviderBundle\Event\IdTokenIssuedEvent;
use Ajgarlag\Bundle\OpenIDConnectProviderBundle\Model\IdToken;
use Ajgarlag\Bundle\OpenIDConnectProviderBundle\OAuth2\IdTokenGrant;
use Ajgarlag\Bundle\OpenIDConnectProviderBundle\OpenIDConnect\SessionSidTrait;
use Lcobucci\JWT\Builder;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use OpenIDConnectServer\ClaimExtractor;
use OpenIDConnectServer\IdTokenResponse as BaseIdTokenResponse;
use OpenIDConnectServer\Repositories\IdentityProviderInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

final class CanonicalIssuerIdTokenResponse extends BaseIdTokenResponse
{
    use SessionSidTrait;

    public function __construct(
        IdentityProviderInterface $identityProvider,
        ClaimExtractor $claimExtractor,
        private readonly EventDispatcherInterface $eventDispatcher,
        private readonly RequestStack $requestStack,
        private readonly string $identityPublicBaseUrl,
    ) {
        parent::__construct($identityProvider, $claimExtractor);
    }

    protected function getBuilder(AccessTokenEntityInterface $accessToken, UserEntityInterface $userEntity): Builder
    {
        $serverHttpHostSet = false;
        if (!isset($_SERVER['HTTP_HOST'])) {
            $_SERVER['HTTP_HOST'] = 'localhost';
            $serverHttpHostSet = true;
        }

        $builder = parent::getBuilder($accessToken, $userEntity);

        if ($serverHttpHostSet) {
            unset($_SERVER['HTTP_HOST']);
        }

        $builder = $builder->issuedBy(rtrim($this->identityPublicBaseUrl, '/'));
        if (null === $request = $this->requestStack->getCurrentRequest()) {
            return $builder;
        }

        if ('authorization_code' === $request->request->getString('grant_type') && $request->request->has('code')) {
            /** @var array<string, mixed> $payload */
            $payload = json_decode($this->decrypt($request->request->getString('code')), true, flags: JSON_THROW_ON_ERROR);
            if (is_string($payload['client_id'] ?? null)) {
                $builder = $builder->withClaim('azp', $payload['client_id']);
            }
            if (is_string($payload['nonce'] ?? null)) {
                $builder = $builder->withClaim('nonce', $payload['nonce']);
            }
            if (is_string($payload['sid'] ?? null)) {
                $builder = $builder->withClaim('sid', $payload['sid']);
            }
        } elseif (\in_array($request->query->getString('response_type'), IdTokenGrant::RESPONSE_TYPES, true)) {
            if ($request->query->has('client_id')) {
                $builder = $builder->withClaim('azp', $request->query->getString('client_id'));
            }
            if ($request->query->has('nonce')) {
                $builder = $builder->withClaim('nonce', $request->query->getString('nonce'));
            }
            if ($request->hasSession()) {
                $builder = $builder->withClaim('sid', $this->getOrGenerateSid($request->getSession()));
            }
        }

        return $builder;
    }

    /**
     * @return array{id_token?: non-empty-string}
     */
    protected function getExtraParams(AccessTokenEntityInterface $accessToken): array
    {
        if (null === $accessToken->getUserIdentifier()) {
            return [];
        }

        /** @var array{id_token?: non-empty-string} $extraParams */
        $extraParams = parent::getExtraParams($accessToken);

        if (isset($extraParams['id_token'])) {
            $idToken = IdToken::fromString($extraParams['id_token']);
            $this->eventDispatcher->dispatch(new IdTokenIssuedEvent($idToken));
        }

        return $extraParams;
    }

    public function buildIdToken(AccessTokenEntityInterface $accessToken): string
    {
        $extraParams = $this->getExtraParams($accessToken);
        if (!isset($extraParams['id_token'])) {
            throw new \LogicException();
        }

        return $extraParams['id_token'];
    }
}
