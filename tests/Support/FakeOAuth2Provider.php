<?php

declare(strict_types=1);

namespace App\Tests\Support;

use League\OAuth2\Client\Provider\AbstractProvider;
use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use League\OAuth2\Client\Provider\ResourceOwnerInterface;
use League\OAuth2\Client\Token\AccessToken;
use League\OAuth2\Client\Token\AccessTokenInterface;
use Psr\Http\Message\ResponseInterface;

final class FakeOAuth2Provider extends AbstractProvider
{
    public function __construct(
        private readonly ResourceOwnerInterface $owner,
        string $redirectUri,
        private readonly ?string $failureMessage = null,
    ) {
        parent::__construct([
            'clientId' => 'social-test-client',
            'clientSecret' => 'social-test-client-secret',
            'redirectUri' => $redirectUri,
        ]);
    }

    public function getBaseAuthorizationUrl(): string
    {
        return 'https://provider.test/oauth/authorize';
    }

    /** @param array<string, mixed> $params */
    public function getBaseAccessTokenUrl(array $params): string
    {
        return 'https://provider.test/oauth/token';
    }

    public function getResourceOwnerDetailsUrl(AccessToken $token): string
    {
        return 'https://provider.test/oauth/userinfo';
    }

    /** @return list<string> */
    protected function getDefaultScopes(): array
    {
        return [];
    }

    /** @param array<string, mixed> $data */
    protected function checkResponse(ResponseInterface $response, $data): void
    {
    }

    /** @param array<string, mixed> $response */
    protected function createResourceOwner(array $response, AccessToken $token): ResourceOwnerInterface
    {
        return $this->owner;
    }

    public function getAccessToken($grant, array $options = []): AccessTokenInterface
    {
        if ($this->failureMessage !== null) {
            throw new IdentityProviderException($this->failureMessage, 400, 'provider-response-secret');
        }

        return new AccessToken(['access_token' => 'fake-upstream-token-secret']);
    }

    public function getResourceOwner(AccessToken $token): ResourceOwnerInterface
    {
        return $this->owner;
    }
}
