<?php

declare(strict_types=1);

namespace App\Oidc;

use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use Psr\Http\Message\ServerRequestInterface;

final class RevocableRefreshTokenGrant extends RefreshTokenGrant
{
    public function __construct(
        RefreshTokenRepositoryInterface $refreshTokenRepository,
        private readonly RefreshTokenReplayGuard $replayGuard,
    ) {
        parent::__construct($refreshTokenRepository);
    }

    /**
     * @return array<string, mixed>
     */
    protected function validateOldRefreshToken(ServerRequestInterface $request, string $clientId): array
    {
        $refreshToken = parent::validateOldRefreshToken($request, $clientId);
        $refreshTokenId = $refreshToken['refresh_token_id'] ?? null;
        if (!is_string($refreshTokenId) || $refreshTokenId === '') {
            throw OAuthServerException::invalidRefreshToken('Token has been revoked.');
        }

        $this->replayGuard->claimActiveToken($refreshTokenId);

        return $refreshToken;
    }

    /**
     * @return array{client_id: non-empty-string, refresh_token_id: non-empty-string, access_token_id: non-empty-string}|null
     */
    public function revocationIdentifiers(string $refreshToken): ?array
    {
        try {
            $payload = json_decode($this->decrypt($refreshToken), true, flags: JSON_THROW_ON_ERROR);
        } catch (\InvalidArgumentException|\JsonException) {
            return null;
        }

        if (!is_array($payload)) {
            return null;
        }

        $clientId = $payload['client_id'] ?? null;
        $refreshTokenId = $payload['refresh_token_id'] ?? null;
        $accessTokenId = $payload['access_token_id'] ?? null;
        if (
            !is_string($clientId) || $clientId === ''
            || !is_string($refreshTokenId) || $refreshTokenId === ''
            || !is_string($accessTokenId) || $accessTokenId === ''
        ) {
            return null;
        }

        return [
            'client_id' => $clientId,
            'refresh_token_id' => $refreshTokenId,
            'access_token_id' => $accessTokenId,
        ];
    }
}
