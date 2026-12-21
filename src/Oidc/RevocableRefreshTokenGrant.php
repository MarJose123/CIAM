<?php

declare(strict_types=1);

namespace App\Oidc;

use JsonException;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use InvalidArgumentException;

final class RevocableRefreshTokenGrant extends RefreshTokenGrant
{
    /**
     * @return array{client_id: non-empty-string, refresh_token_id: non-empty-string, access_token_id: non-empty-string}|null
     */
    public function revocationIdentifiers(string $refreshToken): ?array
    {
        try {
            $payload = json_decode($this->decrypt($refreshToken), true, flags: JSON_THROW_ON_ERROR);
        } catch (InvalidArgumentException|JsonException) {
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