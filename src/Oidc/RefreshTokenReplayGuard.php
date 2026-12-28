<?php

declare(strict_types=1);

namespace App\Oidc;

use Doctrine\DBAL\Connection;
use League\OAuth2\Server\Exception\OAuthServerException;

final readonly class RefreshTokenReplayGuard
{
    public function __construct(private Connection $connection)
    {
    }

    public function claimActiveToken(string $refreshTokenId): void
    {
        $activeToken = $this->connection->fetchOne(
            'SELECT identifier FROM oauth2_refresh_token WHERE identifier = :identifier AND revoked = FALSE FOR UPDATE',
            ['identifier' => $refreshTokenId],
        );
        if ($activeToken === false) {
            throw OAuthServerException::invalidRefreshToken('Token has been revoked.');
        }
    }
}
