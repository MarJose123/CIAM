<?php

declare(strict_types=1);

namespace App\Repository;

use App\Entity\LocalAccount;
use App\Entity\RegisteredOidcClient;
use Doctrine\ORM\EntityManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\AccessToken as StoredAccessToken;
use League\Bundle\OAuth2ServerBundle\Model\AccessTokenInterface as StoredAccessTokenInterface;
use League\Bundle\OAuth2ServerBundle\Model\RefreshToken as StoredRefreshToken;
use League\Bundle\OAuth2ServerBundle\Model\RefreshTokenInterface as StoredRefreshTokenInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;

final readonly class OidcProviderTokenRepository
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private AccessTokenRepositoryInterface $accessTokenRepository,
        private RefreshTokenRepositoryInterface $refreshTokenRepository,
    ) {
    }

    /** @return array{active_access_tokens: int, active_refresh_tokens: int, residual_seconds: int} */
    public function observeGrant(
        LocalAccount $account,
        RegisteredOidcClient $client,
        \DateTimeImmutable $now,
    ): array {
        $activeAccessTokens = 0;
        $activeRefreshTokens = 0;
        $residualSeconds = 0;

        foreach ($this->accessTokensForGrant($account, $client) as $accessToken) {
            if (!$accessToken->isRevoked() && $accessToken->getExpiry() > $now) {
                ++$activeAccessTokens;
                $residualSeconds = max($residualSeconds, $accessToken->getExpiry()->getTimestamp() - $now->getTimestamp());
            }

            foreach ($this->refreshTokensForAccessToken($accessToken) as $refreshToken) {
                if (!$refreshToken->isRevoked() && $refreshToken->getExpiry() > $now) {
                    ++$activeRefreshTokens;
                }
            }
        }

        return [
            'active_access_tokens' => $activeAccessTokens,
            'active_refresh_tokens' => $activeRefreshTokens,
            'residual_seconds' => $residualSeconds,
        ];
    }

    public function revokeGrant(LocalAccount $account, RegisteredOidcClient $client, \DateTimeImmutable $now): int
    {
        $residualSeconds = 0;
        foreach ($this->accessTokensForGrant($account, $client) as $accessToken) {
            if (!$accessToken->isRevoked() && $accessToken->getExpiry() > $now) {
                $residualSeconds = max($residualSeconds, $accessToken->getExpiry()->getTimestamp() - $now->getTimestamp());
            }

            foreach ($this->refreshTokensForAccessToken($accessToken) as $refreshToken) {
                if (!$refreshToken->isRevoked()) {
                    $this->refreshTokenRepository->revokeRefreshToken($refreshToken->getIdentifier());
                }
            }

            if (!$accessToken->isRevoked()) {
                $this->accessTokenRepository->revokeAccessToken($accessToken->getIdentifier());
            }
        }

        $this->entityManager->getConnection()->executeStatement(
            'UPDATE oauth2_authorization_code SET revoked = TRUE WHERE client = :client AND user_identifier = :user_identifier AND revoked = FALSE',
            ['client' => $client->getClientId(), 'user_identifier' => $account->getSubjectId()],
        );

        return $residualSeconds;
    }

    /** @return list<StoredAccessTokenInterface> */
    private function accessTokensForGrant(LocalAccount $account, RegisteredOidcClient $client): array
    {
        $records = $this->entityManager->getRepository(StoredAccessToken::class)->findBy([
            'userIdentifier' => $account->getSubjectId(),
            'client' => $client,
        ]);
        $tokens = [];
        foreach ($records as $record) {
            $tokens[] = $record;
        }

        return $tokens;
    }

    /** @return list<StoredRefreshTokenInterface> */
    private function refreshTokensForAccessToken(StoredAccessTokenInterface $accessToken): array
    {
        $records = $this->entityManager->getRepository(StoredRefreshToken::class)->findBy(['accessToken' => $accessToken]);
        $tokens = [];
        foreach ($records as $record) {
            $tokens[] = $record;
        }

        return $tokens;
    }
}
