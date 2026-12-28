<?php

declare(strict_types=1);

namespace App\Controller;

use App\Oidc\OAuthClientAuthenticator;
use App\Oidc\OAuthClientFailureLimiter;
use App\Oidc\OidcAccessTokenVerifier;
use App\Oidc\RevocableRefreshTokenGrant;
use Doctrine\ORM\EntityManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\AccessTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\Manager\RefreshTokenManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\AccessTokenInterface as StoredAccessTokenInterface;
use League\Bundle\OAuth2ServerBundle\Model\RefreshTokenInterface as StoredRefreshTokenInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use OpenApi\Attributes as OA;
use Symfony\Component\Cache\Exception\CacheException;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

final readonly class OidcTokenRevocationController
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private OAuthClientAuthenticator $clientAuthenticator,
        private OAuthClientFailureLimiter $clientFailureLimiter,
        private RevocableRefreshTokenGrant $refreshTokenGrant,
        private RefreshTokenManagerInterface $refreshTokenManager,
        private RefreshTokenRepositoryInterface $refreshTokenRepository,
        private AccessTokenManagerInterface $accessTokenManager,
        private AccessTokenRepositoryInterface $accessTokenRepository,
        private OidcAccessTokenVerifier $accessTokenVerifier,
    ) {
    }

    #[OA\Post(
        path: '/revoke',
        operationId: 'revokeOAuthToken',
        tags: ['Revocation'],
        summary: 'Revoke an issued OAuth token',
        description: 'RFC 7009 form-encoded revocation. Registered public clients identify themselves with client_id; confidential clients must authenticate with HTTP Basic or client_secret_post. A validly authenticated request returns 200 even when the token is unknown, expired, or already revoked. Revoking a refresh token also revokes its associated stored access-token state; offline JWT consumers may continue accepting an already-issued access token until its five-minute expiry.',
        security: [['clientSecretBasic' => []], []],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\MediaType(
                mediaType: 'application/x-www-form-urlencoded',
                schema: new OA\Schema(ref: '#/components/schemas/RevocationRequest'),
            ),
        ),
        responses: [
            new OA\Response(response: '200', description: 'Token revoked, unknown, expired, or already revoked; no response body.'),
            new OA\Response(response: '400', description: 'Missing token or malformed form request.', content: new OA\JsonContent(ref: '#/components/schemas/OAuthError')),
            new OA\Response(response: '401', description: 'Client authentication failed.', content: new OA\JsonContent(ref: '#/components/schemas/OAuthError')),
            new OA\Response(
                response: '429',
                description: 'Per-IP or unique-source limit exceeded; retry after the indicated delay.',
                headers: [
                    new OA\Header(header: 'Retry-After', schema: new OA\Schema(type: 'integer', minimum: 1)),
                    new OA\Header(header: 'Cache-Control', schema: new OA\Schema(type: 'string', example: 'no-store')),
                    new OA\Header(header: 'Pragma', schema: new OA\Schema(type: 'string', example: 'no-cache')),
                ],
                content: new OA\JsonContent(ref: '#/components/schemas/OAuthError'),
            ),
            new OA\Response(
                response: '503',
                description: 'Rate-limit Redis is unavailable; the request is rejected before OAuth processing.',
                headers: [
                    new OA\Header(header: 'Cache-Control', schema: new OA\Schema(type: 'string', example: 'no-store')),
                    new OA\Header(header: 'Pragma', schema: new OA\Schema(type: 'string', example: 'no-cache')),
                ],
                content: new OA\JsonContent(ref: '#/components/schemas/OAuthError'),
            ),
        ],
    )]
    #[Route('/revoke', name: 'oidc_revoke', methods: ['POST'])]
    public function __invoke(Request $request): Response
    {
        if (!$this->isFormRequest($request) || strlen($request->getContent()) > 16384) {
            return $this->oauthError('invalid_request', Response::HTTP_BAD_REQUEST);
        }

        $token = $request->request->get('token');
        $hint = $request->request->get('token_type_hint');
        if (!is_string($token) || $token === '' || strlen($token) > 8192 || ($hint !== null && !is_string($hint))) {
            return $this->oauthError('invalid_request', Response::HTTP_BAD_REQUEST);
        }

        $credentials = $this->clientAuthenticator->credentials($request);
        if ($credentials === null) {
            return $this->invalidClient();
        }

        try {
            $retryAfter = $this->clientFailureLimiter->blockedRetryAfter(
                $credentials['client_id'],
                $request->getClientIp() ?? 'unknown',
                'revoke',
            );
            if ($retryAfter !== null) {
                return $this->oauthError('rate_limited', Response::HTTP_TOO_MANY_REQUESTS, ['Retry-After' => (string) $retryAfter]);
            }

            if (!$this->clientAuthenticator->authenticate($credentials['client_id'], $credentials['client_secret'])) {
                $this->clientFailureLimiter->recordFailure(
                    $credentials['client_id'],
                    $request->getClientIp() ?? 'unknown',
                    'revoke',
                );

                return $this->invalidClient();
            }
        } catch (CacheException|\RedisException) {
            return $this->oauthError('temporarily_unavailable', Response::HTTP_SERVICE_UNAVAILABLE);
        }

        $refreshIdentifiers = $this->refreshTokenGrant->revocationIdentifiers($token);
        if ($refreshIdentifiers !== null) {
            $this->revokeRefreshToken($refreshIdentifiers, $credentials['client_id']);
        } else {
            $this->revokeAccessToken($token, $credentials['client_id']);
        }

        return new Response('', Response::HTTP_OK, [
            'Cache-Control' => 'no-store',
            'Pragma' => 'no-cache',
        ]);
    }

    private function isFormRequest(Request $request): bool
    {
        $contentType = strtolower(trim(explode(';', (string) $request->headers->get('Content-Type'), 2)[0]));

        return $contentType === 'application/x-www-form-urlencoded';
    }

    /**
     * @param array{client_id: non-empty-string, refresh_token_id: non-empty-string, access_token_id: non-empty-string} $identifiers
     */
    private function revokeRefreshToken(array $identifiers, string $clientId): void
    {
        if ($identifiers['client_id'] !== $clientId) {
            return;
        }

        $this->entityManager->wrapInTransaction(function () use ($identifiers, $clientId): void {
            $refreshToken = $this->refreshTokenManager->find($identifiers['refresh_token_id']);
            if (!$refreshToken instanceof StoredRefreshTokenInterface) {
                return;
            }

            $accessToken = $refreshToken->getAccessToken();
            if (
                !$accessToken instanceof StoredAccessTokenInterface
                || $accessToken->getIdentifier() !== $identifiers['access_token_id']
                || $accessToken->getClient()->getIdentifier() !== $clientId
            ) {
                return;
            }

            $this->refreshTokenRepository->revokeRefreshToken($refreshToken->getIdentifier());
            $this->accessTokenRepository->revokeAccessToken($accessToken->getIdentifier());
        });
    }

    private function revokeAccessToken(string $token, string $clientId): void
    {
        $jwt = $this->accessTokenVerifier->verify($token);
        if ($jwt === null) {
            return;
        }

        $claims = $jwt->claims()->all();
        $tokenId = $claims['jti'] ?? null;
        $tokenClientId = $claims['client_id'] ?? null;
        $scope = $claims['scope'] ?? null;
        $subject = $claims['sub'] ?? null;
        $expiresAt = $claims['exp'] ?? null;
        if (
            !is_string($tokenId)
            || preg_match('/\A[A-Za-z0-9._~-]{1,255}\z/D', $tokenId) !== 1
            || !is_string($tokenClientId)
            || $tokenClientId !== $clientId
            || !is_string($scope)
            || preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*\z/D', $scope) !== 1
            || !is_string($subject)
            || $subject === ''
            || !$expiresAt instanceof \DateTimeImmutable
        ) {
            return;
        }

        $scopeIdentifiers = explode(' ', $scope);
        if (count(array_unique($scopeIdentifiers, SORT_STRING)) !== count($scopeIdentifiers)) {
            return;
        }

        $storedToken = $this->accessTokenManager->find($tokenId);
        if (!$storedToken instanceof StoredAccessTokenInterface) {
            return;
        }

        $storedClientId = $storedToken->getClient()->getIdentifier();
        $storedScopes = array_map(strval(...), $storedToken->getScopes());
        sort($scopeIdentifiers, SORT_STRING);
        sort($storedScopes, SORT_STRING);
        if (
            $storedToken->getIdentifier() !== $tokenId
            || $storedToken->isRevoked()
            || $storedToken->getExpiry()->getTimestamp() !== $expiresAt->getTimestamp()
            || $storedClientId !== $clientId
            || ($storedToken->getUserIdentifier() ?? $storedClientId) !== $subject
            || $storedScopes !== $scopeIdentifiers
        ) {
            return;
        }

        $this->accessTokenRepository->revokeAccessToken($tokenId);
    }

    private function invalidClient(): JsonResponse
    {
        return $this->oauthError('invalid_client', Response::HTTP_UNAUTHORIZED, [
            'WWW-Authenticate' => 'Basic realm="oauth2"',
        ]);
    }

    /** @param array<string, string> $headers */
    private function oauthError(string $error, int $status, array $headers = []): JsonResponse
    {
        return new JsonResponse(
            ['error' => $error],
            $status,
            $headers + ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache'],
        );
    }
}
