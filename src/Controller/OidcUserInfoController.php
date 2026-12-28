<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Oidc\CiamScopeRegistry;
use OpenApi\Attributes as OA;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Attribute\Route;

final class OidcUserInfoController extends AbstractController
{
    public function __construct(private readonly CiamScopeRegistry $scopeRegistry)
    {
    }

    #[OA\Get(
        path: '/userinfo',
        operationId: 'getUserInfo',
        tags: ['UserInfo'],
        summary: 'Read claims for the authenticated user',
        description: 'Requires a valid user access token with the openid scope. Returns only claims configured for the identity scopes granted to the token. Machine-to-machine service tokens are rejected. Responses are not cacheable.',
        security: [['userAccessToken' => []]],
        responses: [
            new OA\Response(response: '200', description: 'Scope-filtered claims for the authenticated active account.', content: new OA\JsonContent(ref: '#/components/schemas/UserInfo')),
            new OA\Response(response: '401', description: 'Missing, invalid, expired, service-client, or inactive-account access token.', content: new OA\JsonContent(ref: '#/components/schemas/OAuthError')),
            new OA\Response(response: '403', description: 'Token lacks the required openid scope.', content: new OA\JsonContent(ref: '#/components/schemas/OAuthError')),
        ],
    )]
    #[OA\Post(
        path: '/userinfo',
        operationId: 'postUserInfo',
        tags: ['UserInfo'],
        summary: 'Read claims using a bearer token',
        description: 'Returns the same scope-filtered user claims and enforces the same authorization rules as GET /userinfo.',
        security: [['userAccessToken' => []]],
        responses: [
            new OA\Response(response: '200', description: 'Scope-filtered claims for the authenticated active account.', content: new OA\JsonContent(ref: '#/components/schemas/UserInfo')),
            new OA\Response(response: '401', description: 'Missing, invalid, expired, service-client, or inactive-account access token.', content: new OA\JsonContent(ref: '#/components/schemas/OAuthError')),
            new OA\Response(response: '403', description: 'Token lacks the required openid scope.', content: new OA\JsonContent(ref: '#/components/schemas/OAuthError')),
        ],
    )]
    #[Route('/userinfo', name: 'oidc_userinfo', methods: ['GET', 'POST'])]
    public function __invoke(): JsonResponse
    {
        if (!$this->isGranted('ROLE_OAUTH2_OPENID')) {
            return $this->json(
                ['error' => 'insufficient_scope'],
                JsonResponse::HTTP_FORBIDDEN,
                ['WWW-Authenticate' => 'Bearer error="insufficient_scope", scope="openid"'],
            );
        }

        $account = $this->getUser();
        if (!$account instanceof LocalAccount || !$account->isActive()) {
            return $this->json(
                ['error' => 'invalid_token'],
                JsonResponse::HTTP_UNAUTHORIZED,
                ['WWW-Authenticate' => 'Bearer error="invalid_token"'],
            );
        }

        $identityScopes = [];
        foreach ($this->scopeRegistry->identityScopeIdentifiers() as $scope) {
            if ($this->isGranted('ROLE_OAUTH2_'.strtoupper($scope))) {
                $identityScopes[] = $scope;
            }
        }

        $accountClaims = [
            'sub' => $account->getSubjectId(),
            'name' => $account->getDisplayName(),
            'email' => $account->getEmail(),
            'given_name' => $account->getGivenName(),
            'family_name' => $account->getFamilyName(),
        ];
        $claims = [];
        foreach ($this->scopeRegistry->claimsForIdentityScopes($identityScopes) as $claim) {
            $value = $accountClaims[$claim] ?? null;
            if ($value !== null) {
                $claims[$claim] = $value;
            }
        }

        return $this->json($claims, JsonResponse::HTTP_OK, [
            'Cache-Control' => 'no-store',
            'Pragma' => 'no-cache',
        ]);
    }
}
