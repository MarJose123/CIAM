<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use App\Oidc\CiamScopeRegistry;
use App\Oidc\OidcAuthorizationConsentStore;
use OpenApi\Attributes as OA;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final class OidcConsentController extends AbstractController
{
    public function __construct(
        private readonly OidcAuthorizationConsentStore $consentStore,
        private readonly CiamScopeRegistry $scopeRegistry,
        private readonly CsrfTokenManagerInterface $csrfTokens,
    ) {
    }

    #[OA\Get(
        path: '/oidc/consent/{ticket}',
        operationId: 'showAuthorizationConsent',
        tags: ['Consent'],
        summary: 'Display the consent decision page',
        description: 'Requires an authenticated IdP browser session. The HTML page displays the requesting client and scopes and provides a session-bound CSRF token. This page is part of the browser flow and is not intended for direct API clients.',
        security: [['browserSession' => []]],
        responses: [
            new OA\Response(response: '200', description: 'HTML consent page with a ticket-specific CSRF token.', content: new OA\MediaType(mediaType: 'text/html', schema: new OA\Schema(type: 'string'))),
            new OA\Response(response: '302', description: 'Redirect to hosted sign-in when no authenticated browser session exists.'),
            new OA\Response(response: '404', description: 'Authorization ticket is unknown, expired, used, or bound to another account.', content: new OA\MediaType(mediaType: 'text/html', schema: new OA\Schema(type: 'string'))),
        ],
    )]
    #[OA\Post(
        path: '/oidc/consent/{ticket}',
        operationId: 'submitAuthorizationConsent',
        tags: ['Consent'],
        summary: 'Approve or deny requested scopes',
        description: 'Submits the ticket-specific CSRF token and an explicit decision. Approval persists the granted scopes for this account and client; denial does not create a grant. A valid decision redirects to the authorization endpoint with HTTP 303.',
        security: [['browserSession' => []]],
        requestBody: new OA\RequestBody(
            required: true,
            content: new OA\MediaType(
                mediaType: 'application/x-www-form-urlencoded',
                schema: new OA\Schema(
                    type: 'object',
                    required: ['_token', 'decision'],
                    properties: [
                        new OA\Property(property: '_token', type: 'string', description: 'Ticket-specific CSRF token rendered in the GET consent page.'),
                        new OA\Property(property: 'decision', type: 'string', enum: ['approve', 'deny']),
                    ],
                ),
            ),
        ),
        responses: [
            new OA\Response(response: '303', description: 'Decision stored and browser redirected back to /authorize.'),
            new OA\Response(response: '302', description: 'Redirect to hosted sign-in when no authenticated browser session exists.'),
            new OA\Response(response: '400', description: 'Missing or invalid CSRF token or consent decision.', content: new OA\MediaType(mediaType: 'text/html', schema: new OA\Schema(type: 'string'))),
            new OA\Response(response: '404', description: 'Authorization ticket is unknown, expired, or already completed.', content: new OA\MediaType(mediaType: 'text/html', schema: new OA\Schema(type: 'string'))),
        ],
    )]
    #[Route('/oidc/consent/{ticket}', name: 'oidc_consent', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_USER')]
    public function consent(Request $request, string $ticket): Response
    {
        $account = $this->getUser();
        if (!$account instanceof LocalAccount) {
            return new Response('Authorization request not found.', Response::HTTP_NOT_FOUND);
        }

        $pending = $this->consentStore->findPending($request, $ticket, $account);
        if ($pending === null) {
            return new Response('Authorization request not found.', Response::HTTP_NOT_FOUND);
        }

        /** @var array<string, array{display_name: string, scopes: list<array{id: string, description: string}>}> $scopeGroups */
        $scopeGroups = [];
        foreach ($pending->scopes as $identifier) {
            $scope = $this->scopeRegistry->consentMetadata($identifier);
            if ($scope === null) {
                return new Response('Authorization request not found.', Response::HTTP_NOT_FOUND);
            }

            $groupKey = $scope['resource_key'] === null ? 'identity' : 'resource_'.$scope['resource_key'];
            $displayName = $scope['resource_name'] ?? 'Identity information';
            if (!isset($scopeGroups[$groupKey])) {
                $scopeGroups[$groupKey] = ['display_name' => $displayName, 'scopes' => []];
            }
            $scopeGroups[$groupKey]['scopes'][] = [
                'id' => $scope['id'],
                'description' => $scope['description'],
            ];
        }

        if ($request->isMethod('POST')) {
            $csrfToken = $request->request->get('_token');
            $decision = $request->request->get('decision');
            if (
                !is_string($csrfToken)
                || !$this->csrfTokens->isTokenValid(new CsrfToken('oidc_consent_'.$ticket, $csrfToken))
                || !is_string($decision)
                || !in_array($decision, ['approve', 'deny'], true)
            ) {
                return new Response('Invalid authorization decision.', Response::HTTP_BAD_REQUEST);
            }

            if (!$this->consentStore->complete($request, $pending, $account, $decision === 'approve')) {
                return new Response('Authorization request expired.', Response::HTTP_NOT_FOUND);
            }

            return $this->redirectToRoute('oauth2_authorize', $pending->parameters, Response::HTTP_SEE_OTHER);
        }

        return $this->render('oidc/consent.html.twig', [
            'pending' => $pending,
            'scope_groups' => array_values($scopeGroups),
            'csrf_token' => $this->csrfTokens->getToken('oidc_consent_'.$ticket)->getValue(),
        ]);
    }
}
