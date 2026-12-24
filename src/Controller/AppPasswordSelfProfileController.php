<?php

declare(strict_types=1);

namespace App\Controller;

use App\Entity\LocalAccount;
use OpenApi\Attributes as OA;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\CurrentUser;
use Symfony\Component\Security\Http\Attribute\IsGranted;

final class AppPasswordSelfProfileController extends AbstractController
{
    #[OA\Get(
        path: '/api/identity/me',
        operationId: 'getIdentitySelfProfile',
        tags: ['Identity'],
        summary: 'Read the authenticated account profile using a read-only app password',
        description: 'Available only over HTTPS with an app password, through the isolated self-profile firewall. The app password is fixed to this GET endpoint and has no write or broader API scope.',
        security: [['BearerAuth' => []]],
        responses: [
            new OA\Response(response: '200', description: 'Authenticated account self-profile.'),
            new OA\Response(response: '401', description: 'Missing or invalid app password.'),
        ],
    )]
    #[Route('/api/identity/me', name: 'identity_me', methods: ['GET'])]
    #[IsGranted('ROLE_USER')]
    public function __invoke(#[CurrentUser] LocalAccount $account): JsonResponse
    {
        $response = $this->json([
            'subject' => $account->getSubjectId(),
            'email' => $account->getEmail(),
            'display_name' => $account->getDisplayName(),
            'given_name' => $account->getGivenName(),
            'family_name' => $account->getFamilyName(),
        ], Response::HTTP_OK);
        $response->headers->set('Cache-Control', 'private, no-store');

        return $response;
    }
}
