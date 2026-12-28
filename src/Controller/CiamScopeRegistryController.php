<?php

declare(strict_types=1);

namespace App\Controller;

use App\Oidc\CiamScopeRegistry;
use OpenApi\Attributes as OA;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

final class CiamScopeRegistryController extends AbstractController
{
    public function __construct(
        private readonly CiamScopeRegistry $scopeRegistry,
    ) {
    }

    #[OA\Get(
        path: '/.well-known/ciam-scope-registry.json',
        operationId: 'getCiamScopeRegistry',
        tags: ['Discovery'],
        summary: 'Read the public API scope catalog',
        description: 'Returns the configured applications and their enabled API scopes. The response is public and may be cached for five minutes.',
        security: [],
        responses: [
            new OA\Response(
                response: '200',
                description: 'Public application API scopes.',
                content: new OA\JsonContent(
                    type: 'object',
                    required: ['version', 'applications'],
                    properties: [
                        new OA\Property(property: 'version', type: 'integer'),
                        new OA\Property(
                            property: 'applications',
                            type: 'array',
                            items: new OA\Items(
                                type: 'object',
                                required: ['app_key', 'display_name', 'audience', 'scopes'],
                                properties: [
                                    new OA\Property(property: 'app_key', type: 'string'),
                                    new OA\Property(property: 'display_name', type: 'string'),
                                    new OA\Property(property: 'audience', type: 'string', format: 'uri'),
                                    new OA\Property(
                                        property: 'scopes',
                                        type: 'object',
                                        description: 'Map of enabled exact API scope identifiers to their metadata.',
                                        additionalProperties: new OA\AdditionalProperties(
                                            type: 'object',
                                            required: ['action', 'operation_ids', 'description'],
                                            properties: [
                                                new OA\Property(property: 'action', type: 'string'),
                                                new OA\Property(
                                                    property: 'operation_ids',
                                                    type: 'array',
                                                    items: new OA\Items(type: 'string'),
                                                ),
                                                new OA\Property(property: 'description', type: 'string'),
                                            ],
                                        ),
                                    ),
                                ],
                            ),
                        ),
                    ],
                ),
            ),
            new OA\Response(response: '304', description: 'The cached scope catalog is still current.'),
        ],
    )]
    #[Route('/.well-known/ciam-scope-registry.json', name: 'ciam_scope_registry_well_known', methods: ['GET'])]
    public function __invoke(Request $request): JsonResponse
    {
        $content = json_encode(
            $this->scopeRegistry->publicProjection(),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE,
        );
        $response = new JsonResponse($content, JsonResponse::HTTP_OK, [
            'Cache-Control' => 'public, max-age=300',
        ], true);
        $response->setEtag(hash('sha256', $content));
        $response->isNotModified($request);

        return $response;
    }
}
