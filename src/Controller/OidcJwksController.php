<?php

declare(strict_types=1);

namespace App\Controller;

use Ajgarlag\Bundle\OpenIDConnectProviderBundle\Controller\JwksController as ProviderJwksController;
use OpenApi\Attributes as OA;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Attribute\Route;

final class OidcJwksController extends AbstractController
{
    /** @var list<string> */
    private readonly array $previousPublicKeys;

    public function __construct(
        private readonly ProviderJwksController $currentKey,
        string $previousPublicKeysJson,
    ) {
        $previousPublicKeys = json_decode($previousPublicKeysJson, true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($previousPublicKeys) || !array_is_list($previousPublicKeys)) {
            throw new \UnexpectedValueException('Previous signing keys must be a JSON list of public PEM keys.');
        }
        foreach ($previousPublicKeys as $key) {
            if (!is_string($key) || $key === '') {
                throw new \UnexpectedValueException('Previous signing keys must be non-empty public PEM keys.');
            }
        }

        $this->previousPublicKeys = $previousPublicKeys;
    }

    #[OA\Get(
        path: '/.well-known/jwks.json',
        operationId: 'getPublishedSigningKeys',
        tags: ['Discovery'],
        summary: 'Read the public JSON Web Key Set',
        description: 'Publishes the active RSA signing key and any configured retiring public keys during rotation. Consumers validate token signatures locally and refresh this document when an unknown key identifier is encountered. No private key material is returned.',
        security: [],
        responses: [
            new OA\Response(
                response: '200',
                description: 'Public RSA keys; response may be cached for five minutes.',
                content: new OA\JsonContent(ref: '#/components/schemas/JsonWebKeySet'),
            ),
            new OA\Response(response: '400', description: 'Request rejected by the configured trusted-host policy.'),
        ],
    )]
    #[Route('/.well-known/jwks.json', name: 'oidc_jwks_well_known', methods: ['GET'])]
    public function __invoke(): JsonResponse
    {
        $keys = [];
        foreach ([$this->currentKey, ...array_map(
            static fn (string $key): ProviderJwksController => new ProviderJwksController($key),
            $this->previousPublicKeys,
        )] as $controller) {
            foreach ($this->keySet($controller()) as $key) {
                $keys[$key['kid']] = $key;
            }
        }

        return new JsonResponse(['keys' => array_values($keys)], JsonResponse::HTTP_OK, [
            'Cache-Control' => 'public, max-age=300',
        ]);
    }

    public function activeKeyId(): string
    {
        $keys = $this->keySet(($this->currentKey)());
        if (count($keys) !== 1 || ($keyId = $keys[0]['kid'] ?? null) === null || $keyId === '') {
            throw new \UnexpectedValueException('The configured active signing key has no unique key identifier.');
        }

        return $keyId;
    }

    /** @return list<array<string, string>> */
    private function keySet(JsonResponse $response): array
    {
        $content = $response->getContent();
        if (!is_string($content)) {
            throw new \UnexpectedValueException('The signing-key provider returned an invalid response.');
        }
        $data = json_decode($content, true, flags: JSON_THROW_ON_ERROR);
        $keys = is_array($data) ? ($data['keys'] ?? null) : null;
        if (!is_array($keys) || !array_is_list($keys)) {
            throw new \UnexpectedValueException('The signing-key provider returned an invalid key set.');
        }

        $keySet = [];
        foreach ($keys as $key) {
            if (!is_array($key) || !is_string($key['kid'] ?? null)) {
                throw new \UnexpectedValueException('The signing-key provider returned an invalid key.');
            }
            $validatedKey = [];
            foreach ($key as $name => $value) {
                if (!is_string($name) || !is_string($value)) {
                    throw new \UnexpectedValueException('The signing-key provider returned an invalid key.');
                }

                $validatedKey[$name] = $value;
            }

            $keySet[] = $validatedKey;
        }

        return $keySet;
    }
}
