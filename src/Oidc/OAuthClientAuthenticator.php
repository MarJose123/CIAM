<?php

declare(strict_types=1);

namespace App\Oidc;

use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\ClientInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

final class OAuthClientAuthenticator
{
    private ?string $dummyHash = null;

    public function __construct(
        private readonly ClientManagerInterface $clients,
        private readonly ClientRepositoryInterface $clientRepository,
        #[Autowire(service: 'league.oauth2_server.password_hasher')]
        private readonly PasswordHasherInterface $passwordHasher,
    ) {
    }

    /**
     * Extracts client credentials from HTTP Basic or the form body (client_secret_post).
     *
     * @return array{client_id: non-empty-string, client_secret: string|null}|null
     */
    public function credentials(Request $request): ?array
    {
        $body = $request->request->all();
        $bodyClientId = $body['client_id'] ?? null;
        $bodyClientSecret = $body['client_secret'] ?? null;
        if (
            ($bodyClientId !== null && (!is_string($bodyClientId) || $bodyClientId === ''))
            || ($bodyClientSecret !== null && !is_string($bodyClientSecret))
        ) {
            return null;
        }

        $authorization = $request->headers->get('Authorization');
        if ($authorization !== null) {
            if (preg_match('/\ABasic\s+([A-Za-z0-9+\/=]+)\z/i', trim($authorization), $matches) !== 1) {
                return null;
            }
            $decoded = base64_decode($matches[1], true);
            if (!is_string($decoded) || !str_contains($decoded, ':') || $bodyClientSecret !== null) {
                return null;
            }

            [$clientId, $clientSecret] = explode(':', $decoded, 2);
            $clientId = rawurldecode($clientId);
            $clientSecret = rawurldecode($clientSecret);
            if ($clientId === '' || ($bodyClientId !== null && $bodyClientId !== $clientId)) {
                return null;
            }

            return ['client_id' => $clientId, 'client_secret' => $clientSecret];
        }

        if (!is_string($bodyClientId)) {
            return null;
        }

        return ['client_id' => $bodyClientId, 'client_secret' => is_string($bodyClientSecret) ? $bodyClientSecret : null];
    }

    public function authenticate(string $clientId, #[\SensitiveParameter] ?string $clientSecret): bool
    {
        $client = $this->clients->find($clientId);
        if (!$client instanceof ClientInterface || !$client->isActive()) {
            $this->equalizeMissTiming($clientSecret);

            return false;
        }

        if (!$client->isConfidential()) {
            return $clientSecret === null;
        }

        return $clientSecret !== null
            && $clientSecret !== ''
            && $this->clientRepository->validateClient($clientId, $clientSecret, null);
    }

    private function equalizeMissTiming(#[\SensitiveParameter] ?string $clientSecret): void
    {
        if ($clientSecret === null || $clientSecret === '') {
            return;
        }

        $this->dummyHash ??= $this->passwordHasher->hash('oauth-client-dummy-secret');
        $this->passwordHasher->verify($this->dummyHash, $clientSecret);
    }
}
