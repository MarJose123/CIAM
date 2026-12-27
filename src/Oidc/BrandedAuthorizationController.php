<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Entity\RegisteredOidcClient;
use League\Bundle\OAuth2ServerBundle\Controller\AuthorizationController as LeagueAuthorizationController;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\ClientInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\AsController;
use Twig\Environment;

#[AsController]
final readonly class BrandedAuthorizationController
{
    /**
     * @param list<string> $defaultScopes
     * @param list<string> $availableScopes
     */
    public function __construct(
        private LeagueAuthorizationController $leagueController,
        private ClientManagerInterface $clients,
        private Environment $twig,
        private array $defaultScopes,
        private array $availableScopes,
    ) {
    }

    public function indexAction(Request $request): Response
    {
        $preflightError = $this->normalizeAuthorizationParameters($request);
        if ($preflightError !== null) {
            return $this->errorPage(
                $preflightError,
                $preflightError === 'invalid_client' ? Response::HTTP_UNAUTHORIZED : Response::HTTP_BAD_REQUEST,
                $this->safeErrorReturnUrlForRequest($request, $preflightError),
            );
        }

        $response = $this->leagueController->indexAction($request);
        $location = $response->headers->get('Location');
        if ($location !== null) {
            $path = parse_url($location, PHP_URL_PATH);
            if (
                $path === '/signin'
                || $path === '/signin/mfa'
                || (is_string($path) && preg_match('~\A/oidc/consent/[a-f0-9]{64}\z~', $path) === 1)
            ) {
                return $response;
            }

            $parameters = [];
            $query = parse_url($location, PHP_URL_QUERY);
            if (is_string($query)) {
                parse_str($query, $parameters);
            }

            $error = $parameters['error'] ?? null;
            if (is_string($error)) {
                return $this->errorPage($error, Response::HTTP_BAD_REQUEST, $this->safeErrorReturnUrl($request, $location));
            }

            if (is_string($parameters['code'] ?? null) && $this->isRegisteredReturnUrl($request, $location)) {
                return $response;
            }

            return $this->errorPage('invalid_request', Response::HTTP_BAD_REQUEST);
        }

        if ($response->getStatusCode() >= Response::HTTP_BAD_REQUEST) {
            return $this->errorPage(
                $this->errorCode($response),
                $response->getStatusCode(),
            );
        }

        return $response;
    }

    private function normalizeAuthorizationParameters(Request $request): ?string
    {
        $query = $request->query->all();
        $request->attributes->set(
            OidcAuthorizationConsentStore::ORIGINAL_SCOPE_REQUEST_ATTRIBUTE,
            $query['scope'] ?? null,
        );
        $prompt = $query['prompt'] ?? null;
        if ($prompt !== null && $prompt !== 'consent') {
            return 'invalid_request';
        }

        $accessType = $query['access_type'] ?? null;
        if ($accessType !== null && $accessType !== 'offline') {
            return 'invalid_request';
        }

        $clientId = $query['client_id'] ?? null;
        $client = is_string($clientId) && $clientId !== '' ? $this->clients->find($clientId) : null;
        if (!$client instanceof ClientInterface || !$client->isActive()) {
            return null;
        }

        if ($client instanceof RegisteredOidcClient && $client->isPkceRequired()) {
            $codeChallenge = $query['code_challenge'] ?? null;
            $codeChallengeMethod = $query['code_challenge_method'] ?? null;
            if (!is_string($codeChallenge)
                || preg_match('/\A[A-Za-z0-9_-]{43}\z/', $codeChallenge) !== 1
                || $codeChallengeMethod !== 'S256'
            ) {
                return 'invalid_request';
            }
        }

        $redirectUri = $query['redirect_uri'] ?? null;
        $registeredUris = array_map(strval(...), $client->getRedirectUris());
        if (
            ($redirectUri !== null && (!is_string($redirectUri) || !in_array($redirectUri, $registeredUris, true)))
            || ($redirectUri === null && count($registeredUris) !== 1)
        ) {
            return 'invalid_client';
        }

        $clientScopes = array_map(strval(...), $client->getScopes());
        $scope = $query['scope'] ?? null;
        if ($scope === null) {
            $requestedScopes = $this->defaultScopes;
        } elseif (!is_string($scope)) {
            return 'invalid_request';
        } elseif ($scope === '') {
            return 'invalid_scope';
        } elseif (preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*\z/D', $scope) !== 1) {
            return 'invalid_scope';
        } else {
            $requestedScopes = array_values(array_unique(explode(' ', $scope)));
        }

        foreach ($requestedScopes as $requestedScope) {
            if (
                $requestedScope === ''
                || preg_match('/\A[\x21\x23-\x5B\x5D-\x7E]+\z/D', $requestedScope) !== 1
                || !in_array($requestedScope, $this->availableScopes, true)
                || !in_array($requestedScope, $clientScopes, true)
            ) {
                return 'invalid_scope';
            }
        }

        if ($accessType !== null) {
            if (
                !in_array('offline_access', $this->availableScopes, true)
                || !in_array('offline_access', $clientScopes, true)
            ) {
                return 'invalid_scope';
            }
            if (!in_array('offline_access', $requestedScopes, true)) {
                $requestedScopes[] = 'offline_access';
            }
        }

        $request->query->set('scope', implode(' ', $requestedScopes));

        return null;
    }

    private function safeErrorReturnUrl(Request $request, string $location): ?string
    {
        $registeredUri = $this->registeredRedirectUri($request);
        if ($registeredUri === null || !$this->locationExtendsRegisteredUri($location, $registeredUri)) {
            return null;
        }

        $scheme = parse_url($registeredUri, PHP_URL_SCHEME);
        if (!is_string($scheme) || in_array(strtolower($scheme), ['javascript', 'data', 'vbscript'], true)) {
            return null;
        }

        return $location;
    }

    private function safeErrorReturnUrlForRequest(Request $request, string $error): ?string
    {
        $registeredUri = $this->registeredRedirectUri($request);
        if ($registeredUri === null) {
            return null;
        }

        $scheme = parse_url($registeredUri, PHP_URL_SCHEME);
        if (!is_string($scheme) || in_array(strtolower($scheme), ['javascript', 'data', 'vbscript'], true)) {
            return null;
        }

        $parameters = ['error' => $error];
        $state = $request->query->get('state');
        if (is_string($state)) {
            $parameters['state'] = $state;
        }

        $fragment = '';
        $fragmentPosition = strpos($registeredUri, '#');
        if ($fragmentPosition !== false) {
            $fragment = substr($registeredUri, $fragmentPosition);
            $registeredUri = substr($registeredUri, 0, $fragmentPosition);
        }

        $separator = str_contains($registeredUri, '?') ? '&' : '?';

        return $registeredUri.$separator.http_build_query($parameters, '', '&', PHP_QUERY_RFC3986).$fragment;
    }

    private function isRegisteredReturnUrl(Request $request, string $location): bool
    {
        $registeredUri = $this->registeredRedirectUri($request);

        return $registeredUri !== null && $this->locationExtendsRegisteredUri($location, $registeredUri);
    }

    private function registeredRedirectUri(Request $request): ?string
    {
        $query = $request->query->all();
        $clientId = $query['client_id'] ?? null;
        if (!is_string($clientId) || $clientId === '') {
            return null;
        }

        $client = $this->clients->find($clientId);
        if (!$client instanceof ClientInterface || !$client->isActive()) {
            return null;
        }

        $registeredUris = array_map(strval(...), $client->getRedirectUris());
        $requestedUri = $query['redirect_uri'] ?? null;
        if (is_string($requestedUri)) {
            return in_array($requestedUri, $registeredUris, true) ? $requestedUri : null;
        }

        return count($registeredUris) === 1 ? $registeredUris[0] : null;
    }

    private function locationExtendsRegisteredUri(string $location, string $registeredUri): bool
    {
        if (!str_starts_with($location, $registeredUri)) {
            return false;
        }

        $suffix = substr($location, strlen($registeredUri));

        return $suffix === '' || in_array($suffix[0], ['?', '&', '#'], true);
    }

    private function errorCode(Response $response): string
    {
        try {
            $payload = json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return 'invalid_request';
        }

        $error = is_array($payload) ? ($payload['error'] ?? null) : null;

        return is_string($error) ? $error : 'invalid_request';
    }

    private function errorPage(string $error, int $status, ?string $returnUrl = null): Response
    {
        $message = match ($error) {
            'invalid_client' => 'We could not verify the requesting application.',
            'invalid_scope' => 'The application requested permissions that are not available.',
            'access_denied' => 'The authorization request was not approved.',
            'unauthorized_client' => 'This application is not permitted to use this sign-in flow.',
            'unsupported_response_type' => 'This application requested an unsupported sign-in flow.',
            default => 'The sign-in request could not be completed. Check the application request and try again.',
        };

        return new Response(
            $this->twig->render('oidc/authorization_error.html.twig', [
                'error_message' => $message,
                'return_url' => $returnUrl,
            ]),
            $status,
            [
                'Cache-Control' => 'no-store',
                'Content-Type' => 'text/html; charset=UTF-8',
                'Referrer-Policy' => 'no-referrer',
            ],
        );
    }
}
