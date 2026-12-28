<?php

declare(strict_types=1);

namespace App\Oidc;

use App\Repository\RegisteredOidcClientRepository;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

final readonly class DiscoveryMetadataSubscriber implements EventSubscriberInterface
{
    /**
     * @param list<string> $availableScopes
     */
    public function __construct(
        private UrlGeneratorInterface $urls,
        private array $availableScopes,
        private string $identityPublicBaseUrl,
        private RegisteredOidcClientRepository $clients,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['enforceTokenEndpointAuthMethod', 0],
            KernelEvents::RESPONSE => ['onResponse', 0],
        ];
    }

    public function enforceTokenEndpointAuthMethod(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || $request->attributes->get('_route') !== 'oauth2_token') {
            return;
        }

        $authorization = $request->headers->get('Authorization');
        $usesBasic = is_string($authorization) && preg_match('/^Basic[ \t]+/i', $authorization) === 1;
        $basicClientId = $usesBasic ? $request->getUser() : null;
        $basicClientSecret = $usesBasic ? $request->getPassword() : null;
        $hasBodyClientId = $request->request->has('client_id');
        $hasBodySecret = $request->request->has('client_secret');
        $authenticationMethodAllowed = false;
        if (!$usesBasic || (!$hasBodyClientId && !$hasBodySecret)) {
            $clientId = $usesBasic ? $basicClientId : $request->request->get('client_id');
            if (!is_string($clientId) || $clientId === '') {
                return;
            }

            $client = $this->clients->findByClientId($clientId);
            if ($client === null) {
                return;
            }

            $authenticationMethodAllowed = match ($client->getTokenEndpointAuthMethod()) {
                'client_secret_basic' => $usesBasic
                    && $basicClientId !== null
                    && $basicClientId !== ''
                    && $basicClientSecret !== null
                    && $basicClientSecret !== '',
                'none' => !$usesBasic && !$hasBodySecret,
                default => false,
            };
        }
        if ($authenticationMethodAllowed) {
            return;
        }

        $event->setResponse(new JsonResponse(
            ['error' => 'invalid_client'],
            Response::HTTP_UNAUTHORIZED,
            [
                'Cache-Control' => 'no-store',
                'Pragma' => 'no-cache',
                'WWW-Authenticate' => 'Basic realm="token"',
            ],
        ));
    }

    public function onResponse(ResponseEvent $event): void
    {
        $request = $event->getRequest();
        $response = $event->getResponse();
        if (
            !$event->isMainRequest()
            || $request->attributes->get('_route') !== 'openid_connect_discovery'
            || !$response instanceof JsonResponse
        ) {
            return;
        }

        $content = $response->getContent();
        if (!is_string($content)) {
            return;
        }
        $metadata = json_decode($content, true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($metadata)) {
            return;
        }

        $issuer = rtrim($this->identityPublicBaseUrl, '/');
        $metadata = array_replace($metadata, [
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer.$this->urls->generate('oauth2_authorize', [], UrlGeneratorInterface::ABSOLUTE_PATH),
            'token_endpoint' => $issuer.$this->urls->generate('oauth2_token', [], UrlGeneratorInterface::ABSOLUTE_PATH),
            'jwks_uri' => $issuer.$this->urls->generate('oidc_jwks_well_known', [], UrlGeneratorInterface::ABSOLUTE_PATH),
            'userinfo_endpoint' => $issuer.$this->urls->generate('oidc_userinfo', [], UrlGeneratorInterface::ABSOLUTE_PATH),
            'revocation_endpoint' => $issuer.$this->urls->generate('oidc_revoke', [], UrlGeneratorInterface::ABSOLUTE_PATH),
            'introspection_endpoint' => $issuer.$this->urls->generate('oidc_introspect', [], UrlGeneratorInterface::ABSOLUTE_PATH),
            'end_session_endpoint' => $issuer.$this->urls->generate('openid_connect_end_session', [], UrlGeneratorInterface::ABSOLUTE_PATH),
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code', 'client_credentials', 'refresh_token'],
            'scopes_supported' => $this->availableScopes,
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'none'],
            'code_challenge_methods_supported' => ['S256'],
            'claims_supported' => ['sub', 'name', 'email', 'given_name', 'family_name', 'iss', 'aud', 'exp', 'iat', 'nonce'],
        ]);

        $response->setData($metadata);
        $response->headers->set('Cache-Control', 'public, max-age=300');
    }
}
