<?php

declare(strict_types=1);

namespace App\Oidc;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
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
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::RESPONSE => ['onResponse', 0]];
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

        $metadata = array_replace($metadata, [
            'jwks_uri' => $this->urls->generate('oidc_jwks_well_known', [], UrlGeneratorInterface::ABSOLUTE_URL),
            'userinfo_endpoint' => $this->urls->generate('oidc_userinfo', [], UrlGeneratorInterface::ABSOLUTE_URL),
            'revocation_endpoint' => $this->urls->generate('oidc_revoke', [], UrlGeneratorInterface::ABSOLUTE_URL),
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code', 'client_credentials', 'refresh_token'],
            'scopes_supported' => $this->availableScopes,
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'none'],
            'code_challenge_methods_supported' => ['S256'],
            'claims_supported' => ['sub', 'name', 'email', 'iss', 'aud', 'exp', 'iat', 'nonce'],
        ]);

        $response->setData($metadata);
        $response->headers->set('Cache-Control', 'public, max-age=300');
    }
}
