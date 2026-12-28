<?php

declare(strict_types=1);

namespace App\EventSubscriber;

use App\Oidc\OAuthClientAuthenticator;
use App\Oidc\OAuthClientFailureLimiter;
use Symfony\Component\Cache\Exception\CacheException;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final readonly class OidcTokenClientFailureSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private OAuthClientAuthenticator $authenticator,
        #[Autowire(lazy: true)]
        private OAuthClientFailureLimiter $failureLimiter,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['blockLockedClient', 9],
            KernelEvents::RESPONSE => ['recordFailedClient', 0],
        ];
    }

    public function blockLockedClient(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$this->isTokenRequest($request)) {
            return;
        }

        $credentials = $this->authenticator->credentials($request);
        if ($credentials === null) {
            return;
        }

        try {
            $retryAfter = $this->failureLimiter->blockedRetryAfter(
                $credentials['client_id'],
                $request->getClientIp() ?? 'unknown',
                'token',
            );
        } catch (CacheException|\RedisException) {
            $event->setResponse($this->json(['error' => 'temporarily_unavailable'], JsonResponse::HTTP_SERVICE_UNAVAILABLE));

            return;
        }

        if ($retryAfter !== null) {
            $event->setResponse($this->json(['error' => 'rate_limited'], JsonResponse::HTTP_TOO_MANY_REQUESTS, ['Retry-After' => (string) $retryAfter]));
        }
    }

    public function recordFailedClient(ResponseEvent $event): void
    {
        $request = $event->getRequest();
        if (
            !$event->isMainRequest()
            || !$this->isTokenRequest($request)
            || $event->getResponse()->getStatusCode() !== JsonResponse::HTTP_UNAUTHORIZED
        ) {
            return;
        }

        $credentials = $this->authenticator->credentials($request);
        if ($credentials === null) {
            return;
        }

        try {
            $this->failureLimiter->recordFailure(
                $credentials['client_id'],
                $request->getClientIp() ?? 'unknown',
                'token',
            );
        } catch (CacheException|\RedisException) {
            // The per-IP limiter already fails closed; do not mask the original 401.
        }
    }

    private function isTokenRequest(Request $request): bool
    {
        return $request->getMethod() === Request::METHOD_POST
            && $request->attributes->get('_route') === 'oauth2_token'
            && $request->getPathInfo() === '/token';
    }

    /**
     * @param array<string, string> $error
     * @param array<string, string> $headers
     */
    private function json(array $error, int $status, array $headers = []): JsonResponse
    {
        return new JsonResponse($error, $status, $headers + ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache']);
    }
}
