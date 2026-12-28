<?php

declare(strict_types=1);

namespace App\EventSubscriber;

use App\Oidc\AtomicRedisOAuthEndpointRateLimiter;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final readonly class OidcOAuthEndpointRateLimitSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private AtomicRedisOAuthEndpointRateLimiter $rateLimiter,
    ) {
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['limitOAuthEndpoint', 10],
        ];
    }

    public function limitOAuthEndpoint(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();
        if ($request->getMethod() !== Request::METHOD_POST) {
            return;
        }

        $limiterName = match ([$request->attributes->get('_route'), $request->getPathInfo()]) {
            ['oauth2_token', '/token'] => 'token',
            ['oidc_revoke', '/revoke'] => 'revoke',
            default => null,
        };
        if ($limiterName === null) {
            return;
        }

        try {
            $retryAfter = $this->rateLimiter->admit($limiterName, $request->getClientIp() ?? 'unknown');
        } catch (\RedisException) {
            $event->setResponse($this->error('temporarily_unavailable', JsonResponse::HTTP_SERVICE_UNAVAILABLE));

            return;
        }

        if (null !== $retryAfter) {
            $event->setResponse($this->rateLimited($retryAfter));
        }
    }

    private function rateLimited(int $retryAfter): JsonResponse
    {
        return new JsonResponse(
            ['error' => 'rate_limited'],
            JsonResponse::HTTP_TOO_MANY_REQUESTS,
            $this->noStoreHeaders() + ['Retry-After' => (string) $retryAfter],
        );
    }

    private function error(string $error, int $status): JsonResponse
    {
        return new JsonResponse(['error' => $error], $status, $this->noStoreHeaders());
    }

    /** @return array<string, string> */
    private function noStoreHeaders(): array
    {
        return [
            'Cache-Control' => 'no-store',
            'Pragma' => 'no-cache',
        ];
    }
}
