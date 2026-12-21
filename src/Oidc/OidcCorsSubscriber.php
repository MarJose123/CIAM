<?php

declare(strict_types=1);

namespace App\Oidc;

use InvalidArgumentException;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

final readonly class OidcCorsSubscriber implements EventSubscriberInterface
{
    private const ENDPOINTS = [
        '/.well-known/openid-configuration' => ['GET', 'OPTIONS'],
        '/.well-known/jwks.json' => ['GET', 'OPTIONS'],
        '/token' => ['POST', 'OPTIONS'],
        '/userinfo' => ['GET', 'POST', 'OPTIONS'],
    ];

    private const ALLOWED_HEADERS = ['authorization', 'content-type'];

    /** @var list<string> */
    private array $allowedOrigins;

    public function __construct(string $allowedOriginsJson)
    {
        $allowedOrigins = json_decode($allowedOriginsJson, true, flags: JSON_THROW_ON_ERROR);
        if (!is_array($allowedOrigins) || !array_is_list($allowedOrigins)) {
            throw new InvalidArgumentException('OIDC_CORS_ORIGINS must be a JSON list of origins.');
        }

        foreach ($allowedOrigins as $origin) {
            if (!is_string($origin) || $origin === '' || $this->normalizeOrigin($origin) !== $origin) {
                throw new InvalidArgumentException('OIDC_CORS_ORIGINS must contain canonical HTTP(S) origins without paths.');
            }
        }

        $this->allowedOrigins = array_values(array_unique($allowedOrigins));
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => ['onRequest', 100],
            KernelEvents::RESPONSE => ['onResponse', -10],
        ];
    }

    public function onRequest(RequestEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$request->isMethod('OPTIONS')) {
            return;
        }

        $allowedMethods = self::ENDPOINTS[$request->getPathInfo()] ?? null;
        $origin = $this->allowedOrigin($request);
        $requestedMethod = strtoupper($request->headers->get('Access-Control-Request-Method') ?? '');
        if ($allowedMethods === null || $origin === null || !in_array($requestedMethod, $allowedMethods, true)) {
            return;
        }

        $requestedHeaders = array_filter(array_map(
            static fn (string $header): string => strtolower(trim($header)),
            explode(',', $request->headers->get('Access-Control-Request-Headers') ?? ''),
        ));
        if (array_diff($requestedHeaders, self::ALLOWED_HEADERS) !== []) {
            return;
        }

        $response = new Response('', Response::HTTP_NO_CONTENT);
        $this->addHeaders($response, $origin, $allowedMethods);
        $event->setResponse($response);
    }

    public function onResponse(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $request = $event->getRequest();
        $allowedMethods = self::ENDPOINTS[$request->getPathInfo()] ?? null;
        $origin = $this->allowedOrigin($request);
        if ($allowedMethods === null || $origin === null) {
            return;
        }

        $this->addHeaders($event->getResponse(), $origin, $allowedMethods);
    }

    private function allowedOrigin(Request $request): ?string
    {
        $origin = $request->headers->get('Origin');

        return $origin !== null && in_array($origin, $this->allowedOrigins, true) ? $origin : null;
    }

    private function normalizeOrigin(string $origin): string
    {
        $parts = parse_url($origin);
        if (
            !is_array($parts)
            || !in_array($parts['scheme'] ?? null, ['http', 'https'], true)
            || !is_string($parts['host'] ?? null)
            || $parts['host'] === ''
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['path'])
            || isset($parts['query'])
            || isset($parts['fragment'])
        ) {
            return '';
        }

        $port = $parts['port'] ?? null;

        return strtolower($parts['scheme']).'://'.strtolower($parts['host']).($port === null ? '' : ':'.$port);
    }

    /** @param list<string> $methods */
    private function addHeaders(Response $response, string $origin, array $methods): void
    {
        $response->headers->set('Access-Control-Allow-Origin', $origin);
        $response->headers->set('Access-Control-Allow-Methods', implode(', ', array_diff($methods, ['OPTIONS'])));
        $response->headers->set('Access-Control-Allow-Headers', 'Authorization, Content-Type');
        $response->headers->set('Access-Control-Max-Age', '600');
        $response->setVary('Origin', false);
    }
}