<?php

declare(strict_types=1);

namespace App\Tests\Unit\Security;

use App\EventSubscriber\SecurityHeadersSubscriber;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

final class SecurityHeadersSubscriberTest extends TestCase
{
    public function testProductionRedirectsInsecureRequestsToHttps(): void
    {
        $kernel = $this->createStub(HttpKernelInterface::class);
        $request = Request::create('http://localhost/signin?next=%2Faccount');
        $event = new RequestEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST);

        (new SecurityHeadersSubscriber('prod'))->requireHttps($event);

        $response = $event->getResponse();
        self::assertInstanceOf(Response::class, $response);
        self::assertSame(Response::HTTP_PERMANENTLY_REDIRECT, $response->getStatusCode());
        self::assertSame('https://localhost/signin?next=%2Faccount', $response->headers->get('Location'));
    }

    public function testHstsIsSetOnlyForSecureProductionResponses(): void
    {
        $productionSecure = $this->response('prod', Request::create('https://localhost/'));
        self::assertSame('max-age=31536000', $productionSecure->headers->get('Strict-Transport-Security'));

        $productionInsecure = $this->response('prod', Request::create('http://localhost/'));
        self::assertNull($productionInsecure->headers->get('Strict-Transport-Security'));

        $developmentSecure = $this->response('dev', Request::create('https://localhost/'));
        self::assertNull($developmentSecure->headers->get('Strict-Transport-Security'));
    }

    public function testContentSecurityPolicyAllowsTurboProgressBarStylesheetHashWithoutInlineStyles(): void
    {
        $response = $this->response('dev', Request::create('https://localhost/'));
        $contentSecurityPolicy = $response->headers->get('Content-Security-Policy', '');
        self::assertIsString($contentSecurityPolicy);

        self::assertStringContainsString(
            "style-src 'self' 'sha256-WAyOw4V+FqDc35lQPyRADLBWbuNK8ahvYEaQIYF1+Ps=';",
            $contentSecurityPolicy,
        );
        self::assertStringNotContainsString('unsafe-inline', $contentSecurityPolicy);
    }

    private function response(string $environment, Request $request): Response
    {
        $kernel = $this->createStub(HttpKernelInterface::class);
        $response = new Response();
        $event = new ResponseEvent($kernel, $request, HttpKernelInterface::MAIN_REQUEST, $response);

        (new SecurityHeadersSubscriber($environment))->addSecurityHeaders($event);

        return $event->getResponse();
    }
}
