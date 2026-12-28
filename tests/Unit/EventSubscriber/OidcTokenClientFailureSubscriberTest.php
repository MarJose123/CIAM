<?php

declare(strict_types=1);

namespace App\Tests\Unit\EventSubscriber;

use App\EventSubscriber\OidcTokenClientFailureSubscriber;
use App\Oidc\OAuthClientAuthenticator;
use App\Oidc\OAuthClientFailureLimiter;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactory;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;

final class OidcTokenClientFailureSubscriberTest extends TestCase
{
    public function testRepeatedInvalidClientResponsesLockTheClientOnTokenEndpoint(): void
    {
        $subscriber = $this->subscriber(2);

        for ($i = 0; $i < 2; ++$i) {
            $request = $this->tokenRequest('victim');
            $subscriber->blockLockedClient($this->requestEvent($request));
            $subscriber->recordFailedClient($this->responseEvent($request, new JsonResponse(['error' => 'invalid_client'], 401)));
        }

        $request = $this->tokenRequest('victim');
        $event = $this->requestEvent($request);
        $subscriber->blockLockedClient($event);

        $response = $event->getResponse();
        self::assertNotNull($response);
        self::assertSame(429, $response->getStatusCode());
        self::assertSame(['error' => 'rate_limited'], json_decode((string) $response->getContent(), true, flags: JSON_THROW_ON_ERROR));
        self::assertMatchesRegularExpression('/\A[1-9][0-9]*\z/D', (string) $response->headers->get('Retry-After'));

        $otherEvent = $this->requestEvent($this->tokenRequest('other'));
        $subscriber->blockLockedClient($otherEvent);
        self::assertNull($otherEvent->getResponse());
    }

    public function testSuccessfulAndNonTokenResponsesAreNotCounted(): void
    {
        $subscriber = $this->subscriber(1);

        $request = $this->tokenRequest('client');
        $subscriber->recordFailedClient($this->responseEvent($request, new JsonResponse(['access_token' => 'x'], 200)));

        $other = Request::create('/revoke', 'POST', ['client_id' => 'client']);
        $other->attributes->set('_route', 'oidc_revoke');
        $subscriber->recordFailedClient($this->responseEvent($other, new JsonResponse(['error' => 'invalid_client'], 401)));

        $event = $this->requestEvent($this->tokenRequest('client'));
        $subscriber->blockLockedClient($event);
        self::assertNull($event->getResponse());
    }

    private function subscriber(int $limit): OidcTokenClientFailureSubscriber
    {
        $authenticator = new OAuthClientAuthenticator(
            $this->createStub(ClientManagerInterface::class),
            $this->createStub(ClientRepositoryInterface::class),
            $this->createStub(PasswordHasherInterface::class),
        );
        $limiter = new OAuthClientFailureLimiter(new RateLimiterFactory(
            ['id' => 'test', 'policy' => 'fixed_window', 'limit' => $limit, 'interval' => '15 minutes'],
            new InMemoryStorage(),
        ));

        return new OidcTokenClientFailureSubscriber($authenticator, $limiter);
    }

    private function tokenRequest(string $clientId): Request
    {
        $request = Request::create('/token', 'POST', ['grant_type' => 'client_credentials'], [], [], [
            'HTTP_AUTHORIZATION' => 'Basic '.base64_encode($clientId.':wrong'),
        ]);
        $request->attributes->set('_route', 'oauth2_token');

        return $request;
    }

    private function requestEvent(Request $request): RequestEvent
    {
        return new RequestEvent($this->createStub(\Symfony\Component\HttpKernel\KernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST);
    }

    private function responseEvent(Request $request, Response $response): ResponseEvent
    {
        return new ResponseEvent($this->createStub(\Symfony\Component\HttpKernel\KernelInterface::class), $request, HttpKernelInterface::MAIN_REQUEST, $response);
    }
}
