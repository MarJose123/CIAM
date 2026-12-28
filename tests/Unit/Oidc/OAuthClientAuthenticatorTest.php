<?php

declare(strict_types=1);

namespace App\Tests\Unit\Oidc;

use App\Oidc\OAuthClientAuthenticator;
use League\Bundle\OAuth2ServerBundle\Manager\ClientManagerInterface;
use League\Bundle\OAuth2ServerBundle\Model\ClientInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\PasswordHasher\PasswordHasherInterface;

final class OAuthClientAuthenticatorTest extends TestCase
{
    public function testUnknownClientWithSecretStillPerformsHashVerification(): void
    {
        $clients = $this->createMock(ClientManagerInterface::class);
        $clients->method('find')->willReturn(null);
        $repository = $this->createMock(ClientRepositoryInterface::class);
        $repository->expects(self::never())->method('validateClient');
        $hasher = $this->createMock(PasswordHasherInterface::class);
        $hasher->expects(self::once())->method('hash')->willReturn('dummy-hash');
        $hasher->expects(self::exactly(2))->method('verify')->with('dummy-hash', 'secret')->willReturn(false);

        $authenticator = new OAuthClientAuthenticator($clients, $repository, $hasher);

        self::assertFalse($authenticator->authenticate('missing', 'secret'));
        self::assertFalse($authenticator->authenticate('missing', 'secret'));
    }

    public function testInactiveClientIsRejectedWithoutValidatingSecret(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->method('isActive')->willReturn(false);
        $clients = $this->createMock(ClientManagerInterface::class);
        $clients->method('find')->willReturn($client);
        $repository = $this->createMock(ClientRepositoryInterface::class);
        $repository->expects(self::never())->method('validateClient');
        $hasher = $this->createStub(PasswordHasherInterface::class);

        self::assertFalse((new OAuthClientAuthenticator($clients, $repository, $hasher))->authenticate('inactive', 'secret'));
    }

    public function testConfidentialClientRequiresValidSecret(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->method('isActive')->willReturn(true);
        $client->method('isConfidential')->willReturn(true);
        $clients = $this->createMock(ClientManagerInterface::class);
        $clients->method('find')->willReturn($client);
        $repository = $this->createMock(ClientRepositoryInterface::class);
        $repository->expects(self::once())->method('validateClient')->with('app', 'good', null)->willReturn(true);
        $authenticator = new OAuthClientAuthenticator($clients, $repository, $this->createStub(PasswordHasherInterface::class));

        self::assertFalse($authenticator->authenticate('app', null));
        self::assertFalse($authenticator->authenticate('app', ''));
        self::assertTrue($authenticator->authenticate('app', 'good'));
    }

    public function testPublicClientMustNotSendSecret(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $client->method('isActive')->willReturn(true);
        $client->method('isConfidential')->willReturn(false);
        $clients = $this->createMock(ClientManagerInterface::class);
        $clients->method('find')->willReturn($client);
        $authenticator = new OAuthClientAuthenticator(
            $clients,
            $this->createStub(ClientRepositoryInterface::class),
            $this->createStub(PasswordHasherInterface::class),
        );

        self::assertTrue($authenticator->authenticate('public', null));
        self::assertFalse($authenticator->authenticate('public', 'secret'));
    }

    public function testCredentialParsing(): void
    {
        $authenticator = new OAuthClientAuthenticator(
            $this->createStub(ClientManagerInterface::class),
            $this->createStub(ClientRepositoryInterface::class),
            $this->createStub(PasswordHasherInterface::class),
        );

        $basic = Request::create('/token', 'POST', [], [], [], ['HTTP_AUTHORIZATION' => 'Basic '.base64_encode('app:s%3Acret')]);
        self::assertSame(['client_id' => 'app', 'client_secret' => 's:cret'], $authenticator->credentials($basic));

        $post = Request::create('/token', 'POST', ['client_id' => 'app', 'client_secret' => 'x']);
        self::assertSame(['client_id' => 'app', 'client_secret' => 'x'], $authenticator->credentials($post));

        $publicPost = Request::create('/token', 'POST', ['client_id' => 'app']);
        self::assertSame(['client_id' => 'app', 'client_secret' => null], $authenticator->credentials($publicPost));

        $both = Request::create('/token', 'POST', ['client_secret' => 'x'], [], [], ['HTTP_AUTHORIZATION' => 'Basic '.base64_encode('app:x')]);
        self::assertNull($authenticator->credentials($both));

        $mismatch = Request::create('/token', 'POST', ['client_id' => 'other'], [], [], ['HTTP_AUTHORIZATION' => 'Basic '.base64_encode('app:x')]);
        self::assertNull($authenticator->credentials($mismatch));

        self::assertNull($authenticator->credentials(Request::create('/token', 'POST')));
        self::assertNull($authenticator->credentials(Request::create('/token', 'POST', [], [], [], ['HTTP_AUTHORIZATION' => 'Bearer abc'])));
        self::assertNull($authenticator->credentials(Request::create('/token', 'POST', ['client_id' => ['a']])));
    }
}
