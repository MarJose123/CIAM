<?php

declare(strict_types=1);

namespace App\Tests\Unit\Security;

use App\Security\AppPasswordAuthenticator;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\HttpFoundation\Request;

final class AppPasswordAuthenticatorScopeTest extends KernelTestCase
{
    public function testAuthenticatorSupportsOnlyGetOnTheSelfProfileRoute(): void
    {
        self::bootKernel();
        $authenticator = static::getContainer()->get(AppPasswordAuthenticator::class);
        self::assertInstanceOf(AppPasswordAuthenticator::class, $authenticator);

        $get = Request::create('/api/identity/me', 'GET');
        $get->attributes->set('_route', 'identity_me');
        self::assertTrue($authenticator->supports($get));

        $post = Request::create('/api/identity/me', 'POST');
        $post->attributes->set('_route', 'identity_me');
        self::assertFalse($authenticator->supports($post));

        $otherGet = Request::create('/api/identity/profile', 'GET');
        $otherGet->attributes->set('_route', 'identity_profile');
        self::assertFalse($authenticator->supports($otherGet));
    }
}
