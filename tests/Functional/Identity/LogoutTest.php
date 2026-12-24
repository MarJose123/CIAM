<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

final class LogoutTest extends WebTestCase
{
    public function testLogoutIsPostOnlyAndRejectsInvalidCsrf(): void
    {
        $client = static::createClient();
        $client->request('GET', '/logout');
        self::assertResponseStatusCodeSame(405);

        $client->request('POST', '/logout', ['_csrf_token' => 'invalid']);
        self::assertResponseStatusCodeSame(403);
    }

    public function testLogoutAcceptsValidCsrfRedirectsAndInvalidatesSession(): void
    {
        $client = static::createClient();
        $session = $client->getSession();
        self::assertNotNull($session);
        $session->set('logout_test_marker', 'active');
        $session->save();

        $csrfTokens = static::getContainer()->get(CsrfTokenManagerInterface::class);
        self::assertInstanceOf(CsrfTokenManagerInterface::class, $csrfTokens);
        $requestStack = static::getContainer()->get('request_stack');
        self::assertInstanceOf(RequestStack::class, $requestStack);
        $request = Request::create('/');
        $request->setSession($session);
        $requestStack->push($request);
        $csrfToken = $csrfTokens->getToken('logout')->getValue();
        $requestStack->pop();
        $session->save();

        $client->request('POST', '/logout', [
            '_csrf_token' => $csrfToken,
        ]);

        self::assertResponseRedirects('/signin');

        $session = $client->getSession();
        self::assertNotNull($session);
        self::assertNull($session->get('logout_test_marker'));
    }
}
