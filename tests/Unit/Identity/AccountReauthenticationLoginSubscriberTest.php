<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Entity\LocalAccount;
use App\EventSubscriber\AccountReauthenticationLoginSubscriber;
use App\Identity\AccountReauthenticationService;
use App\Identity\WebAuthnAuthentication;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\Authentication\Token\UsernamePasswordToken;
use Symfony\Component\Security\Http\Authenticator\AuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;

final class AccountReauthenticationLoginSubscriberTest extends TestCase
{
    public function testSocialLinkEventIsSkippedAndOrdinaryLoginEventBindsTheSession(): void
    {
        $account = $this->createStub(LocalAccount::class);
        $account->method('getId')->willReturn(41);
        $account->method('getSecurityVersion')->willReturn(3);
        $account->method('getUserIdentifier')->willReturn('reauth@example.test');

        $session = new Session(new MockArraySessionStorage());
        $request = Request::create('/account');
        $request->setSession($session);
        $clock = new MockClock('2026-12-22 12:00:00 UTC');
        $reauthentication = new AccountReauthenticationService(
            $clock,
            $this->createStub(UserPasswordHasherInterface::class),
            $this->createStub(WebAuthnAuthentication::class),
            AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS,
        );
        $subscriber = new AccountReauthenticationLoginSubscriber($reauthentication);

        $request->attributes->set('social_authentication_mode', 'link');
        $subscriber->onLoginSuccess($this->loginSuccessEvent($request, $account));

        self::assertFalse($session->has(AccountReauthenticationService::SESSION_KEY));

        $request->attributes->remove('social_authentication_mode');
        $subscriber->onLoginSuccess($this->loginSuccessEvent($request, $account));

        $state = $session->get(AccountReauthenticationService::SESSION_KEY);
        self::assertIsArray($state);
        self::assertSame(41, $state['account_id'] ?? null);
        self::assertSame(3, $state['security_version'] ?? null);
        self::assertSame($clock->now()->getTimestamp(), $state['reauthenticated_at'] ?? null);
        self::assertSame($clock->now()->getTimestamp(), $state['last_activity'] ?? null);
    }

    private function loginSuccessEvent(Request $request, LocalAccount $account): LoginSuccessEvent
    {
        return new LoginSuccessEvent(
            $this->createStub(AuthenticatorInterface::class),
            new SelfValidatingPassport(new UserBadge($account->getUserIdentifier())),
            new UsernamePasswordToken($account, 'main', ['ROLE_USER']),
            $request,
            null,
            'main',
        );
    }
}
