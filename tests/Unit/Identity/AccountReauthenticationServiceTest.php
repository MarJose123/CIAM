<?php

declare(strict_types=1);

namespace App\Tests\Unit\Identity;

use App\Entity\LocalAccount;
use App\Identity\AccountReauthenticationService;
use App\Identity\WebAuthnAuthentication;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;

final class AccountReauthenticationServiceTest extends TestCase
{
    private MockClock $clock;
    private UserPasswordHasherInterface $passwordHasher;
    private AccountReauthenticationService $reauthentication;

    protected function setUp(): void
    {
        $this->clock = new MockClock('2026-12-22 12:00:00 UTC');
        $this->passwordHasher = $this->createStub(UserPasswordHasherInterface::class);
        $this->reauthentication = new AccountReauthenticationService(
            $this->clock,
            $this->passwordHasher,
            $this->webAuthn(),
            AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS,
        );
    }

    public function testSessionExpiresAtExactlyTenMinutes(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();

        self::assertTrue($this->reauthentication->bindSuccessfulAuthentication($account, $session));
        self::assertTrue($this->reauthentication->isFresh($account, $session));
        self::assertSame($this->clock->now()->getTimestamp(), $this->state($session)['last_activity']);

        $this->clock->modify('+9 minutes 59 seconds');
        self::assertTrue($this->reauthentication->isFresh($account, $session));

        $this->clock->modify('+1 second');
        self::assertFalse($this->reauthentication->isFresh($account, $session));
    }

    public function testSuccessfulLoginIsNotAnExplicitSensitiveStepUp(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();

        self::assertTrue($this->reauthentication->bindSuccessfulAuthentication($account, $session));
        self::assertTrue($this->reauthentication->hasFreshSensitiveStepUp($account, $session));
        self::assertFalse($this->reauthentication->hasExplicitSensitiveStepUp($account, $session));
    }

    public function testRemainingIdleSecondsCountsDownWithoutMutatingSessionState(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();
        self::assertTrue($this->reauthentication->bindSuccessfulAuthentication($account, $session));
        $state = $session->get(AccountReauthenticationService::SESSION_KEY);
        self::assertIsArray($state);
        self::assertSame(600, $this->reauthentication->remainingIdleSeconds($account, $session));

        $this->clock->modify('+9 minutes 59 seconds');
        self::assertSame(1, $this->reauthentication->remainingIdleSeconds($account, $session));
        self::assertSame($state, $session->get(AccountReauthenticationService::SESSION_KEY));

        $this->clock->modify('+1 second');
        self::assertSame(0, $this->reauthentication->remainingIdleSeconds($account, $session));
        self::assertSame($state, $session->get(AccountReauthenticationService::SESSION_KEY));
    }

    public function testRemainingIdleSecondsReturnsZeroForMissingOrCorruptBinding(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();

        self::assertSame(0, $this->reauthentication->remainingIdleSeconds($account, $session));
        self::assertFalse($session->has(AccountReauthenticationService::SESSION_KEY));

        $session->set(AccountReauthenticationService::SESSION_KEY, [
            'account_id' => 41,
            'security_version' => 3,
            'last_activity' => $this->clock->now()->getTimestamp(),
        ]);
        $state = $session->get(AccountReauthenticationService::SESSION_KEY);

        self::assertSame(0, $this->reauthentication->remainingIdleSeconds($account, $session));
        self::assertSame($state, $session->get(AccountReauthenticationService::SESSION_KEY));
    }

    public function testMissingMalformedOrAccountMismatchedBindingCannotCaptureNavigationActivity(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();

        self::assertFalse($this->reauthentication->isFresh($account, $session));
        self::assertNull($this->reauthentication->captureNavigationActivity($account, $session));

        $session->set(AccountReauthenticationService::SESSION_KEY, [
            'account_id' => 41,
            'security_version' => 3,
            'reauthenticated_at' => $this->clock->now()->getTimestamp(),
            'last_activity' => null,
        ]);

        self::assertFalse($this->reauthentication->isFresh($account, $session));
        self::assertNull($this->reauthentication->captureNavigationActivity($account, $session));

        $session->set(AccountReauthenticationService::SESSION_KEY, [
            'account_id' => 42,
            'security_version' => 3,
            'reauthenticated_at' => $this->clock->now()->getTimestamp(),
            'last_activity' => $this->clock->now()->getTimestamp(),
        ]);

        self::assertFalse($this->reauthentication->isFresh($account, $session));
        self::assertNull($this->reauthentication->captureNavigationActivity($account, $session));
    }

    public function testActivityRequiresTheSameAccountAndSecurityVersion(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();
        $this->reauthentication->bindSuccessfulAuthentication($account, $session);
        $this->clock->modify('+30 seconds');
        $activity = $this->reauthentication->captureNavigationActivity($account, $session);
        self::assertIsArray($activity);

        self::assertFalse($this->reauthentication->recordNavigationActivity($this->account(42, 3), $session, $activity));
        self::assertFalse($this->reauthentication->recordNavigationActivity($this->account(41, 4), $session, $activity));
        self::assertFalse($this->reauthentication->recordActivity($this->account(42, 3), $session));
        self::assertFalse($this->reauthentication->recordActivity($this->account(41, 4), $session));
        self::assertTrue($this->reauthentication->recordActivity($account, $session));

        $state = $session->get(AccountReauthenticationService::SESSION_KEY);
        self::assertIsArray($state);
        self::assertSame($this->clock->now()->getTimestamp(), $state['last_activity']);
    }

    public function testCapturedNavigationActivityIsRecordedOnlyOnceAndCannotMoveBackwards(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();
        $this->reauthentication->bindSuccessfulAuthentication($account, $session);
        $initialActivity = $this->state($session)['last_activity'];
        $this->clock->modify('+1 second');

        $initial = $this->reauthentication->captureNavigationActivity($account, $session);
        self::assertIsArray($initial);
        self::assertSame($initialActivity, $this->state($session)['last_activity']);
        self::assertTrue($this->reauthentication->recordNavigationActivity($account, $session, $initial));
        self::assertFalse($this->reauthentication->recordNavigationActivity($account, $session, $initial));

        $this->clock->modify('+30 seconds');
        $olderRequest = $this->reauthentication->captureNavigationActivity($account, $session);
        self::assertIsArray($olderRequest);
        $this->clock->modify('+30 seconds');
        $laterRequest = $this->reauthentication->captureNavigationActivity($account, $session);
        self::assertIsArray($laterRequest);

        self::assertTrue($this->reauthentication->recordNavigationActivity($account, $session, $laterRequest));
        self::assertFalse($this->reauthentication->recordNavigationActivity($account, $session, $olderRequest));
        self::assertSame($laterRequest['timestamp'], $this->state($session)['last_activity']);
    }

    public function testSuccessfulPasswordStepUpRotatesAndBindsTheSession(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();
        $session->start();
        $oldSessionId = $session->getId();
        $passwordHasher = $this->createMock(UserPasswordHasherInterface::class);
        $passwordHasher
            ->expects(self::once())
            ->method('isPasswordValid')
            ->with($account, 'correct-password')
            ->willReturn(true);
        $reauthentication = new AccountReauthenticationService(
            $this->clock,
            $passwordHasher,
            $this->webAuthn(),
            AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS,
        );

        self::assertTrue($reauthentication->completePasswordStepUp($account, 'correct-password', $session));
        self::assertNotSame($oldSessionId, $session->getId());

        $state = $session->get(AccountReauthenticationService::SESSION_KEY);
        self::assertIsArray($state);
        self::assertSame(41, $state['account_id']);
        self::assertSame(3, $state['security_version']);
        self::assertSame($this->clock->now()->getTimestamp(), $state['reauthenticated_at']);
        self::assertSame($this->clock->now()->getTimestamp(), $state['last_activity']);
        self::assertSame($this->clock->now()->getTimestamp(), $state['step_up_at']);
        self::assertTrue($reauthentication->hasExplicitSensitiveStepUp($account, $session));
    }

    public function testExplicitSensitiveStepUpExpiresAtTheConfiguredBoundary(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();
        $session->start();
        $passwordHasher = $this->createStub(UserPasswordHasherInterface::class);
        $passwordHasher->method('isPasswordValid')->willReturn(true);
        $reauthentication = new AccountReauthenticationService(
            $this->clock,
            $passwordHasher,
            $this->webAuthn(),
            AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS,
        );

        self::assertTrue($reauthentication->completePasswordStepUp($account, 'correct-password', $session));
        self::assertSame(10800, AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS);

        $this->clock->modify('+10799 seconds');
        self::assertTrue($reauthentication->hasExplicitSensitiveStepUp($account, $session));

        $this->clock->modify('+1 second');
        self::assertFalse($reauthentication->hasExplicitSensitiveStepUp($account, $session));
    }

    public function testIdleConfirmationDoesNotCreateOrResetAnExplicitStepUp(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();
        $session->start();
        $passwordHasher = $this->createStub(UserPasswordHasherInterface::class);
        $passwordHasher->method('isPasswordValid')->willReturn(true);
        $reauthentication = new AccountReauthenticationService(
            $this->clock,
            $passwordHasher,
            $this->webAuthn(),
            AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS,
        );
        self::assertTrue($reauthentication->bindSuccessfulAuthentication($account, $session));

        $this->clock->modify('+10 minutes');
        self::assertTrue($reauthentication->completePasswordStepUp(
            $account,
            'correct-password',
            $session,
            explicitStepUp: false,
        ));
        self::assertFalse($reauthentication->hasExplicitSensitiveStepUp($account, $session));

        self::assertTrue($reauthentication->completePasswordStepUp($account, 'correct-password', $session));
        $stepUpAt = $this->state($session)['step_up_at'] ?? null;
        self::assertIsInt($stepUpAt);
        $this->clock->modify('+10 minutes');
        self::assertTrue($reauthentication->completePasswordStepUp(
            $account,
            'correct-password',
            $session,
            explicitStepUp: false,
        ));

        self::assertSame($stepUpAt, $this->state($session)['step_up_at'] ?? null);
        self::assertTrue($reauthentication->hasExplicitSensitiveStepUp($account, $session));
    }

    public function testSuccessfulWebAuthnStepUpBindsAnExplicitFreshSession(): void
    {
        $account = $this->createStub(LocalAccount::class);
        $account->method('getId')->willReturn(41);
        $account->method('getSecurityVersion')->willReturn(3);
        $account->method('getPassword')->willReturn('password-hash');
        $account->method('isActive')->willReturn(true);
        $session = $this->session();
        $session->start();
        $webAuthn = $this->createMock(WebAuthnAuthentication::class);
        $webAuthn->expects(self::once())->method('isConfigured')->willReturn(true);
        $webAuthn->expects(self::once())->method('hasCredentials')->with($account)->willReturn(true);
        $webAuthn->expects(self::once())
            ->method('verifyAssertion')
            ->with($account, '{"credential":"valid"}')
            ->willReturn(true);
        $reauthentication = new AccountReauthenticationService(
            $this->clock,
            $this->passwordHasher,
            $webAuthn,
            AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS,
        );

        self::assertTrue($reauthentication->completeWebAuthnStepUp($account, '{"credential":"valid"}', $session));
        self::assertTrue($reauthentication->hasExplicitSensitiveStepUp($account, $session));
    }

    public function testFailedPasswordDoesNotRotateOrRefreshTheSession(): void
    {
        $account = $this->account(41, 3);
        $session = $this->session();
        $session->start();
        $this->reauthentication->bindSuccessfulAuthentication($account, $session);
        $oldSessionId = $session->getId();
        $oldActivity = $session->get(AccountReauthenticationService::SESSION_KEY);
        $this->clock->modify('+10 minutes');
        $passwordHasher = $this->createMock(UserPasswordHasherInterface::class);
        $passwordHasher
            ->expects(self::once())
            ->method('isPasswordValid')
            ->with($account, 'wrong-password')
            ->willReturn(false);
        $reauthentication = new AccountReauthenticationService(
            $this->clock,
            $passwordHasher,
            $this->webAuthn(),
            AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS,
        );

        self::assertFalse($reauthentication->completePasswordStepUp($account, 'wrong-password', $session));
        self::assertSame($oldSessionId, $session->getId());
        self::assertSame($oldActivity, $session->get(AccountReauthenticationService::SESSION_KEY));
    }

    public function testRedirectTargetsAreLocalAndLimitedToProtectedGetPaths(): void
    {
        self::assertSame('/account?section=security', $this->reauthentication->safeReturnPath('/account?section=security'));
        self::assertSame('/admin/accounts', $this->reauthentication->safeReturnPath('https://attacker.example/admin/accounts'));
        self::assertSame('/account', $this->reauthentication->safeReturnPath('/account/reauthenticate'));
        self::assertSame('/account', $this->reauthentication->safeReturnPath('//attacker.example/path'));
    }

    private function account(int $id, int $securityVersion): LocalAccount
    {
        $account = $this->createStub(LocalAccount::class);
        $account->method('getId')->willReturn($id);
        $account->method('getSecurityVersion')->willReturn($securityVersion);
        $account->method('getPassword')->willReturn('password-hash');

        return $account;
    }

    private function session(): Session
    {
        return new Session(new MockArraySessionStorage());
    }

    private function webAuthN(): WebAuthnAuthentication
    {
        return $this->createStub(WebAuthnAuthentication::class);
    }

    /** @return array{account_id: int, security_version: int, reauthenticated_at: int, last_activity: int, step_up_at?: int} */
    private function state(Session $session): array
    {
        $state = $session->get(AccountReauthenticationService::SESSION_KEY);
        self::assertIsArray($state);
        self::assertIsInt($state['account_id'] ?? null);
        self::assertIsInt($state['security_version'] ?? null);
        self::assertIsInt($state['reauthenticated_at'] ?? null);
        self::assertIsInt($state['last_activity'] ?? null);

        self::assertTrue(!array_key_exists('step_up_at', $state) || is_int($state['step_up_at']));

        /* @var array{account_id: int, security_version: int, reauthenticated_at: int, last_activity: int, step_up_at?: int} $state */
        return $state;
    }
}
