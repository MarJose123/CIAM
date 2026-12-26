<?php

declare(strict_types=1);

namespace App\Tests\Functional\Identity;

use App\Entity\IdentityAuditEvent;
use App\Entity\IdentityRecoveryCode;
use App\Entity\LocalAccount;
use App\Identity\AccountReauthenticationService;
use App\Identity\AccountState;
use App\Identity\SecretCipher;
use App\Tests\Support\AuthenticatedAccountTestLogin;
use App\Tests\Support\OrganizationAccountFixture;
use App\Tests\Support\PostgreSqlDatabaseCleaner;
use Doctrine\ORM\EntityManagerInterface;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

final class AccountMfaRemovalTest extends WebTestCase
{
    use AuthenticatedAccountTestLogin;

    private const PASSWORD = 'a sufficiently long MFA removal password';

    private KernelBrowser $client;
    private EntityManagerInterface $entityManager;
    private MockClock $clock;
    private string $remoteAddress;

    protected function setUp(): void
    {
        parent::setUp();
        PostgreSqlDatabaseCleaner::clean();
        $this->client = static::createClient();
        $this->client->disableReboot();

        $kernel = self::$kernel;
        self::assertNotNull($kernel);
        PostgreSqlDatabaseCleaner::migrate($kernel);

        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->clock = $this->service(MockClock::class);
        $this->remoteAddress = sprintf('192.0.2.%d', random_int(10, 240));
        $this->client->setServerParameter('REMOTE_ADDR', $this->remoteAddress);
        $this->resetLimiter('limiter.identity_authentication_ip', $this->remoteAddress);
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
    }

    public function testMfaRemovalRequiresPostCsrfAndCurrentPasswordAndClearsCredentialsAndCodesOnce(): void
    {
        $account = $this->createEnabledMfaAccount();
        $encryptedSecret = $account->getTotpSecret();
        self::assertIsString($encryptedSecret);
        $this->loginUser($this->client, $account);
        $this->establishExplicitStepUp($account);

        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();
        self::assertSelectorExists('a[href="/account/mfa"]');

        $crawler = $this->client->request('GET', '/account/mfa');
        self::assertResponseIsSuccessful();
        self::assertStringContainsString('no-store', (string) $this->client->getResponse()->headers->get('Cache-Control'));
        self::assertSelectorExists('form[method="post"][action="/account/mfa/remove"]');
        self::assertSelectorExists('dialog#mfa-removal-confirm-dialog[aria-labelledby="mfa-removal-confirm-title"][aria-describedby="mfa-removal-confirm-description"]');
        $dialogClasses = $crawler->filter('dialog#mfa-removal-confirm-dialog')->attr('class');
        self::assertIsString($dialogClasses);
        self::assertStringContainsString('fixed left-1/2 top-1/2', $dialogClasses);
        self::assertSelectorExists('dialog#mfa-removal-confirm-dialog header h2#mfa-removal-confirm-title');
        self::assertSelectorExists('dialog#mfa-removal-confirm-dialog form[action="/account/mfa/remove"]');
        self::assertSelectorExists('input[name="current_password"][type="password"][required][maxlength="1024"]');
        self::assertSelectorExists('button[data-dialog-target="trigger"][aria-controls="mfa-removal-confirm-dialog"][aria-haspopup="dialog"]');
        self::assertSelectorExists('button[type="button"][data-action="click->dialog#close"]');
        $csrfToken = $crawler->filter('form[action="/account/mfa/remove"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);

        $this->client->request('GET', '/account/mfa/remove');
        self::assertResponseStatusCodeSame(Response::HTTP_METHOD_NOT_ALLOWED);
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);

        $this->client->request('POST', '/account/mfa/remove', ['_csrf_token' => 'invalid']);
        self::assertResponseStatusCodeSame(Response::HTTP_FORBIDDEN);
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);

        $this->client->request('POST', '/account/mfa/remove', ['_csrf_token' => $csrfToken]);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);

        $wrongPassword = 'incorrect password that must not be echoed';
        $this->client->request('POST', '/account/mfa/remove', [
            '_csrf_token' => $csrfToken,
            'current_password' => $wrongPassword,
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertStringNotContainsString($wrongPassword, (string) $this->client->getResponse()->getContent());
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);

        $overlongPassword = str_repeat('x', AccountReauthenticationService::MAX_PASSWORD_LENGTH + 1);
        $this->client->request('POST', '/account/mfa/remove', [
            '_csrf_token' => $csrfToken,
            'current_password' => $overlongPassword,
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertStringNotContainsString($overlongPassword, (string) $this->client->getResponse()->getContent());
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);

        $this->client->request('POST', '/account/mfa/remove', [
            '_csrf_token' => $csrfToken,
            'current_password' => self::PASSWORD,
        ]);
        self::assertResponseRedirects('/account/mfa', Response::HTTP_SEE_OTHER);
        $this->assertMfaState($account, null, false, null, 0, 1);
        $crawler = $this->client->followRedirect();
        self::assertResponseIsSuccessful();
        self::assertCount(1, $crawler->filter('div[class~="md:overflow-y-auto"] > [data-flash="status"][role="status"]'));
        self::assertCount(0, $crawler->filter('main > [data-flash="status"]'));
        self::assertSelectorTextContains('[data-flash="status"] [data-slot="alert-description"]', 'Multi-factor authentication has been removed.');

        $this->resetLimiter('limiter.identity_mfa', (string) $account->getId());
        $this->client->request('POST', '/account/mfa/remove', [
            '_csrf_token' => $csrfToken,
            'current_password' => self::PASSWORD,
        ]);
        self::assertResponseRedirects('/account/mfa', Response::HTTP_SEE_OTHER);
        $this->assertMfaState($account, null, false, null, 0, 1);
    }

    public function testCurrentPasswordRemovesMfaAfterExplicitStepUpExpiresDespiteOrdinaryReauthentication(): void
    {
        $account = $this->createEnabledMfaAccount();
        $encryptedSecret = $account->getTotpSecret();
        self::assertIsString($encryptedSecret);
        $this->loginUser($this->client, $account);
        $this->establishExplicitStepUp($account);

        $crawler = $this->client->request('GET', '/account/mfa');
        $csrfToken = $crawler->filter('form[action="/account/mfa/remove"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->clock->modify('+'.(AccountReauthenticationService::SENSITIVE_STEP_UP_SECONDS + 1).' seconds');
        $this->client->request('GET', '/account/profile');
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        $crawler = $this->client->followRedirect();
        $reauthCsrfToken = $crawler->filterXPath('//form[.//input[@name="password"]]//input[@name="_csrf_token"]')->attr('value');
        self::assertIsString($reauthCsrfToken);

        $this->client->request('POST', '/account/reauthenticate', [
            'password' => self::PASSWORD,
            '_csrf_token' => $reauthCsrfToken,
        ]);
        self::assertResponseRedirects('/account/profile', Response::HTTP_SEE_OTHER);
        $this->client->followRedirect();
        $reauthentication = $this->service(AccountReauthenticationService::class);
        $session = $this->client->getRequest()->getSession();
        self::assertTrue($reauthentication->hasFreshSensitiveStepUp($account, $session));
        self::assertFalse($reauthentication->hasExplicitSensitiveStepUp($account, $session));

        $this->client->request('POST', '/account/mfa/remove', ['_csrf_token' => $csrfToken]);
        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        self::assertFalse($reauthentication->hasExplicitSensitiveStepUp($account, $this->client->getRequest()->getSession()));
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);

        $this->client->request('POST', '/account/mfa/remove', [
            '_csrf_token' => $csrfToken,
            'current_password' => self::PASSWORD,
        ]);

        self::assertResponseRedirects('/account/mfa', Response::HTTP_SEE_OTHER);
        self::assertFalse($reauthentication->hasExplicitSensitiveStepUp($account, $this->client->getRequest()->getSession()));
        $this->assertMfaState($account, null, false, null, 0, 1);
    }

    public function testMfaRemovalPasswordAttemptsAreLimitedByAccountAndIp(): void
    {
        $account = $this->createEnabledMfaAccount();
        $encryptedSecret = $account->getTotpSecret();
        self::assertIsString($encryptedSecret);
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->loginUser($this->client, $account);
        $this->establishExplicitStepUp($account);

        $crawler = $this->client->request('GET', '/account/mfa');
        $csrfToken = $crawler->filter('form[action="/account/mfa/remove"] input[name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);
        $this->resetLimiter('limiter.identity_mfa', (string) $accountId);

        for ($attempt = 0; $attempt < 5; ++$attempt) {
            $this->client->request('POST', '/account/mfa/remove', [
                '_csrf_token' => $csrfToken,
                'current_password' => 'incorrect password',
            ]);
            self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        $this->client->request('POST', '/account/mfa/remove', [
            '_csrf_token' => $csrfToken,
            'current_password' => 'incorrect password that must not be echoed',
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_TOO_MANY_REQUESTS);
        self::assertMatchesRegularExpression('/\A[1-9]\d*\z/', (string) $this->client->getResponse()->headers->get('Retry-After'));
        self::assertStringNotContainsString('incorrect password that must not be echoed', (string) $this->client->getResponse()->getContent());
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);

        $this->resetLimiter('limiter.identity_mfa', (string) $accountId);
        $this->resetLimiter('limiter.identity_authentication_ip', $this->remoteAddress);
        $ipLimiter = static::getContainer()->get('limiter.identity_authentication_ip');
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $ipLimiter);
        $attempts = 0;
        do {
            $ipLimit = $ipLimiter->create($this->remoteAddress)->consume();
            ++$attempts;
        } while ($ipLimit->isAccepted() && $attempts < 1000);
        self::assertFalse($ipLimit->isAccepted());

        $this->client->request('POST', '/account/mfa/remove', [
            '_csrf_token' => $csrfToken,
            'current_password' => self::PASSWORD,
        ]);
        self::assertResponseStatusCodeSame(Response::HTTP_TOO_MANY_REQUESTS);
        self::assertMatchesRegularExpression('/\A[1-9]\d*\z/', (string) $this->client->getResponse()->headers->get('Retry-After'));
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);
    }

    public function testMfaRemovalFailsClosedWhenAccountHasNoLocalPassword(): void
    {
        $account = $this->createEnabledMfaAccount();
        $encryptedSecret = $account->getTotpSecret();
        self::assertIsString($encryptedSecret);
        $account->setPasswordHash(null);
        $this->entityManager->flush();
        $this->loginUser($this->client, $account);
        $this->client->request('GET', '/account/profile');
        self::assertResponseIsSuccessful();

        $this->client->request('POST', '/account/mfa/remove', [
            '_csrf_token' => $this->csrfToken('mfa_remove'),
            'current_password' => self::PASSWORD,
        ]);

        self::assertResponseStatusCodeSame(Response::HTTP_UNPROCESSABLE_ENTITY);
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);
    }

    public function testMfaRemovalRequiresAnAuthenticatedAccount(): void
    {
        $account = $this->createEnabledMfaAccount();
        $encryptedSecret = $account->getTotpSecret();
        self::assertIsString($encryptedSecret);

        $this->client->request('POST', '/account/mfa/remove');

        self::assertResponseRedirects('/signin');
        $this->assertMfaState($account, $encryptedSecret, true, 12345, 3, 0);
    }

    private function createEnabledMfaAccount(): LocalAccount
    {
        $account = new LocalAccount(sprintf('mfa-removal-%s@example.test', bin2hex(random_bytes(6))));
        OrganizationAccountFixture::assignToDefault($this->entityManager, $account);
        $account->setWorkflowState(AccountState::Active->value);
        $account->markPrimaryEmailVerified($this->clock->now());
        $account->setPasswordHash($this->service(UserPasswordHasherInterface::class)->hashPassword($account, self::PASSWORD));
        $secret = TOTP::create(clock: $this->service(ClockInterface::class))->getSecret();
        $account->setTotpSecret($this->service(SecretCipher::class)->encrypt($secret));
        $account->setTotpEnabled(true);
        $account->setLastTotpTimeStep(12345);
        $this->entityManager->persist($account);

        for ($index = 0; $index < 3; ++$index) {
            $code = strtoupper(bin2hex(random_bytes(16)));
            $this->entityManager->persist(new IdentityRecoveryCode(
                $account,
                hash('sha256', strtolower($code)),
                $this->clock->now(),
            ));
        }

        $this->entityManager->flush();

        return $account;
    }

    private function assertMfaState(
        LocalAccount $account,
        ?string $expectedSecret,
        bool $expectedEnabled,
        ?int $expectedTimeStep,
        int $expectedRecoveryCodes,
        int $expectedRemovalAudits,
    ): void {
        $accountId = $account->getId();
        self::assertNotNull($accountId);
        $this->entityManager = $this->service(EntityManagerInterface::class);
        $this->entityManager->clear();
        $account = $this->entityManager->getRepository(LocalAccount::class)->find($accountId);
        self::assertInstanceOf(LocalAccount::class, $account);
        self::assertSame($expectedSecret, $account->getTotpSecret());
        self::assertSame($expectedEnabled, $account->isTotpEnabled());
        self::assertSame($expectedTimeStep, $account->getLastTotpTimeStep());
        self::assertSame(
            $expectedRecoveryCodes,
            $this->entityManager->getRepository(IdentityRecoveryCode::class)->count(['account' => $account]),
        );
        self::assertSame(
            $expectedRemovalAudits,
            $this->entityManager->getRepository(IdentityAuditEvent::class)->count([
                'account' => $account,
                'eventType' => 'account.mfa_disabled',
            ]),
        );
    }

    private function establishExplicitStepUp(LocalAccount $account): void
    {
        $this->client->request('GET', '/account/mfa');
        self::assertResponseRedirects('/account/reauthenticate', Response::HTTP_SEE_OTHER);
        $crawler = $this->client->followRedirect();
        $csrfToken = $crawler->filterXPath('//form[.//input[@name="password"]]//input[@name="_csrf_token"]')->attr('value');
        self::assertIsString($csrfToken);

        $this->client->request('POST', '/account/reauthenticate', [
            'password' => self::PASSWORD,
            '_csrf_token' => $csrfToken,
        ]);
        self::assertResponseRedirects('/account/mfa', Response::HTTP_SEE_OTHER);
        $this->client->followRedirect();
        self::assertResponseIsSuccessful();
        self::assertTrue($this->service(AccountReauthenticationService::class)->hasExplicitSensitiveStepUp(
            $account,
            $this->client->getRequest()->getSession(),
        ));
    }

    private function csrfToken(string $tokenId): string
    {
        $request = Request::create('/');
        $session = $this->client->getSession();
        self::assertNotNull($session);
        $request->setSession($session);
        $requestStack = $this->service(RequestStack::class);
        $requestStack->push($request);
        try {
            $token = $this->service(CsrfTokenManagerInterface::class)->getToken($tokenId)->getValue();
            $session->save();

            return $token;
        } finally {
            $requestStack->pop();
        }
    }

    private function resetLimiter(string $serviceId, string $key): void
    {
        $limiter = static::getContainer()->get($serviceId);
        self::assertInstanceOf(RateLimiterFactoryInterface::class, $limiter);
        $limiter->create($key)->reset();
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $class
     *
     * @return T
     */
    private function service(string $class): object
    {
        $service = static::getContainer()->get($class);
        self::assertInstanceOf($class, $service);

        return $service;
    }
}
